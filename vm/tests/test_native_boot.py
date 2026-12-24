# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline regression tests for unmodified read-only Frico native filesystem QEMU boot checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

from frico_vm.cli import build_parser, main as cli_main
from frico_vm.native_boot import (
    DSP_HELPER_REL,
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NATIVE_SYSTEMD_PATH,
    REQUIRED_NATIVE_ROOT_PATHS,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    _import_frico_target_dsp_helper_asset,
    _import_frico_target_standalone_session,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
    _render_ephemeral_systemd_units,
    audit_native_ext4_manifest,
    build_native_boot_qemu_command,
    evaluate_ephemeral_overlay_services,
    evaluate_native_boot_console,
    evaluate_standalone_check_output,
    parse_dbus_list_names,
    parse_native_boot_console,
    render_native_bootstrap_init_script,
    render_native_guest_probe_script,
    render_native_guest_report_script,
    render_native_standalone_unpriv_script,
)


def _make_clean_ext4_manifest(
    *,
    xr_extended: bool = True,
    with_mount_bin: bool = False,
    with_empty_machine_id: bool = False,
    with_manager_profile: bool = True,
    extra_entries: list[dict[str, object]] | None = None,
    drop_paths: set[str] | None = None,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    seen: set[str] = set()
    drop = drop_paths or set()

    def add_file(rel: str, sha: str | None = None) -> None:
        if rel in drop or rel in seen:
            return
        seen.add(rel)
        entries.append(
            {
                "path": "/" + rel,
                "kind": "file",
                "mode": "0755",
                "size_bytes": 128,
                "sha256": sha or hashlib.sha256(rel.encode("utf-8")).hexdigest(),
            }
        )

    def add_link(rel: str, target: str) -> None:
        if rel in drop or rel in seen:
            return
        seen.add(rel)
        entries.append({"path": "/" + rel, "kind": "symlink", "mode": "0777", "target": target})

    for p in REQUIRED_NATIVE_ROOT_PATHS:
        if p == "etc/os-release":
            add_link(p, "../usr/lib/os-release")
        else:
            add_file(p)
    for rel, _, req_always in NATIVE_KEY_DIGEST_CHECKS:
        if req_always:
            add_file(rel)
    add_link("etc/openxr/1/active_runtime.json", "/usr/share/openxr/1/openxr_monado.json")
    for t in NATIVE_LD_LIST_BASE_TARGETS:
        add_file(t.lstrip("/"))

    if xr_extended:
        for p in (
            "usr/lib/libvulkan.so.1.4.328",
            "usr/lib/libfmt.so.12.1.0",
            "usr/lib/libdrm.so.2",
            "usr/lib/libwayland-client.so.0",
        ):
            add_file(p)
        for t in NATIVE_LD_LIST_XR_EXTENDED_TARGETS:
            add_file(t.lstrip("/"))

    if with_mount_bin:
        add_file("usr/bin/mount")
    if with_empty_machine_id:
        add_file("etc/machine-id", sha=hashlib.sha256(b"").hexdigest())
    if with_manager_profile:
        add_file("usr/share/steamos-manager/devices/pico-phoenix.toml")
    if extra_entries:
        entries.extend(extra_entries)

    return {"schema_version": 1, "entries": entries}


def _build_valid_native_console(
    *,
    nonce: str = "frico-natnonce",
    uname_r: str = "7.2.0-pico4",
    pid1_comm: str = "systemd",
    pid1_exe: str = NATIVE_SYSTEMD_PATH,
    root_opts: str = "ro,relatime,ro,norecovery",
    root_write_rc: str = "1",
    root_clean: str = "1",
    failed_units: list[str] | None = None,
    missing_machine_id_ro: bool = True,
    etc_machine_id_present: str = "0",
    etc_machine_id_len: str = "0",
    ok_exit: str = "0",
    fail_exit: str = "42",
    probe_mode: str = "normal",
    forced_fail: bool = False,
    result: str = "PASS",
    ld_targets: tuple[str, ...] | None = None,
    ld_extra_line_for: dict[str, str] | None = None,
    digest_overrides: dict[str, str] | None = None,
    include_external_xr_probe: bool = False,
    include_external_driver_probe: bool = False,
    ext_monado_ext_count: int = 46,
    ext_driver_init_called: bool = False,
    ext_vit_version: list[int] | None = None,
    ext_xr_probe_sha: str | None = None,
    ext_drv_probe_sha: str | None = None,
) -> tuple[str, dict[str, str], dict[str, str], tuple[str, ...]]:
    man = _make_clean_ext4_manifest(xr_extended=True)
    _, _, expected_digests, default_ld_targets, _ = audit_native_ext4_manifest(man)
    targets = ld_targets if ld_targets is not None else default_ld_targets
    field_by_rel = {rel: fld for rel, fld, _ in NATIVE_KEY_DIGEST_CHECKS}

    ext_probe_digests: dict[str, str] = {}
    lines = [
        "FRICO_NATIVE_BOOTSTRAP_START=1",
        "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1",
        "\x1b[0;1;39msystemd 257.7-2.2-arch running in system mode (+PAM +AUDIT)\x1b[0m",
        "Welcome to SteamOS!",
    ]
    if missing_machine_id_ro:
        lines.append("System cannot boot: Missing /etc/machine-id and /etc is mounted read-only.")

    lines.extend(
        [
            "FRICO_NATIVE_PROBE_START=1",
            "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=abcd1234abcd1234abcd1234abcd1234",
            "FRICO_NATIVE_UNAME_S=Linux",
            "FRICO_NATIVE_UNAME_M=aarch64",
            f"FRICO_NATIVE_UNAME_R={uname_r}",
            f"FRICO_NATIVE_PROC_VERSION=Linux version {uname_r} (overpressure@pico4) #dc26a086d974",
            "FRICO_NATIVE_PAGESIZE=4096",
            "FRICO_NATIVE_LONG_BIT=64",
            "FRICO_NATIVE_GLIBC_CONF=glibc 2.42",
            f"FRICO_NATIVE_PID1_COMM={pid1_comm}",
            f"FRICO_NATIVE_PID1_EXE={pid1_exe}",
            "FRICO_NATIVE_SYSTEMCTL_VERSION=systemd 257 (257.7-2.2-arch)",
            "FRICO_NATIVE_DETECT_VIRT=qemu",
            "FRICO_NATIVE_BASH_VERSION=GNU bash, version 5.3.3(1)-release (aarch64-unknown-linux-gnu)",
            "FRICO_NATIVE_COREUTILS_VERSION=uname (GNU coreutils) 9.9",
            "FRICO_NATIVE_OS_ID=steamos",
            "FRICO_NATIVE_OS_CODENAME=holo",
            "FRICO_NATIVE_OS_RELEASE_LINK=../usr/lib/os-release",
            "FRICO_NATIVE_OPENXR_ACTIVE_LINK=/usr/share/openxr/1/openxr_monado.json",
            f"FRICO_NATIVE_ETC_MACHINE_ID_PRESENT={etc_machine_id_present}",
            f"FRICO_NATIVE_ETC_MACHINE_ID_LEN={etc_machine_id_len}",
            "FRICO_NATIVE_ROOT_FSTYPE=ext4",
            "FRICO_NATIVE_ROOT_SOURCE=/dev/nvme0n1",
            "FRICO_NATIVE_ROOT_DEV_MAJMIN=259:0",
            "FRICO_NATIVE_ROOT_BLOCK_DEV=nvme0n1",
            f"FRICO_NATIVE_ROOT_OPTS={root_opts}",
            "FRICO_NATIVE_RUN_FSTYPE=tmpfs",
            f"FRICO_NATIVE_ROOT_WRITE_RC={root_write_rc}",
            f"FRICO_NATIVE_ROOT_CLEAN={root_clean}",
            "FRICO_NATIVE_ROOT_DIRTY_PATHS=",
        ]
    )

    for rel, sha in sorted(expected_digests.items()):
        fld = field_by_rel[rel]
        val = (digest_overrides or {}).get(rel, sha)
        lines.append(f"{fld}={val}")

    for idx, t in enumerate(targets):
        lines.append(f"FRICO_NATIVE_LD_BEGIN {t}")
        lines.append("  libc.so.6 => /usr/lib/libc.so.6 (0x0000ffff80000000)")
        lines.append("  /usr/lib/ld-linux-aarch64.so.1 (0x0000ffff90000000)")
        if ld_extra_line_for and t in ld_extra_line_for:
            lines.append(ld_extra_line_for[t])
        lines.append(f"FRICO_NATIVE_LD_END {t}")
        lines.append(f"FRICO_NATIVE_LD_RC_{idx}=0")
        lines.append(f"FRICO_NATIVE_LD_STDERR_BEGIN {t}")
        lines.append(f"FRICO_NATIVE_LD_STDERR_END {t}")
    lines.append("FRICO_NATIVE_ALL_LD_OK=1")

    if include_external_xr_probe:
        xr_diag = _import_frico_xr_monado_diag()
        exp_monado = xr_diag.guest_contract()["expected_outcomes"]["monado_active_runtime"]
        req_exts = [{"name": k, "version": v} for k, v in exp_monado["required_extensions"].items()]
        while len(req_exts) < ext_monado_ext_count:
            req_exts.append({"name": f"XR_EXTRA_TEST_{len(req_exts)}", "version": 1})
        req_exts = req_exts[:ext_monado_ext_count]
        monado_json = {
            "loader": {"available": True, "mode": "dlopen", "status": "ok"},
            "runtime": {
                "available": False,
                "name": None,
                "enumerate_extensions_result": "XR_SUCCESS",
                "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
            },
            "hmd": {"available": False},
            "extensions": {"total_count": ext_monado_ext_count, "all": req_exts},
            "display_refresh_rate": {"query_status": "skipped_no_runtime"},
        }
        exp_sha = "1" * 64
        ext_probe_digests["run/frico-native-check/bin/frico-xr-probe"] = exp_sha
        lines.extend(
            [
                f"FRICO_NATIVE_EXT_XR_PROBE_SHA256={ext_xr_probe_sha or exp_sha}",
                "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware",
                "FRICO_VM_XR_MONADO_JSON_BEGIN",
                json.dumps(monado_json),
                "FRICO_VM_XR_MONADO_JSON_END",
                "FRICO_VM_XR_MONADO_RC=1",
                "FRICO_VM_XR_MONADO_STDERR_BEGIN",
                "ERROR [ipc_client_socket_connect] Failed to connect to socket /run/frico-native-check/empty-xdg/monado_comp_ipc",
                'ERROR [ipc_client_connection_init] Please make sure "monado-service" is running',
                "FRICO_VM_XR_MONADO_STDERR_END",
            ]
        )

    if include_external_driver_probe:
        drv_mod = _import_frico_xr_driver_smoke()
        facts = drv_mod.load_manifest().expected_smoke_facts
        bfacts = drv_mod.load_service_basalt_delta().expected_linkage_facts["basalt"]
        drv_json = {
            "ok": True,
            "init_called": ext_driver_init_called,
            "machine": "aarch64",
            "page_size": 4096,
            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL",
            "server_interface": facts["server_interface"],
            "watchdog_interface": facts["watchdog_interface"],
            "unsupported_interface": facts["unsupported_interface"],
            "server_non_null": True,
            "server_rc": 0,
            "watchdog_non_null": True,
            "watchdog_rc": 0,
            "unsupported_null": True,
            "unsupported_rc": 105,
            "reported_interface_versions": list(facts["expected_interface_versions"]),
            "loaded_objects": list(facts["required_loaded_objects"]),
            "isolation": {
                "home_entry_count": 0,
                "has_dev_dri": False,
                "has_dev_usb": False,
                "has_host_mnt": True,
                "mnt_entry_count": 0,
            },
        }
        vit_json = {
            "ok": True,
            "mode": "vit",
            "tracking_api_called": False,
            "machine": "aarch64",
            "page_size": 4096,
            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL",
            "vit_version_rc": 0,
            "vit_version": list(ext_vit_version) if ext_vit_version is not None else [2, 0, 1],
            "found_vit_exports": list(bfacts["required_vit_exports"]),
            "loaded_objects": [f"/usr/lib/{s}" for s in bfacts["required_resolved_sonames"]],
            "isolation": {
                "home_entry_count": 0,
                "has_dev_dri": False,
                "has_dev_usb": False,
                "has_host_mnt": True,
                "mnt_entry_count": 0,
            },
        }
        exp_drv_sha = "2" * 64
        ext_probe_digests["run/frico-native-check/bin/frico-driver-smoke"] = exp_drv_sha
        lines.extend(
            [
                f"FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256={ext_drv_probe_sha or exp_drv_sha}",
                "FRICO_VM_XR_DRIVER_JSON_BEGIN",
                json.dumps(drv_json),
                "FRICO_VM_XR_DRIVER_JSON_END",
                "FRICO_VM_XR_DRIVER_RC=0",
                "FRICO_VM_XR_VIT_JSON_BEGIN",
                json.dumps(vit_json),
                "FRICO_VM_XR_VIT_JSON_END",
                "FRICO_VM_XR_VIT_RC=0",
            ]
        )

    lines.extend(
        [
            "FRICO_VM_HANDSHAKE_READY",
            f"FRICO_VM_HANDSHAKE_PONG={nonce}",
            f"FRICO_VM_PROBE_MODE={probe_mode}",
        ]
    )
    if forced_fail:
        lines.append("FRICO_VM_FORCED_FAILURE=1")
    lines.extend(
        [
            f"FRICO_VM_RESULT={result}",
            "FRICO_NATIVE_PROBE_RAN=1",
            "FRICO_NATIVE_OK_ACTIVE_STATE=active",
            "FRICO_NATIVE_OK_SUB_STATE=exited",
            "FRICO_NATIVE_OK_RESULT=success",
            f"FRICO_NATIVE_OK_EXIT_STATUS={ok_exit}",
            "FRICO_NATIVE_FAIL_ACTIVE_STATE=failed",
            "FRICO_NATIVE_FAIL_SUB_STATE=failed",
            "FRICO_NATIVE_FAIL_RESULT=exit-code",
            f"FRICO_NATIVE_FAIL_EXIT_STATUS={fail_exit}",
            "FRICO_NATIVE_FAILED_UNITS_BEGIN",
        ]
    )
    eff_failed = (
        failed_units
        if failed_units is not None
        else [
            "dev-hugepages.mount loaded failed failed Huge Pages File System",
            "dev-mqueue.mount loaded failed failed POSIX Message Queue File System",
            "frico-native-deliberate-fail.service loaded failed failed Deliberate Failure",
            "ldconfig.service loaded failed failed Rebuild Dynamic Linker Cache",
            "sys-kernel-debug.mount loaded failed failed Kernel Debug File System",
            "sys-kernel-tracing.mount loaded failed failed Kernel Trace File System",
            "systemd-random-seed.service loaded failed failed Load/Save OS Random Seed",
            "tmp.mount loaded failed failed Temporary Directory /tmp",
        ]
    )
    lines.extend(eff_failed)
    lines.extend(
        [
            "FRICO_NATIVE_FAILED_UNITS_END",
            "FRICO_NATIVE_REPORT_COMPLETE=1",
            "FRICO_NATIVE_SHUTDOWN_REQUEST=1",
            "[    6.450000] reboot: Power down",
        ]
    )
    return "\n".join(lines) + "\n", expected_digests, ext_probe_digests, targets


class NativeBootTests(unittest.TestCase):
    def test_audit_native_ext4_manifest_clean_xr_extended_minimal_and_contamination(self) -> None:
        # 1. Clean published xr-extended profile
        man_xr = _make_clean_ext4_manifest(xr_extended=True)
        errs, caps, digests, ld_targets, gaps = audit_native_ext4_manifest(man_xr)
        self.assertEqual(errs, [])
        self.assertTrue(caps["has_native_systemd"])
        self.assertTrue(caps["has_xr_extended_libs"])
        self.assertFalse(caps["has_mount_binary"])
        self.assertFalse(caps["has_empty_machine_id_mountpoint"])
        self.assertEqual(len(ld_targets), 12)
        self.assertIn("usr/lib/systemd/systemd", digests)
        gap_ids = {g["gap"] for g in gaps}
        self.assertIn("missing_empty_etc_machine_id", gap_ids)
        self.assertIn("missing_usr_bin_mount", gap_ids)

        # 2. Future improved profile with empty /etc/machine-id + /usr/bin/mount clears those gaps
        man_future = _make_clean_ext4_manifest(
            xr_extended=True, with_mount_bin=True, with_empty_machine_id=True
        )
        errs_f, caps_f, _, _, gaps_f = audit_native_ext4_manifest(man_future)
        self.assertEqual(errs_f, [])
        self.assertTrue(caps_f["has_mount_binary"])
        self.assertTrue(caps_f["has_empty_machine_id_mountpoint"])
        gap_ids_f = {g["gap"] for g in gaps_f}
        self.assertNotIn("missing_empty_etc_machine_id", gap_ids_f)
        self.assertNotIn("missing_usr_bin_mount", gap_ids_f)

        # 3. Minimal profile without xr-extended libs reports exact gap & 2 base ld targets
        man_min = _make_clean_ext4_manifest(xr_extended=False)
        errs_m, caps_m, _, ld_min, gaps_m = audit_native_ext4_manifest(man_min)
        self.assertEqual(errs_m, [])
        self.assertFalse(caps_m["has_xr_extended_libs"])
        self.assertEqual(len(ld_min), 2)
        self.assertIn("missing_xr_extended_libraries", {g["gap"] for g in gaps_m})

        # 4. Rejects VM/test contamination baked into native ext4
        contaminated_cases = [
            [{"path": "/etc/machine-id", "kind": "file", "mode": "0444", "sha256": hashlib.sha256(b"0123456789abcdef0123456789abcdef\n").hexdigest()}],
            [{"path": "/etc/systemd/system/frico-steamframe-smoke.target", "kind": "file", "mode": "0644", "sha256": "a" * 64}],
            [{"path": "/etc/openxr/frico_mock_runtime.json", "kind": "file", "mode": "0644", "sha256": "a" * 64}],
            [{"path": "/usr/bin/busybox", "kind": "file", "mode": "0755", "sha256": "a" * 64}],
            [{"path": "/init", "kind": "file", "mode": "0755", "sha256": "a" * 64}],
            [{"path": "/usr/lib/libvulkan_lvp.so", "kind": "file", "mode": "0755", "sha256": "a" * 64}],
        ]
        for extra in contaminated_cases:
            bad_man = _make_clean_ext4_manifest(xr_extended=True, extra_entries=extra)
            bad_errs, _, _, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(bad_errs, f"Expected contamination rejection for {extra}")

        # 5. Rejects missing genuine systemd
        no_systemd = _make_clean_ext4_manifest(xr_extended=True, drop_paths={"usr/lib/systemd/systemd"})
        ns_errs, _, _, _, _ = audit_native_ext4_manifest(no_systemd)
        self.assertTrue(any("usr/lib/systemd/systemd" in e for e in ns_errs))

    def test_qemu_command_and_external_bootstrap_scripts_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            cmd = build_native_boot_qemu_command(
                qemu_bin="/usr/bin/qemu-system-aarch64",
                kernel_path=p / "Image",
                initramfs_path=p / "ephemeral-bootstrap.cpio.gz",
                ext4_root_path=p / "pico4-native-combined.ext4",
            )
            self.assertIn("-initrd", cmd)
            self.assertIn("-nic", cmd)
            self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
            self.assertIn("-no-reboot", cmd)
            bdev_args = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-blockdev"]
            self.assertEqual(len(bdev_args), 2)
            for b in bdev_args:
                obj = json.loads(b)
                self.assertTrue(obj["read-only"])
            append = cmd[cmd.index("-append") + 1]
            self.assertIn("rdinit=/init", append)
            self.assertIn(f"systemd.unit={NATIVE_BOOT_TARGET}", append)

        init_sh = render_native_bootstrap_init_script(has_xr_probe=False, has_driver_probe=False)
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot", init_sh)
        self.assertIn("missing_native_systemd_on_disk", init_sh)
        self.assertIn("mount --move /run /sysroot/run", init_sh)
        self.assertIn(f"exec \"$BB\" switch_root /sysroot {NATIVE_SYSTEMD_PATH}", init_sh)

        probe_sh = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_xr_probe=False,
            has_driver_probe=False,
        )
        code = "\n".join(l for l in probe_sh.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("poweroff", code)
        self.assertNotIn("frico_mock_runtime", code.replace("/etc/openxr/frico_mock_runtime.json", ""))
        self.assertNotIn("monado-service &", code)
        self.assertIn("LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list", code)

    def test_evaluate_native_boot_console_pass_gap_classification_and_negatives(self) -> None:
        ext4_sha = "c" * 64
        caps_xr = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
        }

        # 1. Pure native PASS (zero optional external probes, 12 real native ELF ld.so checks)
        console, exp_digests, _, ld_targets = _build_valid_native_console()
        _, checks, failures, gaps, unexpected, ld_res, ext_mon, ext_drv = evaluate_native_boot_console(
            console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_xr,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(failures, (), f"Unexpected native boot failures: {failures}")
        self.assertTrue(all(checks.values()))
        self.assertEqual(unexpected, ())
        self.assertEqual(len(ld_res), 12)
        self.assertTrue(all(v["ok"] and v["executed"] is False for v in ld_res.values()))
        self.assertIsNone(ext_mon)
        self.assertIsNone(ext_drv)
        self.assertTrue(any(g["gap"] == "runtime_systemd_missing_machine_id_on_ro_etc" for g in gaps))

        # 2. Full PASS with opt-in external ephemeral Monado + Driver/Basalt probes (no mock runtime)
        c_ext, ed_ext, ep_ext, lt_ext = _build_valid_native_console(
            include_external_xr_probe=True,
            include_external_driver_probe=True,
        )
        _, ch_ext, fl_ext, _, _, _, em_rep, ed_rep = evaluate_native_boot_console(
            c_ext,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_xr,
            expected_guest_digests=ed_ext,
            ld_list_targets=lt_ext,
            external_probe_digests=ep_ext,
            expect_external_xr_probe=True,
            expect_external_driver_probe=True,
        )
        self.assertEqual(fl_ext, (), f"Unexpected external-probe failures: {fl_ext}")
        self.assertTrue(all(ch_ext.values()))
        assert em_rep is not None and ed_rep is not None
        self.assertEqual(em_rep["extension_count"], 46)
        self.assertFalse(em_rep["mock_runtime_present"])
        self.assertEqual(ed_rep["driver_monado_abi"]["reported_interface_count"], 11)
        self.assertFalse(ed_rep["driver_monado_abi"]["init_called"])
        self.assertEqual(ed_rep["basalt_vit"]["vit_version"], [2, 0, 1])

        # 3. Forced negative mode fails guest_probe_result_pass while proving clean shutdown & RO ext4
        c_ff, ed_ff, _, lt_ff = _build_valid_native_console(
            probe_mode="force-fail",
            forced_fail=True,
            result="FAIL",
            failed_units=[
                "frico-native-deliberate-fail.service loaded failed failed Deliberate Failure",
                "frico-native-probe.service loaded failed failed Forced Failure",
            ],
        )
        _, ch_ff, _, _, unexp_ff, _, _, _ = evaluate_native_boot_console(
            c_ff,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_xr,
            expected_guest_digests=ed_ff,
            ld_list_targets=lt_ff,
        )
        self.assertFalse(ch_ff["guest_probe_result_pass"])
        self.assertEqual(unexp_ff, ())
        self.assertTrue(ch_ff["clean_systemd_poweroff"])
        self.assertTrue(ch_ff["native_ext4_byte_identical_after_boot"])

        # 4. Negative controls (disk mutation, wrong kernel/PID1, dirty root, RW mount, unexpected failed unit, bad ld.so, bad external ABI)
        negatives: list[tuple[dict[str, object], dict[str, object], str]] = [
            ({}, {"ext4_sha256_after": "0" * 64}, "native_ext4_byte_identical_after_boot"),
            ({"uname_r": "6.12.117+deb13-arm64"}, {}, "pinned_pico4_kernel_release"),
            ({"pid1_exe": "/usr/bin/busybox"}, {}, "native_systemd_pid1_from_disk"),
            ({"root_clean": "0"}, {}, "guest_clean_no_vm_artifacts_on_root"),
            ({"root_opts": "rw,relatime,rw"}, {}, "direct_ro_nvme_ext4_root"),
            ({"root_write_rc": "0"}, {}, "ro_root_write_blocked"),
            ({"digest_overrides": {"usr/lib/systemd/systemd": "0" * 64}}, {}, "native_file_digests_match_manifest"),
            ({"fail_exit": "0"}, {}, "native_systemd_deliberate_fail_service"),
            (
                {"failed_units": ["systemd-journald.service loaded failed failed Journal Service"]},
                {},
                "unexpected_failed_units_absent",
            ),
            (
                {"ld_extra_line_for": {"/usr/bin/monado-service": "  libfmt.so.12 => not found"}},
                {},
                "native_xr_userspace_ld_list_clean",
            ),
            (
                {"include_external_xr_probe": True, "ext_monado_ext_count": 45},
                {"expect_external_xr_probe": True},
                "external_monado_openxr_client_abi",
            ),
            (
                {"include_external_driver_probe": True, "ext_driver_init_called": True},
                {"expect_external_driver_probe": True},
                "external_driver_monado_abi",
            ),
            (
                {"include_external_driver_probe": True, "ext_vit_version": [2, 0, 0]},
                {"expect_external_driver_probe": True},
                "external_basalt_vit_smoke",
            ),
        ]
        for c_ov, ev_ov, expected_fail in negatives:
            cn, edn, epn, ltn = _build_valid_native_console(**c_ov)  # type: ignore[arg-type]
            kwargs: dict[str, object] = {
                "nonce": "frico-natnonce",
                "handshake_sent": True,
                "qemu_exit_code": 0,
                "timed_out": False,
                "ext4_sha256_before": ext4_sha,
                "ext4_sha256_after": ext4_sha,
                "ext4_size_before": 155189248,
                "ext4_size_after": 155189248,
                "profile_capabilities": caps_xr,
                "expected_guest_digests": edn,
                "ld_list_targets": ltn,
                "external_probe_digests": epn,
            }
            kwargs.update(ev_ov)
            _, ch_n, fl_n, _, _, _, _, _ = evaluate_native_boot_console(cn, **kwargs)  # type: ignore[arg-type]
            self.assertFalse(
                ch_n[expected_fail],
                f"Expected {expected_fail} to fail for c_ov={c_ov}, ev_ov={ev_ov}, failures={fl_n}",
            )

        # 5. Automatic tightening when future profile declares has_mount_binary=True & has_empty_machine_id_mountpoint=True
        caps_future = dict(caps_xr, has_mount_binary=True, has_empty_machine_id_mountpoint=True)
        _, ch_tf, _, _, unexp_tf, _, _, _ = evaluate_native_boot_console(
            console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_future,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_tf["unexpected_failed_units_absent"])
        self.assertIn("tmp.mount", unexp_tf)
        self.assertFalse(ch_tf["machine_id_ro_mountpoint_initialized"])

    def test_cli_native_boot_verify_only_rejects_missing_bundle_and_symlink_probe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            inputs = p / "inputs"
            inputs.mkdir()
            bad_bundle = p / "not-a-bundle"
            bad_bundle.mkdir(mode=0o700)
            dummy = p / "dummy"
            dummy.write_bytes(b"abc")
            sym = p / "sym-probe"
            sym.symlink_to(dummy)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "native-boot",
                        "--bundle-dir",
                        str(bad_bundle),
                        "--inputs-dir",
                        str(inputs),
                        "--xr-probe-bin",
                        str(sym),
                        "--verify-only",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertTrue(any("Refusing symlink" in e for e in payload["errors"]))

    def test_verified_standalone_session_pair_allowed_and_unauthorized_libexec_rejected(self) -> None:
        ss = _import_frico_target_standalone_session()
        helper_bytes = ss.render_standalone_helper().encode("utf-8")
        unit_bytes = ss.render_standalone_user_unit().encode("utf-8")
        helper_sha = hashlib.sha256(helper_bytes).hexdigest()
        unit_sha = hashlib.sha256(unit_bytes).hexdigest()

        valid_pair: list[dict[str, object]] = [
            {"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "dir", "mode": "0755"},
            {
                "path": "/" + STANDALONE_HELPER_REL,
                "kind": "file",
                "mode": "0755",
                "size": len(helper_bytes),
                "sha256": helper_sha,
            },
            {
                "path": "/" + STANDALONE_UNIT_REL,
                "kind": "file",
                "mode": "0644",
                "size": len(unit_bytes),
                "sha256": unit_sha,
            },
        ]

        # 1. Exact repro with rendered frico_target standalone helper + unit passes cleanly
        man_ok = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=list(valid_pair),
        )
        errs, caps, digests, _, gaps = audit_native_ext4_manifest(man_ok)
        self.assertEqual(errs, [], f"Expected verified standalone pair to pass, got: {errs}")
        self.assertTrue(caps["has_standalone_session"])
        self.assertFalse(caps["has_python3_runtime"])
        self.assertEqual(digests[STANDALONE_HELPER_REL], helper_sha)
        self.assertEqual(digests[STANDALONE_UNIT_REL], unit_sha)
        self.assertIn("missing_python3_for_standalone_helper", {g["gap"] for g in gaps})

        # With /usr/bin/python3 present, missing_python3 gap disappears
        man_py = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=list(valid_pair)
            + [{"path": "/usr/bin/python3", "kind": "file", "mode": "0755", "size": 128, "sha256": "b" * 64}],
        )
        errs_py, caps_py, _, _, gaps_py = audit_native_ext4_manifest(man_py)
        self.assertEqual(errs_py, [])
        self.assertTrue(caps_py["has_standalone_session"])
        self.assertTrue(caps_py["has_python3_runtime"])
        self.assertNotIn("missing_python3_for_standalone_helper", {g["gap"] for g in gaps_py})

        # 2. Unauthorized, unpaired, tampered, wrong-mode, or pre-enabled standalone entries fail closed
        bad_cases: list[tuple[str, list[dict[str, object]]]] = [
            ("bare_libexec_dir", [{"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "dir", "mode": "0755"}]),
            ("unpaired_helper", [valid_pair[0], valid_pair[1]]),
            ("unpaired_unit", [valid_pair[2]]),
            (
                "tampered_helper_sha",
                [valid_pair[0], {**valid_pair[1], "sha256": "0" * 64}, valid_pair[2]],
            ),
            (
                "tampered_unit_sha",
                [valid_pair[0], valid_pair[1], {**valid_pair[2], "sha256": "0" * 64}],
            ),
            (
                "wrong_helper_mode",
                [valid_pair[0], {**valid_pair[1], "mode": "0644"}, valid_pair[2]],
            ),
            (
                "wrong_unit_mode",
                [valid_pair[0], valid_pair[1], {**valid_pair[2], "mode": "0755"}],
            ),
            (
                "symlink_libexec_dir",
                [{"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "symlink", "mode": "0777", "target": "/tmp"}, valid_pair[1], valid_pair[2]],
            ),
            (
                "unknown_extra_helper_alongside_valid_pair",
                list(valid_pair)
                + [{"path": "/usr/libexec/frico/unknown-helper", "kind": "file", "mode": "0755", "size": 10, "sha256": "e" * 64}],
            ),
            (
                "test_helper_alongside_valid_pair",
                list(valid_pair)
                + [{"path": "/usr/libexec/frico/frico-steamframe-ok.sh", "kind": "file", "mode": "0755", "size": 10, "sha256": "e" * 64}],
            ),
            (
                "pre_enabled_user_wants_symlink",
                list(valid_pair)
                + [{"path": "/usr/lib/systemd/user/default.target.wants/frico-pico4-monado.service", "kind": "symlink", "mode": "0777", "target": "../frico-pico4-monado.service"}],
            ),
        ]
        for label, extra in bad_cases:
            bad_man = _make_clean_ext4_manifest(
                with_mount_bin=True, with_empty_machine_id=True, extra_entries=extra
            )
            b_errs, b_caps, _, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(b_errs, f"Expected rejection for standalone case {label!r}")
            self.assertFalse(b_caps.get("has_standalone_session"), f"Case {label!r} must not mark standalone verified")

    def test_standalone_helper_in_guest_script_and_console_evaluator(self) -> None:
        # 1. Script unchanged without standalone; invokes hardcoded --check --format json when present
        base_sh = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=False,
        )
        self.assertNotIn("FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN", base_sh)
        self.assertNotIn("pico4-monado-standalone --check", base_sh)
        self.assertIn(f'if [ -e "/{STANDALONE_LIBEXEC_DIR}" ]', base_sh)

        sa_sh = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd", STANDALONE_HELPER_REL, STANDALONE_UNIT_REL),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=True,
        )
        self.assertIn(f"LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json", sa_sh)
        self.assertIn('[ "$standalone_check_rc" -eq 2 ]', sa_sh)
        self.assertIn(f'if [ "$ent" != "/{STANDALONE_HELPER_REL}" ]', sa_sh)

        # 2. Valid offline --check JSON under QEMU passes and emits ONLY compact summary fields
        valid_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "launch_env": {"PICO4_SLAM_BACKEND": "basalt"},
                "checks": [
                    {"check": "ordinary_user", "ok": False, "detail": "root"},
                    {"check": "architecture", "ok": True, "detail": "aarch64"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                ],
                "warnings": [],
            }
        )
        ok, issues, summary = evaluate_standalone_check_output("2", valid_sc_json)
        self.assertTrue(ok, f"Unexpected standalone check issues: {issues}")
        self.assertEqual(summary["ready"], False)
        self.assertEqual(summary["board_identity_ok"], False)
        self.assertEqual(summary["checks_total"], 3)
        self.assertEqual(summary["checks_passed"], 1)
        self.assertEqual(summary["checks_failed"], 2)
        self.assertEqual(summary["failed_check_names"], ["ordinary_user", "board_identity"])
        self.assertFalse(summary["launched"])
        self.assertNotIn("launch_env", summary)
        self.assertNotIn("checks", summary)

        # 3. Missing interpreter, garbage output, rc!=2, ready=True, or board_identity!=False MUST fail
        bad_outputs = [
            ("missing_interpreter_127", "127", ""),
            ("missing_interpreter_env_msg", "127", "/usr/bin/env: 'python3': No such file or directory"),
            ("garbage_with_rc2", "2", "Traceback (most recent call last):\nSyntaxError"),
            ("empty_stdout_with_rc2", "2", ""),
            ("unexpected_rc0_ready_true", "0", valid_sc_json.replace('"ready": false', '"ready": true')),
            ("ready_true_even_rc2", "2", valid_sc_json.replace('"ready": false', '"ready": true')),
            (
                "board_identity_true_on_qemu",
                "2",
                valid_sc_json.replace(
                    '{"check": "board_identity", "ok": false',
                    '{"check": "board_identity", "ok": true',
                ),
            ),
            (
                "missing_board_identity_check",
                "2",
                json.dumps(
                    {
                        "schema_version": 1,
                        "ready": False,
                        "proves_runtime_rendering_or_tracking": False,
                        "proves_physical_thermal_or_battery_safety": False,
                        "exec_wrapper": "/usr/libexec/pico4/monado-service",
                        "checks": [{"check": "ordinary_user", "ok": False}],
                    }
                ),
            ),
        ]
        for label, rc_val, out_val in bad_outputs:
            b_ok, b_issues, _ = evaluate_standalone_check_output(rc_val, out_val)
            self.assertFalse(b_ok, f"Expected failure for {label!r}, got ok=True")
            self.assertTrue(b_issues, f"Expected non-empty issues for {label!r}")

        # 4. End-to-end console evaluator wires standalone_helper_check_blocked ONLY when has_standalone_session=True
        ext4_sha = "c" * 64
        base_console, exp_digests, _, ld_targets = _build_valid_native_console()
        caps_no_sa = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": False,
        }
        _, ch_no_sa, fl_no_sa, _, _, _, _, _ = evaluate_native_boot_console(
            base_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_no_sa,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_no_sa, ())
        self.assertNotIn("standalone_helper_check_blocked", ch_no_sa)

        ss = _import_frico_target_standalone_session()
        h_sha = hashlib.sha256(ss.render_standalone_helper().encode("utf-8")).hexdigest()
        u_sha = hashlib.sha256(ss.render_standalone_user_unit().encode("utf-8")).hexdigest()
        sa_digests = dict(exp_digests)
        sa_digests[STANDALONE_HELPER_REL] = h_sha
        sa_digests[STANDALONE_UNIT_REL] = u_sha
        sa_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            "FRICO_NATIVE_ALL_LD_OK=1\n"
            f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={h_sha}\n"
            f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={u_sha}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN\n"
            f"{valid_sc_json}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\n"
            "FRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
        )
        caps_with_sa = dict(caps_no_sa, has_standalone_session=True)
        _, ch_sa, fl_sa, _, _, _, _, _ = evaluate_native_boot_console(
            sa_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_with_sa,
            expected_guest_digests=sa_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_sa, (), f"Unexpected standalone console failures: {fl_sa}")
        self.assertTrue(ch_sa["standalone_helper_check_blocked"])

        # Missing interpreter on standalone-enabled image fails standalone_helper_check_blocked
        bad_interp_console = sa_console.replace(
            f"{valid_sc_json}\nFRICO_NATIVE_STANDALONE_CHECK_JSON_END\nFRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\nFRICO_NATIVE_STANDALONE_CHECK_RC=127\n",
        )
        _, ch_bad, _, _, _, _, _, _ = evaluate_native_boot_console(
            bad_interp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_with_sa,
            expected_guest_digests=sa_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_bad["standalone_helper_check_blocked"])

    def test_ephemeral_overlay_manifest_capabilities_and_cli_default(self) -> None:
        # Default CLI keeps strict RO mode (ephemeral_overlay=False); opt-in enables it
        parser = build_parser()
        args_default = parser.parse_args(["native-boot", "--bundle-dir", "/b", "--inputs-dir", "/i"])
        self.assertFalse(args_default.ephemeral_overlay)
        args_ov = parser.parse_args(
            ["native-boot", "--bundle-dir", "/b", "--inputs-dir", "/i", "--ephemeral-overlay"]
        )
        self.assertTrue(args_ov.ephemeral_overlay)

        # Base xr-extended manifest lacks D-Bus / mutable tools -> overlay capabilities False
        base_man = _make_clean_ext4_manifest(with_mount_bin=False, with_empty_machine_id=False)
        b_errs, b_caps, _, _, _ = audit_native_ext4_manifest(base_man)
        self.assertEqual(b_errs, [])
        self.assertFalse(b_caps["has_dbus_system_bus"])
        self.assertFalse(b_caps["has_mutable_boot_tools"])
        self.assertFalse(b_caps["has_systemd_dbus_policies"])

        # pico4-runtime-like manifest with D-Bus + mutable tools (without systemd1/login1 policies)
        rt_paths = [
            "usr/bin/dbus-broker",
            "usr/bin/dbus-broker-launch",
            "usr/bin/dbus-send",
            "usr/bin/busctl",
            "usr/lib/systemd/system/dbus.socket",
            "usr/lib/systemd/system/dbus.service",
            "usr/lib/systemd/system/dbus-broker.service",
            "usr/lib/sysusers.d/dbus.conf",
            "usr/share/dbus-1/system.conf",
            "usr/bin/ldconfig",
            "usr/bin/systemd-sysusers",
            "usr/lib/systemd/systemd-random-seed",
            "usr/bin/getent",
            "usr/bin/stat",
            "usr/bin/id",
        ]
        rt_extra = [
            {
                "path": "/" + p,
                "kind": "file",
                "mode": "0755",
                "size_bytes": 64,
                "sha256": hashlib.sha256(p.encode("utf-8")).hexdigest(),
            }
            for p in rt_paths
        ]
        rt_man = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True, extra_entries=rt_extra
        )
        r_errs, r_caps, _, _, r_gaps = audit_native_ext4_manifest(rt_man)
        self.assertEqual(r_errs, [])
        self.assertTrue(r_caps["has_dbus_system_bus"])
        self.assertTrue(r_caps["has_mutable_boot_tools"])
        self.assertFalse(r_caps["has_systemd_dbus_policies"])
        self.assertIn("missing_systemd_dbus_policies", {g["gap"] for g in r_gaps})

        # Adding upstream systemd1/login1 policy files clears the static policy gap
        pol_extra = rt_extra + [
            {
                "path": "/usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
                "kind": "file",
                "mode": "0644",
                "size_bytes": 64,
                "sha256": hashlib.sha256(b"systemd1.conf").hexdigest(),
            },
            {
                "path": "/usr/share/dbus-1/system.d/org.freedesktop.login1.conf",
                "kind": "file",
                "mode": "0644",
                "size_bytes": 64,
                "sha256": hashlib.sha256(b"login1.conf").hexdigest(),
            },
        ]
        pol_man = _make_clean_ext4_manifest(
            with_mount_bin=True, with_empty_machine_id=True, extra_entries=pol_extra
        )
        p_errs, p_caps, _, _, p_gaps = audit_native_ext4_manifest(pol_man)
        self.assertEqual(p_errs, [])
        self.assertTrue(p_caps["has_systemd_dbus_policies"])
        self.assertNotIn("missing_systemd_dbus_policies", {g["gap"] for g in p_gaps})
        self.assertEqual(
            p_caps["missing_logind_paths"],
            ["usr/lib/systemd/systemd-logind", "usr/lib/systemd/system/systemd-logind.service"],
        )
        partial_man = _make_clean_ext4_manifest(extra_entries=pol_extra[:-1])
        _, partial_caps, _, _, partial_gaps = audit_native_ext4_manifest(partial_man)
        self.assertEqual(
            partial_caps["systemd_dbus_policies"],
            {"org.freedesktop.systemd1": True, "org.freedesktop.login1": False},
        )
        missing_policy = next(g["detail"] for g in partial_gaps if g["gap"] == "missing_systemd_dbus_policies")
        self.assertIn("org.freedesktop.login1.conf", missing_policy)
        self.assertNotIn("org.freedesktop.systemd1.conf", missing_policy)

    def test_ephemeral_overlay_scripts_units_and_default_ro_unchanged(self) -> None:
        # 1. Default strict RO scripts & units remain free of overlay/D-Bus/DynamicUser wiring
        ro_init = render_native_bootstrap_init_script(
            has_xr_probe=False, has_driver_probe=False, ephemeral_overlay=False
        )
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot", ro_init)
        self.assertNotIn("-t overlay", ro_init)
        self.assertNotIn("standalone-unpriv.sh", ro_init)
        ro_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=False, has_standalone_session=True, request_logind=True
        )
        self.assertNotIn("frico-native-standalone-unpriv.service", ro_units)
        self.assertNotIn("dbus.service", ro_units[NATIVE_BOOT_TARGET])
        self.assertNotIn("systemd-logind.service", ro_units[NATIVE_BOOT_TARGET])
        ro_rep = render_native_guest_report_script(ephemeral_overlay=False, has_standalone_session=True)
        self.assertNotIn("DBUSBROKER", ro_rep)

        # 2. Opt-in --ephemeral-overlay mounts empty RAM upper over RO NVMe ext4 lower
        ov_init = render_native_bootstrap_init_script(
            has_xr_probe=False,
            has_driver_probe=False,
            ephemeral_overlay=True,
            has_standalone_session=True,
        )
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /run/frico-native-lower", ov_init)
        self.assertIn("FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1", ov_init)
        self.assertIn(
            'mount -t overlay -o "lowerdir=/run/frico-native-lower,upperdir=/ephemeral-state/upper,workdir=/ephemeral-state/work" overlay /sysroot',
            ov_init,
        )
        self.assertIn("standalone-unpriv.sh", ov_init)
        self.assertIn(f"exec \"$BB\" switch_root /sysroot {NATIVE_SYSTEMD_PATH}", ov_init)

        legacy_units = _render_ephemeral_systemd_units(ephemeral_overlay=True)
        self.assertNotIn("systemd-logind.service", legacy_units[NATIVE_BOOT_TARGET])
        ov_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=True, has_standalone_session=True, request_logind=True
        )
        self.assertIn("Wants=dbus.socket dbus.service systemd-logind.service ", ov_units[NATIVE_BOOT_TARGET])
        self.assertRegex(ov_units["frico-native-probe.service"], r"(?m)^After=.*\bsystemd-logind\.service\b")
        self.assertNotIn("systemd-logind.service", ov_units)
        self.assertIn("frico-native-standalone-unpriv.service", ov_units)
        unpriv_unit = ov_units["frico-native-standalone-unpriv.service"]
        self.assertIn("DynamicUser=yes", unpriv_unit)
        self.assertIn("RuntimeDirectory=frico-standalone-xdg", unpriv_unit)
        self.assertIn("RuntimeDirectoryMode=0700", unpriv_unit)
        self.assertIn("Before=frico-native-probe.service frico-native-report.service", unpriv_unit)

        unpriv_sh = render_native_standalone_unpriv_script()
        self.assertIn("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=", unpriv_sh)
        self.assertIn("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=", unpriv_sh)
        self.assertIn(f'XDG_RUNTIME_DIR="$xdg_dir" LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json', unpriv_sh)
        self.assertIn('printf \'FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE=%s\\n\' "$line"', unpriv_sh)
        self.assertNotIn("systemctl start", unpriv_sh)

        ov_probe = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=True,
            ephemeral_overlay=True,
        )
        self.assertIn("FRICO_NATIVE_LOWER_WRITE_RC=", ov_probe)
        self.assertIn("FRICO_NATIVE_OVERLAY_WRITE_RC=", ov_probe)
        self.assertIn("getent passwd dbus", ov_probe)
        self.assertIn("FRICO_NATIVE_LD_SO_CACHE_SIZE=", ov_probe)
        self.assertIn("FRICO_NATIVE_RANDOM_SEED_SIZE=", ov_probe)
        self.assertIn("dbus-send --system --print-reply --dest=org.freedesktop.DBus --reply-timeout=3000", ov_probe)
        self.assertEqual(ov_probe.count("busctl --system --timeout=3s --auto-start=no call"), 2)
        self.assertIn("org.freedesktop.DBus.Properties Get ss org.freedesktop.systemd1.Manager Architecture", ov_probe)
        self.assertIn("org.freedesktop.DBus.Properties Get ss org.freedesktop.login1.Manager IdleHint", ov_probe)
        # Never print raw invocation ID, machine-id, or random-seed bytes
        self.assertIn('echo "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present"', ov_probe)
        self.assertNotIn("cat /etc/machine-id", ov_probe)
        self.assertNotIn("cat /var/lib/systemd/random-seed", ov_probe)
        # Inline root standalone check is delegated to DynamicUser service in overlay mode
        self.assertNotIn(f"/{STANDALONE_HELPER_REL} --check --format json", ov_probe)

        ov_rep = render_native_guest_report_script(ephemeral_overlay=True, has_standalone_session=True)
        for tag in ("SYSUSERS", "LDCONFIG", "RANDOMSEED", "DBUSSOCK", "DBUSBROKER", "LOGIND", "UNPRIVSA"):
            self.assertIn(f'"{tag}:', ov_rep)

    def test_guest_bus_probe_checks_reply_types_and_redacts_list_names(self) -> None:
        script = render_native_guest_probe_script(
            expected_digest_paths=(), ld_list_targets=(), ephemeral_overlay=True
        )
        start = script.index("dbus_names=")
        end = script.index("handshake_ok=", start)
        probe = script[start:end].replace("/usr/bin/dbus-send", "fixture_list_names").replace(
            "/usr/bin/busctl", "fixture_get_property"
        )
        fixture = """
fixture_list_names() {
    echo 'method return sender=org.freedesktop.DBus -> destination=:1.42'
    echo '   string ":1.42"'
    echo '   string "org.example.Unrelated"'
    echo '   string "org.freedesktop.DBus"'
    echo '   string "org.freedesktop.systemd1"'
    echo '   string "org.freedesktop.login1"'
}
fixture_get_property() {
    case "${!#}" in
        Architecture) echo "$systemd1_reply" ;;
        IdleHint) echo "$login1_reply" ;;
        *) return 1 ;;
    esac
}
systemd1_reply=$1
login1_reply=$2
"""
        for architecture, idle_hint, expected in (
            ('v s "arm64"', "v b false", (1, 1)),
            ('v s "x86-64"', 'v s "true"', (0, 0)),
        ):
            with self.subTest(expected=expected):
                result = subprocess.run(
                    ["bash", "-eu", "-c", fixture + probe, "guest-bus-probe", architecture, idle_hint],
                    capture_output=True, text=True, timeout=5, check=True,
                )
                self.assertIn(f"FRICO_NATIVE_SYSTEMD1_REPLY_VALID={expected[0]}", result.stdout)
                self.assertIn(f"FRICO_NATIVE_LOGIN1_REPLY_VALID={expected[1]}", result.stdout)
                self.assertIn("unique connections: 1", result.stdout)
                for raw_value in (":1.42", "org.example.Unrelated", architecture, idle_hint):
                    self.assertNotIn(raw_value, result.stdout)

    def test_ephemeral_overlay_console_evaluator_pass_privacy_and_negatives(self) -> None:
        ext4_sha = "d" * 64
        ss = _import_frico_target_standalone_session()
        h_sha = hashlib.sha256(ss.render_standalone_helper().encode("utf-8")).hexdigest()
        u_sha = hashlib.sha256(ss.render_standalone_user_unit().encode("utf-8")).hexdigest()

        unpriv_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "checks": [
                    {"check": "ordinary_user", "ok": True, "detail": "unprivileged"},
                    {"check": "architecture", "ok": True, "detail": "aarch64"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                    {"check": "runtime_dir", "ok": True, "detail": "mode 0700"},
                ],
            }
        )
        base_console, exp_digests, _, ld_targets = _build_valid_native_console(
            failed_units=("frico-native-deliberate-fail.service",),
            missing_machine_id_ro=False,
            etc_machine_id_present=1,
            etc_machine_id_len=32,
        )
        exp_digests[STANDALONE_HELPER_REL] = h_sha
        exp_digests[STANDALONE_UNIT_REL] = u_sha

        def build_overlay_console(
            *,
            dbus_names: tuple[str, ...] = ("org.freedesktop.DBus", "org.freedesktop.systemd1", "org.freedesktop.login1"),
            omit_queries: tuple[str, ...] = (),
            extra_failed: tuple[str, ...] = (),
            overrides: dict[str, str] | None = None,
            sc_json: str = unpriv_sc_json,
            sc_rc: str = "2",
            probe_mode: str = "normal",
        ) -> str:
            c = base_console.replace(
                "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1\n",
                "FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1\n"
                "FRICO_NATIVE_BOOTSTRAP_OVERLAY=1\n"
                "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1\n",
            )
            c = c.replace("FRICO_NATIVE_SYSTEMD_INVOCATION_ID=abcd1234abcd1234abcd1234abcd1234", "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present")
            c = c.replace("FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=0\nFRICO_NATIVE_ETC_MACHINE_ID_LEN=0", "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=1\nFRICO_NATIVE_ETC_MACHINE_ID_LEN=32")
            c = c.replace("FRICO_NATIVE_ROOT_FSTYPE=ext4", "FRICO_NATIVE_ROOT_FSTYPE=overlay")
            c = c.replace("FRICO_NATIVE_ROOT_BLOCK_DEV=nvme0n1", "FRICO_NATIVE_ROOT_BLOCK_DEV=")
            c = c.replace("FRICO_NATIVE_ROOT_OPTS=ro,relatime,ro,norecovery", "FRICO_NATIVE_ROOT_OPTS=rw,relatime")
            c = c.replace(
                "FRICO_NATIVE_ROOT_WRITE_RC=1\n",
                "FRICO_NATIVE_LOWER_FSTYPE=ext4\n"
                "FRICO_NATIVE_LOWER_BLOCK_DEV=nvme0n1\n"
                "FRICO_NATIVE_LOWER_OPTS=ro,relatime,ro,norecovery\n"
                "FRICO_NATIVE_LOWER_WRITE_RC=1\n"
                "FRICO_NATIVE_OVERLAY_WRITE_RC=0\n",
            )
            dbus_lines = "\n".join(f'      string "{n}"' for n in dbus_names)
            query_lines = "".join(
                f"FRICO_NATIVE_{service.upper()}_QUERY_RC=0\n"
                f"FRICO_NATIVE_{service.upper()}_REPLY_VALID=1\n"
                for service in ("systemd1", "login1")
                if f"org.freedesktop.{service}" in dbus_names and service not in omit_queries
            )
            framed_preflight = "\n".join(
                f"FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE={line}"
                for line in sc_json.splitlines()
            )
            overlay_tail = (
                f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={h_sha}\n"
                f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={u_sha}\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=1\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=700\n"
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=0\n"
                "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN\n"
                "[  OK  ] Started User Login Management.\n"
                f"{framed_preflight}\n"
                "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END\n"
                f"FRICO_NATIVE_STANDALONE_CHECK_RC={sc_rc}\n"
                "FRICO_NATIVE_SYSUSERS_DBUS_PRESENT=1\n"
                "FRICO_NATIVE_LD_SO_CACHE_SIZE=8391\n"
                "FRICO_NATIVE_RANDOM_SEED_SIZE=32\n"
                "FRICO_NATIVE_DBUS_SOCKET_PRESENT=1\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN\n"
                "method return\n"
                f"{dbus_lines}\n"
                "unique connections: 2\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_END\n"
                "FRICO_NATIVE_DBUS_LIST_NAMES_RC=0\n"
                f"{query_lines}"
            )
            c = c.replace("FRICO_NATIVE_ALL_LD_OK=1\n", "FRICO_NATIVE_ALL_LD_OK=1\n" + overlay_tail)
            svc_states = (
                "FRICO_NATIVE_SYSUSERS_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_SYSUSERS_SUB_STATE=exited\n"
                "FRICO_NATIVE_SYSUSERS_RESULT=success\n"
                "FRICO_NATIVE_SYSUSERS_EXIT_STATUS=0\n"
                "FRICO_NATIVE_LDCONFIG_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_LDCONFIG_SUB_STATE=exited\n"
                "FRICO_NATIVE_LDCONFIG_RESULT=success\n"
                "FRICO_NATIVE_LDCONFIG_EXIT_STATUS=0\n"
                "FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_RANDOMSEED_SUB_STATE=exited\n"
                "FRICO_NATIVE_RANDOMSEED_RESULT=success\n"
                "FRICO_NATIVE_RANDOMSEED_EXIT_STATUS=0\n"
                "FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_DBUSSOCK_SUB_STATE=running\n"
                "FRICO_NATIVE_DBUSSOCK_RESULT=success\n"
                "FRICO_NATIVE_DBUSSOCK_EXIT_STATUS=\n"
                "FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_DBUSBROKER_SUB_STATE=running\n"
                "FRICO_NATIVE_DBUSBROKER_RESULT=success\n"
                "FRICO_NATIVE_DBUSBROKER_EXIT_STATUS=0\n"
                f"FRICO_NATIVE_LOGIND_ACTIVE_STATE={'active' if 'org.freedesktop.login1' in dbus_names else 'inactive'}\n"
                f"FRICO_NATIVE_LOGIND_SUB_STATE={'running' if 'org.freedesktop.login1' in dbus_names else 'dead'}\n"
                "FRICO_NATIVE_LOGIND_RESULT=success\n"
                "FRICO_NATIVE_LOGIND_EXIT_STATUS=0\n"
                "FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE=active\n"
                "FRICO_NATIVE_UNPRIVSA_SUB_STATE=exited\n"
                "FRICO_NATIVE_UNPRIVSA_RESULT=success\n"
                "FRICO_NATIVE_UNPRIVSA_EXIT_STATUS=0\n"
            )
            c = c.replace("FRICO_NATIVE_FAILED_UNITS_BEGIN\n", svc_states + "FRICO_NATIVE_FAILED_UNITS_BEGIN\n")
            c = c.replace(
                "FRICO_NATIVE_FAILED_UNITS_END\n",
                "FRICO_NATIVE_FAILED_UNITS_END\nFRICO_NATIVE_FAILED_UNITS_RC=0\n",
            )
            if extra_failed:
                extra_lines = "".join(f"  {u} loaded failed failed\n" for u in extra_failed)
                c = c.replace("FRICO_NATIVE_FAILED_UNITS_END\n", extra_lines + "FRICO_NATIVE_FAILED_UNITS_END\n")
            if probe_mode == "force-fail":
                c = c.replace("FRICO_VM_PROBE_MODE=normal", "FRICO_VM_PROBE_MODE=force-fail")
                c = c.replace("FRICO_VM_RESULT=PASS", "FRICO_VM_FORCED_FAILURE=1\nFRICO_VM_RESULT=FAIL")
            for k, v in (overrides or {}).items():
                c = re.sub(rf"(?m)^{re.escape(k)}=.*$", f"{k}={v}", c)
            return c

        caps = {
            "has_native_systemd": True,
            "has_mount_binary": True,
            "has_empty_machine_id_mountpoint": True,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": True,
            "has_dbus_system_bus": True,
            "has_mutable_boot_tools": True,
            "has_systemd_dbus_policies": True,
        }
        # 1. Full valid overlay boot passes with accurate systemd1/login1 reporting & no identifier leaks
        ok_console = build_overlay_console()
        parsed_ok, checks, failures, _, unexp, _, _, _ = evaluate_native_boot_console(
            ok_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertEqual(failures, (), f"Unexpected overlay failures: {failures}")
        self.assertEqual(unexp, ())
        for req_check in (
            "ephemeral_overlay_and_lower_ro_ext4",
            "lower_ro_disk_write_blocked",
            "ephemeral_overlay_ram_writable",
            "systemd_sysusers_active",
            "ldconfig_cache_generated",
            "systemd_random_seed_active",
            "system_dbus_method_verified",
            "system_dbus_systemd1_query_verified",
            "system_dbus_login1_query_verified",
            "systemd_logind_healthy",
            "unprivileged_standalone_service_ran",
            "standalone_helper_check_blocked",
            "unexpected_failed_units_absent",
            "native_ext4_byte_identical_after_boot",
        ):
            self.assertTrue(checks.get(req_check), f"Expected {req_check} True")

        _, _, svc_summary = evaluate_ephemeral_overlay_services(parsed_ok, caps)
        self.assertEqual(
            svc_summary["dbus_list_names"]["well_known_names"],
            ["org.freedesktop.DBus", "org.freedesktop.login1", "org.freedesktop.systemd1"],
        )
        self.assertEqual(svc_summary["dbus_list_names"]["unique_connection_count"], 2)
        self.assertTrue(svc_summary["systemd1_bus_name_present"])
        self.assertTrue(svc_summary["login1_bus_name_present"])
        self.assertTrue(svc_summary["systemd_logind"]["requested_by_target"])
        self.assertTrue(svc_summary["systemd_logind"]["healthy"])
        # Privacy: no raw ephemeral connection IDs (:1.x) or 32-hex IDs in structured summary
        summary_json = json.dumps(svc_summary)
        self.assertNotIn(":1.0", summary_json)
        self.assertNotIn(":1.4", summary_json)

        # Verify parse_dbus_list_names surfaces systemd1/login1 when present on future profiles
        dbus_with_sd = parse_dbus_list_names(
            'method return sender=org.freedesktop.DBus\n'
            '   string "org.freedesktop.DBus"\n'
            '   string "org.freedesktop.systemd1"\n'
            '   string "org.freedesktop.login1"\n'
            '   string ":1.2"\n'
        )
        self.assertTrue(dbus_with_sd["method_return"])
        self.assertEqual(
            dbus_with_sd["well_known_names"],
            ("org.freedesktop.DBus", "org.freedesktop.login1", "org.freedesktop.systemd1"),
        )
        self.assertEqual(dbus_with_sd["unique_connection_count"], 1)

        for policies, names, systemd1_status, login1_status in (
            ({}, ("org.freedesktop.DBus",), "untested", "untested"),
            (
                {"org.freedesktop.systemd1": True},
                ("org.freedesktop.DBus", "org.freedesktop.systemd1"),
                "verified", "untested",
            ),
            (
                {"org.freedesktop.login1": True},
                ("org.freedesktop.DBus", "org.freedesktop.login1"),
                "untested", "verified",
            ),
        ):
            with self.subTest(policies=policies):
                partial_console = build_overlay_console(dbus_names=names)
                partial_caps = dict(caps, has_systemd_dbus_policies=False, systemd_dbus_policies=policies)
                partial_parsed, partial_checks, partial_failures, gaps, _, _, _, _ = evaluate_native_boot_console(
                    partial_console,
                    nonce="frico-natnonce",
                    handshake_sent=True,
                    qemu_exit_code=0,
                    timed_out=False,
                    ext4_sha256_before=ext4_sha,
                    ext4_sha256_after=ext4_sha,
                    ext4_size_before=281018368,
                    ext4_size_after=281018368,
                    profile_capabilities=partial_caps,
                    expected_guest_digests=exp_digests,
                    ld_list_targets=ld_targets,
                    ephemeral_overlay=True,
                )
                self.assertEqual(partial_failures, ())
                self.assertTrue(partial_checks["system_dbus_method_verified"])
                _, _, partial_summary = evaluate_ephemeral_overlay_services(partial_parsed, partial_caps)
                queries = partial_summary["system_dbus_service_queries"]
                self.assertEqual(queries["systemd1"]["status"], systemd1_status)
                self.assertEqual(queries["login1"]["status"], login1_status)
                gap = next(g["detail"] for g in gaps if g["gap"] == "system_dbus_services_untested")
                for service, query in queries.items():
                    self.assertEqual(query["bus_name"] in gap, query["status"] == "untested")
                    self.assertEqual(f"system_dbus_{service}_query_verified" in partial_checks, query["status"] == "verified")

        # 2. Negative controls: every invariant and zero-masking rule must fail closed
        neg_cases = [
            ("lower_mounted_rw", build_overlay_console(overrides={"FRICO_NATIVE_LOWER_OPTS": "rw,relatime"}), "ephemeral_overlay_and_lower_ro_ext4"),
            ("upper_not_empty", build_overlay_console(overrides={"FRICO_NATIVE_OVERLAY_UPPER_EMPTY": "0"}), "ephemeral_overlay_and_lower_ro_ext4"),
            ("lower_write_succeeded", build_overlay_console(overrides={"FRICO_NATIVE_LOWER_WRITE_RC": "0"}), "lower_ro_disk_write_blocked"),
            ("overlay_ram_not_writable", build_overlay_console(overrides={"FRICO_NATIVE_OVERLAY_WRITE_RC": "1"}), "ephemeral_overlay_ram_writable"),
            ("sysusers_no_dbus_user", build_overlay_console(overrides={"FRICO_NATIVE_SYSUSERS_DBUS_PRESENT": "0"}), "systemd_sysusers_active"),
            ("ldconfig_empty_cache", build_overlay_console(overrides={"FRICO_NATIVE_LD_SO_CACHE_SIZE": "0"}), "ldconfig_cache_generated"),
            ("ldconfig_failed_unmasked", build_overlay_console(extra_failed=("ldconfig.service",)), "unexpected_failed_units_absent"),
            ("random_seed_zero_bytes", build_overlay_console(overrides={"FRICO_NATIVE_RANDOM_SEED_SIZE": "0"}), "systemd_random_seed_active"),
            ("random_seed_failed_unmasked", build_overlay_console(extra_failed=("systemd-random-seed.service",)), "unexpected_failed_units_absent"),
            ("logind_failed_unmasked", build_overlay_console(extra_failed=("systemd-logind.service",)), "unexpected_failed_units_absent"),
            ("failed_units_query_failed", build_overlay_console(overrides={"FRICO_NATIVE_FAILED_UNITS_RC": "1"}), "unexpected_failed_units_absent"),
            ("logind_inactive", build_overlay_console(overrides={"FRICO_NATIVE_LOGIND_ACTIVE_STATE": "inactive"}), "systemd_logind_healthy"),
            ("dbus_broker_not_running", build_overlay_console(overrides={"FRICO_NATIVE_DBUSBROKER_SUB_STATE": "failed"}), "system_dbus_method_verified"),
            ("dbus_missing_well_known", build_overlay_console(dbus_names=(":1.0",)), "system_dbus_method_verified"),
            ("systemd1_name_missing", build_overlay_console(dbus_names=("org.freedesktop.DBus", "org.freedesktop.login1")), "system_dbus_systemd1_query_verified"),
            ("login1_listed_but_unqueried", build_overlay_console(omit_queries=("login1",)), "system_dbus_login1_query_verified"),
            ("systemd1_wrong_reply", build_overlay_console(overrides={"FRICO_NATIVE_SYSTEMD1_REPLY_VALID": "0"}), "system_dbus_systemd1_query_verified"),
            ("login1_query_failed", build_overlay_console(overrides={"FRICO_NATIVE_LOGIN1_QUERY_RC": "1"}), "system_dbus_login1_query_verified"),
            ("unpriv_running_as_root", build_overlay_console(overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO": "0"}), "unprivileged_standalone_service_ran"),
            ("unpriv_xdg_bad_mode", build_overlay_console(overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE": "755"}), "unprivileged_standalone_service_ran"),
            ("unpriv_xdg_symlink", build_overlay_console(overrides={"FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK": "1"}), "unprivileged_standalone_service_ran"),
            (
                "standalone_ordinary_user_false",
                build_overlay_console(
                    sc_json=unpriv_sc_json.replace(
                        '{"check": "ordinary_user", "ok": true', '{"check": "ordinary_user", "ok": false'
                    )
                ),
                "standalone_helper_check_blocked",
            ),
            (
                "standalone_runtime_dir_false",
                build_overlay_console(
                    sc_json=unpriv_sc_json.replace(
                        '{"check": "runtime_dir", "ok": true', '{"check": "runtime_dir", "ok": false'
                    )
                ),
                "standalone_helper_check_blocked",
            ),
        ]
        for label, neg_con, expected_fail_check in neg_cases:
            _, n_ch, n_fl, _, _, _, _, _ = evaluate_native_boot_console(
                neg_con,
                nonce="frico-natnonce",
                handshake_sent=True,
                qemu_exit_code=0,
                timed_out=False,
                ext4_sha256_before=ext4_sha,
                ext4_sha256_after=ext4_sha,
                ext4_size_before=281018368,
                ext4_size_after=281018368,
                profile_capabilities=caps,
                expected_guest_digests=exp_digests,
                ld_list_targets=ld_targets,
                ephemeral_overlay=True,
            )
            self.assertFalse(n_ch.get(expected_fail_check), f"Case {label!r} should fail {expected_fail_check}")
            self.assertTrue(n_fl, f"Case {label!r} must record failure details")

        # 3. Forced negative control & disk mutation detection in overlay mode
        ff_con = build_overlay_console(
            probe_mode="force-fail",
            extra_failed=("frico-native-probe.service",),
        )
        _, ff_ch, _, _, ff_unexp, _, _, _ = evaluate_native_boot_console(
            ff_con,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertFalse(ff_ch["guest_probe_result_pass"])
        self.assertTrue(ff_ch["clean_systemd_poweroff"])
        self.assertTrue(ff_ch["native_ext4_byte_identical_after_boot"])
        self.assertEqual(ff_unexp, ())

        _, mut_ch, _, _, _, _, _, _ = evaluate_native_boot_console(
            ok_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after="e" * 64,
            ext4_size_before=281018368,
            ext4_size_after=281018368,
            profile_capabilities=caps,
            expected_guest_digests=exp_digests,
            ld_list_targets=ld_targets,
            ephemeral_overlay=True,
        )
        self.assertFalse(mut_ch["native_ext4_byte_identical_after_boot"])

    def test_verified_dsp_helper_independent_mixed_legacy_and_tamper_rejected(self) -> None:
        dsp_asset = _import_frico_target_dsp_helper_asset()
        dsp_bytes, dsp_sha = dsp_asset.load_trusted_dsp_runtime_payload()
        ss = _import_frico_target_standalone_session()
        helper_bytes = ss.render_standalone_helper().encode("utf-8")
        unit_bytes = ss.render_standalone_user_unit().encode("utf-8")
        helper_sha = hashlib.sha256(helper_bytes).hexdigest()
        unit_sha = hashlib.sha256(unit_bytes).hexdigest()

        libexec_dir: dict[str, object] = {
            "path": "/" + STANDALONE_LIBEXEC_DIR,
            "kind": "dir",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
        }
        valid_dsp: dict[str, object] = {
            "path": "/" + DSP_HELPER_REL,
            "kind": "file",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
            "size": len(dsp_bytes),
            "sha256": dsp_sha,
        }
        valid_sa_helper: dict[str, object] = {
            "path": "/" + STANDALONE_HELPER_REL,
            "kind": "file",
            "mode": "0755",
            "uid": 0,
            "gid": 0,
            "size": len(helper_bytes),
            "sha256": helper_sha,
        }
        valid_sa_unit: dict[str, object] = {
            "path": "/" + STANDALONE_UNIT_REL,
            "kind": "file",
            "mode": "0644",
            "uid": 0,
            "gid": 0,
            "size": len(unit_bytes),
            "sha256": unit_sha,
        }

        # 1. Legacy disk (no DSP helper, no standalone pair) passes and stays lazy (never reads dsp_runtime.py)
        man_legacy = _make_clean_ext4_manifest(with_mount_bin=True, with_empty_machine_id=True)
        with mock.patch(
            "frico_vm.native_boot._import_frico_target_dsp_helper_asset",
            side_effect=AssertionError("Legacy disk must not load dsp_helper_asset"),
        ):
            l_errs, l_caps, l_digests, _, _ = audit_native_ext4_manifest(man_legacy)
        self.assertEqual(l_errs, [])
        self.assertFalse(l_caps["has_dsp_runtime_helper"])
        self.assertFalse(l_caps["has_standalone_session"])
        self.assertNotIn(DSP_HELPER_REL, l_digests)

        # 2. Standalone-only disk (no DSP helper) remains supported and stays lazy
        man_sa_only = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[libexec_dir, valid_sa_helper, valid_sa_unit],
        )
        with mock.patch(
            "frico_vm.native_boot._import_frico_target_dsp_helper_asset",
            side_effect=AssertionError("Standalone-only disk must not load dsp_helper_asset"),
        ):
            so_errs, so_caps, so_digests, _, _ = audit_native_ext4_manifest(man_sa_only)
        self.assertEqual(so_errs, [])
        self.assertTrue(so_caps["has_standalone_session"])
        self.assertFalse(so_caps["has_dsp_runtime_helper"])
        self.assertNotIn(DSP_HELPER_REL, so_digests)

        # 3. Non-standalone DSP-only disk passes cleanly without standalone unit/checks
        man_dsp_only = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[libexec_dir, valid_dsp],
        )
        d_errs, d_caps, d_digests, _, d_gaps = audit_native_ext4_manifest(man_dsp_only)
        self.assertEqual(d_errs, [], f"Expected DSP-only disk to pass, got: {d_errs}")
        self.assertTrue(d_caps["has_dsp_runtime_helper"])
        self.assertFalse(d_caps["has_standalone_session"])
        self.assertEqual(d_digests[DSP_HELPER_REL], dsp_sha)
        self.assertNotIn(STANDALONE_HELPER_REL, d_digests)
        self.assertNotIn(STANDALONE_UNIT_REL, d_digests)
        self.assertNotIn("missing_python3_for_standalone_helper", {g["gap"] for g in d_gaps})

        # size_bytes alias also accepted when exact
        dsp_size_bytes = {k: v for k, v in valid_dsp.items() if k != "size"}
        dsp_size_bytes["size_bytes"] = len(dsp_bytes)
        dsb_errs, dsb_caps, _, _, _ = audit_native_ext4_manifest(
            _make_clean_ext4_manifest(
                with_mount_bin=True,
                with_empty_machine_id=True,
                extra_entries=[libexec_dir, dsp_size_bytes],
            )
        )
        self.assertEqual(dsb_errs, [])
        self.assertTrue(dsb_caps["has_dsp_runtime_helper"])

        # 4. Mixed disk (verified DSP helper + verified standalone pair) passes cleanly
        man_mixed = _make_clean_ext4_manifest(
            with_mount_bin=True,
            with_empty_machine_id=True,
            extra_entries=[libexec_dir, valid_dsp, valid_sa_helper, valid_sa_unit],
        )
        m_errs, m_caps, m_digests, _, _ = audit_native_ext4_manifest(man_mixed)
        self.assertEqual(m_errs, [], f"Expected mixed DSP+standalone disk to pass, got: {m_errs}")
        self.assertTrue(m_caps["has_dsp_runtime_helper"])
        self.assertTrue(m_caps["has_standalone_session"])
        self.assertEqual(m_digests[DSP_HELPER_REL], dsp_sha)
        self.assertEqual(m_digests[STANDALONE_HELPER_REL], helper_sha)
        self.assertEqual(m_digests[STANDALONE_UNIT_REL], unit_sha)

        # 5. Tampered, forged, wrong-mode, wrong-type, wrong-size, missing-dir, unknown-neighbor,
        #    unpaired-standalone, and service-activation attempts all fail closed
        bad_dsp_cases: list[tuple[str, list[dict[str, object]], bool]] = [
            ("forged_dsp_sha", [libexec_dir, {**valid_dsp, "sha256": "0" * 64}], False),
            ("wrong_dsp_mode_0644", [libexec_dir, {**valid_dsp, "mode": "0644"}], False),
            ("wrong_dsp_mode_0777", [libexec_dir, {**valid_dsp, "mode": "0777"}], False),
            ("wrong_dsp_mode_4755", [libexec_dir, {**valid_dsp, "mode": "4755"}], False),
            (
                "missing_dsp_mode",
                [libexec_dir, {k: v for k, v in valid_dsp.items() if k != "mode"}],
                False,
            ),
            (
                "wrong_dsp_kind_symlink",
                [libexec_dir, {**valid_dsp, "kind": "symlink", "mode": "0777", "target": "/usr/bin/true"}],
                False,
            ),
            ("wrong_dsp_kind_dir", [libexec_dir, {**valid_dsp, "kind": "dir"}], False),
            ("wrong_dsp_size_int", [libexec_dir, {**valid_dsp, "size": len(dsp_bytes) - 1}], False),
            ("wrong_dsp_size_bool", [libexec_dir, {**valid_dsp, "size": True}], False),
            (
                "missing_dsp_size",
                [libexec_dir, {k: v for k, v in valid_dsp.items() if k != "size"}],
                False,
            ),
            ("wrong_dsp_uid", [libexec_dir, {**valid_dsp, "uid": 1000}], False),
            ("wrong_dsp_gid", [libexec_dir, {**valid_dsp, "gid": 1000}], False),
            ("missing_libexec_dir_entry", [valid_dsp], False),
            ("bad_libexec_dir_mode_0775", [{**libexec_dir, "mode": "0775"}, valid_dsp], False),
            (
                "bad_libexec_dir_symlink",
                [{"path": "/" + STANDALONE_LIBEXEC_DIR, "kind": "symlink", "mode": "0777", "target": "/tmp"}, valid_dsp],
                False,
            ),
            ("bad_libexec_dir_uid", [{**libexec_dir, "uid": 1000}, valid_dsp], False),
            ("bare_libexec_dir", [libexec_dir], False),
            (
                "unknown_neighbor_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {"path": "/usr/libexec/frico/unknown-helper", "kind": "file", "mode": "0755", "size": 10, "sha256": "e" * 64},
                ],
                False,
            ),
            (
                "dotfile_neighbor_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {"path": "/usr/libexec/frico/.hidden", "kind": "file", "mode": "0644", "size": 4, "sha256": "d" * 64},
                ],
                False,
            ),
            (
                "vm_test_helper_alongside_dsp",
                [
                    libexec_dir,
                    valid_dsp,
                    {"path": "/usr/libexec/frico/frico-vm-joint-probe.sh", "kind": "file", "mode": "0755", "size": 10, "sha256": "e" * 64},
                ],
                False,
            ),
            (
                "unknown_neighbor_alongside_mixed_pair",
                [
                    libexec_dir,
                    valid_dsp,
                    valid_sa_helper,
                    valid_sa_unit,
                    {"path": "/usr/libexec/frico/extra", "kind": "file", "mode": "0755", "size": 10, "sha256": "e" * 64},
                ],
                False,
            ),
            ("dsp_plus_unpaired_standalone_helper", [libexec_dir, valid_dsp, valid_sa_helper], True),
            ("dsp_plus_unpaired_standalone_unit", [libexec_dir, valid_dsp, valid_sa_unit], True),
            (
                "dsp_systemd_service_forbidden",
                [
                    libexec_dir,
                    valid_dsp,
                    {"path": "/usr/lib/systemd/system/pico4-dsp-runtime.service", "kind": "file", "mode": "0644", "size": 16, "sha256": "f" * 64},
                ],
                False,
            ),
            (
                "dsp_systemd_wants_forbidden",
                [
                    libexec_dir,
                    valid_dsp,
                    {"path": "/etc/systemd/system/multi-user.target.wants/pico4-dsp-runtime.service", "kind": "symlink", "mode": "0777", "target": "/usr/lib/systemd/system/pico4-dsp-runtime.service"},
                ],
                False,
            ),
        ]
        for label, extra, dsp_itself_valid in bad_dsp_cases:
            bad_man = _make_clean_ext4_manifest(
                with_mount_bin=True, with_empty_machine_id=True, extra_entries=extra
            )
            b_errs, b_caps, b_digests, _, _ = audit_native_ext4_manifest(bad_man)
            self.assertTrue(b_errs, f"Expected rejection for DSP case {label!r}")
            self.assertFalse(b_caps.get("has_standalone_session"), f"Case {label!r} must not mark standalone verified")
            if not dsp_itself_valid:
                self.assertFalse(b_caps.get("has_dsp_runtime_helper"), f"Case {label!r} must not mark DSP verified")
                self.assertNotIn(DSP_HELPER_REL, b_digests, f"Case {label!r} must not emit forged DSP digest")

        # 6. Loader error (e.g. sourceless/missing trusted dsp_runtime.py) fails closed cleanly
        with mock.patch.object(
            dsp_asset,
            "load_trusted_dsp_runtime_payload",
            side_effect=dsp_asset.DspHelperAssetError("synthetic missing source"),
        ):
            e_errs, e_caps, e_digests, _, _ = audit_native_ext4_manifest(man_dsp_only)
        self.assertTrue(any("synthetic missing source" in e for e in e_errs), f"Unexpected errors: {e_errs}")
        self.assertFalse(e_caps["has_dsp_runtime_helper"])
        self.assertNotIn(DSP_HELPER_REL, e_digests)

    def test_dsp_helper_guest_shell_gate_and_console_digest_verification(self) -> None:
        dsp_asset = _import_frico_target_dsp_helper_asset()
        _, dsp_sha = dsp_asset.load_trusted_dsp_runtime_payload()
        ss = _import_frico_target_standalone_session()
        sa_helper_sha = hashlib.sha256(ss.render_standalone_helper().encode("utf-8")).hexdigest()
        sa_unit_sha = hashlib.sha256(ss.render_standalone_user_unit().encode("utf-8")).hexdigest()

        # 1. All 4 generated probe scripts pass bash -n and enforce exact helper allowlists without executing DSP helper
        scripts: dict[str, str] = {
            "legacy": render_native_guest_probe_script(
                expected_digest_paths=("usr/lib/systemd/systemd",),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=False,
                has_dsp_runtime_helper=False,
            ),
            "dsp_only": render_native_guest_probe_script(
                expected_digest_paths=("usr/lib/systemd/systemd", DSP_HELPER_REL),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=False,
                has_dsp_runtime_helper=True,
            ),
            "sa_only": render_native_guest_probe_script(
                expected_digest_paths=("usr/lib/systemd/systemd", STANDALONE_HELPER_REL, STANDALONE_UNIT_REL),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=True,
                has_dsp_runtime_helper=False,
            ),
            "mixed": render_native_guest_probe_script(
                expected_digest_paths=(
                    "usr/lib/systemd/systemd",
                    DSP_HELPER_REL,
                    STANDALONE_HELPER_REL,
                    STANDALONE_UNIT_REL,
                ),
                ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
                has_standalone_session=True,
                has_dsp_runtime_helper=True,
            ),
        }
        for label, script_text in scripts.items():
            chk = subprocess.run(
                ["bash", "-n"],
                input=script_text,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, f"bash -n failed for {label}: {chk.stderr}")
            # DSP helper must NEVER be executed in any guest probe script
            for line in script_text.splitlines():
                if DSP_HELPER_REL in line:
                    self.assertNotIn("LC_ALL=C /" + DSP_HELPER_REL, line)
                    self.assertFalse(line.strip().startswith("/" + DSP_HELPER_REL))

        self.assertNotIn("FRICO_NATIVE_DSP_HELPER_SHA256", scripts["legacy"])
        self.assertNotIn("FRICO_NATIVE_DSP_HELPER_SHA256", scripts["sa_only"])
        self.assertIn("FRICO_NATIVE_DSP_HELPER_SHA256", scripts["dsp_only"])
        self.assertIn("FRICO_NATIVE_DSP_HELPER_SHA256", scripts["mixed"])
        self.assertNotIn("FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN", scripts["dsp_only"])
        self.assertNotIn("pico4-monado-standalone --check", scripts["dsp_only"])
        self.assertIn(f"LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json", scripts["mixed"])

        # 2. Execute the actual generated cleanliness shell gate in bash against isolated synthetic root trees
        def run_clean_gate(script_text: str, root: Path) -> tuple[str, str]:
            m = re.search(
                r"(clean_root_ok=1\n.*?echo \"FRICO_NATIVE_ROOT_DIRTY_PATHS=[^\n]+\")",
                script_text,
                re.DOTALL,
            )
            self.assertIsNotNone(m, "Failed to locate cleanliness gate block in generated probe script")
            assert m is not None
            snippet = m.group(1)
            rewritten = (
                snippet.replace('"/usr/', '"$ROOT/usr/')
                .replace('"/etc/', '"$ROOT/etc/')
                .replace('"/init"', '"$ROOT/init"')
            )
            res = subprocess.run(
                ["bash", "-u", "-c", rewritten],
                env={"PATH": "/usr/bin:/bin", "ROOT": str(root)},
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Cleanliness snippet failed: {res.stderr}")
            kv = dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)
            return kv["FRICO_NATIVE_ROOT_CLEAN"], kv.get("FRICO_NATIVE_ROOT_DIRTY_PATHS", "")

        def write_exec(path: Path, mode: int = 0o755) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            os.chmod(path, mode)

        with tempfile.TemporaryDirectory(prefix="frico-dsp-shell-gate-") as td:
            base = Path(td)

            # DSP-only clean tree -> clean=1
            r_dsp = base / "dsp-clean"
            (r_dsp / STANDALONE_LIBEXEC_DIR).mkdir(parents=True)
            os.chmod(r_dsp / STANDALONE_LIBEXEC_DIR, 0o755)
            write_exec(r_dsp / DSP_HELPER_REL, 0o755)
            self.assertEqual(run_clean_gate(scripts["dsp_only"], r_dsp)[0], "1")
            # Legacy and standalone-only scripts MUST reject that same tree
            self.assertEqual(run_clean_gate(scripts["legacy"], r_dsp)[0], "0")
            self.assertEqual(run_clean_gate(scripts["sa_only"], r_dsp)[0], "0")
            self.assertEqual(run_clean_gate(scripts["mixed"], r_dsp)[0], "0")

            # DSP-only negative mutations on disk -> clean=0
            for neg_name, mutate in (
                ("non_exec_0644", lambda p: os.chmod(p / DSP_HELPER_REL, 0o644)),
                ("writable_0775", lambda p: os.chmod(p / DSP_HELPER_REL, 0o775)),
                ("dir_mode_0700", lambda p: os.chmod(p / STANDALONE_LIBEXEC_DIR, 0o700)),
                ("unknown_neighbor", lambda p: write_exec(p / STANDALONE_LIBEXEC_DIR / "extra", 0o755)),
                ("dotfile_neighbor", lambda p: write_exec(p / STANDALONE_LIBEXEC_DIR / ".hidden", 0o644)),
                ("doubledot_neighbor", lambda p: write_exec(p / STANDALONE_LIBEXEC_DIR / "..hidden", 0o644)),
                ("unexpected_sa_helper", lambda p: write_exec(p / STANDALONE_HELPER_REL, 0o755)),
                ("unexpected_sa_unit", lambda p: write_exec(p / STANDALONE_UNIT_REL, 0o644)),
                (
                    "symlink_dsp_helper",
                    lambda p: (
                        (p / DSP_HELPER_REL).unlink(),
                        (p / DSP_HELPER_REL).symlink_to("/usr/bin/true"),
                    ),
                ),
            ):
                r_neg = base / f"dsp-neg-{neg_name}"
                (r_neg / STANDALONE_LIBEXEC_DIR).mkdir(parents=True)
                os.chmod(r_neg / STANDALONE_LIBEXEC_DIR, 0o755)
                write_exec(r_neg / DSP_HELPER_REL, 0o755)
                mutate(r_neg)
                clean_val, _ = run_clean_gate(scripts["dsp_only"], r_neg)
                self.assertEqual(clean_val, "0", f"DSP-only shell gate must reject {neg_name}")

            # Mixed clean tree -> clean=1; adding dotfile or neighbor -> clean=0
            r_mix = base / "mixed-clean"
            (r_mix / STANDALONE_LIBEXEC_DIR).mkdir(parents=True)
            os.chmod(r_mix / STANDALONE_LIBEXEC_DIR, 0o755)
            write_exec(r_mix / DSP_HELPER_REL, 0o755)
            write_exec(r_mix / STANDALONE_HELPER_REL, 0o755)
            write_exec(r_mix / STANDALONE_UNIT_REL, 0o644)
            self.assertEqual(run_clean_gate(scripts["mixed"], r_mix)[0], "1")
            self.assertEqual(run_clean_gate(scripts["dsp_only"], r_mix)[0], "0")
            self.assertEqual(run_clean_gate(scripts["sa_only"], r_mix)[0], "0")
            write_exec(r_mix / STANDALONE_LIBEXEC_DIR / ".sneaky", 0o644)
            self.assertEqual(run_clean_gate(scripts["mixed"], r_mix)[0], "0")

            # Standalone-only clean tree -> clean=1; adding unexpected DSP helper -> clean=0
            r_sa = base / "sa-clean"
            (r_sa / STANDALONE_LIBEXEC_DIR).mkdir(parents=True)
            os.chmod(r_sa / STANDALONE_LIBEXEC_DIR, 0o755)
            write_exec(r_sa / STANDALONE_HELPER_REL, 0o755)
            write_exec(r_sa / STANDALONE_UNIT_REL, 0o644)
            self.assertEqual(run_clean_gate(scripts["sa_only"], r_sa)[0], "1")
            write_exec(r_sa / DSP_HELPER_REL, 0o755)
            self.assertEqual(run_clean_gate(scripts["sa_only"], r_sa)[0], "0")

        # 3. End-to-end console digest evaluation for DSP-only and mixed boots
        ext4_sha = "c" * 64
        base_console, exp_digests, _, ld_targets = _build_valid_native_console()
        caps_dsp_only = {
            "has_native_systemd": True,
            "has_mount_binary": False,
            "has_empty_machine_id_mountpoint": False,
            "has_ld_so_cache": False,
            "has_xr_extended_libs": True,
            "has_standalone_session": False,
            "has_dsp_runtime_helper": True,
        }
        dsp_digests = dict(exp_digests)
        dsp_digests[DSP_HELPER_REL] = dsp_sha
        dsp_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            f"FRICO_NATIVE_ALL_LD_OK=1\nFRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}\n",
        )
        _, ch_dsp, fl_dsp, _, _, _, _, _ = evaluate_native_boot_console(
            dsp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_dsp_only,
            expected_guest_digests=dsp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_dsp, (), f"Unexpected DSP-only console failures: {fl_dsp}")
        self.assertTrue(ch_dsp["native_file_digests_match_manifest"])
        self.assertNotIn("standalone_helper_check_blocked", ch_dsp)

        # Tampered DSP digest in guest console MUST fail native_file_digests_match_manifest
        bad_dsp_console = dsp_console.replace(
            f"FRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}",
            f"FRICO_NATIVE_DSP_HELPER_SHA256={'0' * 64}",
        )
        _, ch_bad_dsp, fl_bad_dsp, _, _, _, _, _ = evaluate_native_boot_console(
            bad_dsp_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_dsp_only,
            expected_guest_digests=dsp_digests,
            ld_list_targets=ld_targets,
        )
        self.assertFalse(ch_bad_dsp["native_file_digests_match_manifest"])
        self.assertTrue(any(DSP_HELPER_REL in item for item in fl_bad_dsp))

        # Mixed DSP + standalone console verifies all 3 helper digests plus standalone --check
        valid_sc_json = json.dumps(
            {
                "schema_version": 1,
                "ready": False,
                "proves_runtime_rendering_or_tracking": False,
                "proves_physical_thermal_or_battery_safety": False,
                "exec_wrapper": "/usr/libexec/pico4/monado-service",
                "checks": [
                    {"check": "ordinary_user", "ok": False, "detail": "root"},
                    {"check": "board_identity", "ok": False, "detail": "qemu virt"},
                ],
            }
        )
        mixed_digests = dict(dsp_digests)
        mixed_digests[STANDALONE_HELPER_REL] = sa_helper_sha
        mixed_digests[STANDALONE_UNIT_REL] = sa_unit_sha
        mixed_console = base_console.replace(
            "FRICO_NATIVE_ALL_LD_OK=1\n",
            "FRICO_NATIVE_ALL_LD_OK=1\n"
            f"FRICO_NATIVE_DSP_HELPER_SHA256={dsp_sha}\n"
            f"FRICO_NATIVE_STANDALONE_HELPER_SHA256={sa_helper_sha}\n"
            f"FRICO_NATIVE_STANDALONE_UNIT_SHA256={sa_unit_sha}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN\n"
            f"{valid_sc_json}\n"
            "FRICO_NATIVE_STANDALONE_CHECK_JSON_END\n"
            "FRICO_NATIVE_STANDALONE_CHECK_RC=2\n",
        )
        caps_mixed = dict(caps_dsp_only, has_standalone_session=True)
        _, ch_mix, fl_mix, _, _, _, _, _ = evaluate_native_boot_console(
            mixed_console,
            nonce="frico-natnonce",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            ext4_sha256_before=ext4_sha,
            ext4_sha256_after=ext4_sha,
            ext4_size_before=155189248,
            ext4_size_after=155189248,
            profile_capabilities=caps_mixed,
            expected_guest_digests=mixed_digests,
            ld_list_targets=ld_targets,
        )
        self.assertEqual(fl_mix, (), f"Unexpected mixed console failures: {fl_mix}")
        self.assertTrue(ch_mix["native_file_digests_match_manifest"])
        self.assertTrue(ch_mix["standalone_helper_check_blocked"])


if __name__ == "__main__":
    unittest.main()
