# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline regression tests for unmodified read-only Frico native filesystem QEMU boot checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from frico_vm.cli import main as cli_main
from frico_vm.native_boot import (
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NATIVE_SYSTEMD_PATH,
    REQUIRED_NATIVE_ROOT_PATHS,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    _import_frico_target_standalone_session,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
    audit_native_ext4_manifest,
    build_native_boot_qemu_command,
    evaluate_native_boot_console,
    evaluate_standalone_check_output,
    render_native_bootstrap_init_script,
    render_native_guest_probe_script,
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


if __name__ == "__main__":
    unittest.main()
