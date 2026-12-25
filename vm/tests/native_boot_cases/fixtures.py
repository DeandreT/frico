# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic manifests and console transcripts for native boot verification."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json

from frico_vm.native_boot import (
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NATIVE_SYSTEMD_PATH,
    REQUIRED_NATIVE_ROOT_PATHS,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
    audit_native_ext4_manifest,
)


def _make_clean_ext4_manifest(
    *,
    xr_extended: bool = True,
    with_mount_bin: bool = False,
    with_empty_machine_id: bool = False,
    with_manager_profile: bool = True,
    extra_entries: Sequence[Mapping[str, object]] | None = None,
    drop_paths: set[str] | None = None,
) -> dict[str, object]:
    entries: list[Mapping[str, object]] = []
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
        entries.append(
            {"path": "/" + rel, "kind": "symlink", "mode": "0777", "target": target}
        )

    for p in REQUIRED_NATIVE_ROOT_PATHS:
        if p == "etc/os-release":
            add_link(p, "../usr/lib/os-release")
        else:
            add_file(p)
    for rel, _, req_always in NATIVE_KEY_DIGEST_CHECKS:
        if req_always:
            add_file(rel)
    add_link(
        "etc/openxr/1/active_runtime.json", "/usr/share/openxr/1/openxr_monado.json"
    )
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
    failed_units: Sequence[str] | None = None,
    missing_machine_id_ro: bool = True,
    etc_machine_id_present: str | int = "0",
    etc_machine_id_len: str | int = "0",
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
        lines.append(
            "System cannot boot: Missing /etc/machine-id and /etc is mounted read-only."
        )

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
        exp_monado = xr_diag.guest_contract()["expected_outcomes"][
            "monado_active_runtime"
        ]
        req_exts = [
            {"name": k, "version": v}
            for k, v in exp_monado["required_extensions"].items()
        ]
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
            "vit_version": list(ext_vit_version)
            if ext_vit_version is not None
            else [2, 0, 1],
            "found_vit_exports": list(bfacts["required_vit_exports"]),
            "loaded_objects": [
                f"/usr/lib/{s}" for s in bfacts["required_resolved_sonames"]
            ],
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
