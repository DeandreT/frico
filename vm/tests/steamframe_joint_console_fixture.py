# SPDX-License-Identifier: MIT
"""Synthetic console evidence for the joint Steam Frame tests."""

from __future__ import annotations

import json
from typing import TypedDict

from frico_vm.ext4_root import (
    JOINT_TARGET_KEY_CHECKS,
    _import_frico_steamframe,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
)
from frico_vm.manifest import DEFAULT_MANIFEST_PATH, load_manifest


class JointConsoleOverrides(TypedDict, total=False):
    monado_ext_count: int
    monado_create_res: str
    monado_runtime_avail: bool
    monado_rc: int
    monado_hmd_avail: bool
    monado_stderr: str
    monado_inject_mock_name: bool
    active_symlink: str
    libvulkan_sha: str
    monado_ldd_extra: str
    post_active_sha: str
    omitted_absent: str
    driver_probe_sha: str
    driver_init_called: bool
    driver_ifaces_override: list[str]
    driver_unsupported_rc: int
    driver_malformed_json: bool
    driver_rc: int
    vit_version: list[int]
    vit_exports_override: list[str]
    vit_tracking_called: bool
    vit_malformed_json: bool
    vit_rc: int
    monado_svc_ld_extra: str
    monado_svc_ld_stderr: str
    monado_svc_omit_soname: str
    monado_svc_ld_rc: int


def _build_valid_joint_console(
    *,
    nonce: str = "frico-testnonce",
    uname_r: str = "7.2.0-pico4",
    proc_ver: str = "Linux version 7.2.0-pico4 (overpressure@pico4) #dc26a086d974",
    root_fstype: str = "ext4",
    root_opts: str = "ro,relatime,ro,norecovery",
    root_write_rc: str = "1",
    run_fstype: str = "tmpfs",
    omitted_absent: str = "1",
    result: str = "PASS",
    forced_fail: bool = False,
    target_digests: dict[str, str] | None = None,
    active_symlink: str = "/usr/share/openxr/1/openxr_monado.json",
    post_active_sha: str | None = None,
    libvulkan_sha: str | None = None,
    monado_ldd_extra: str = "",
    monado_ext_count: int = 46,
    monado_create_res: str = "XR_ERROR_RUNTIME_FAILURE",
    monado_runtime_avail: bool = False,
    monado_hmd_avail: bool = False,
    monado_rc: int = 1,
    monado_stderr: str = (
        "ERROR [ipc_client_socket_connect] Failed to connect to socket /run/frico-vm-xr-empty-run/monado_comp_ipc\n"
        'ERROR [ipc_client_connection_init] Please make sure "monado-service" is running\n'
    ),
    monado_inject_mock_name: bool = False,
    enable_driver_smoke: bool = False,
    driver_probe_sha: str | None = None,
    driver_init_called: bool = False,
    driver_ifaces_override: list[str] | None = None,
    driver_unsupported_rc: int = 105,
    driver_rc: int = 0,
    driver_malformed_json: bool = False,
    vit_version: list[int] | None = None,
    vit_exports_override: list[str] | None = None,
    vit_tracking_called: bool = False,
    vit_rc: int = 0,
    vit_malformed_json: bool = False,
    monado_svc_ld_rc: int = 0,
    monado_svc_ld_extra: str = "",
    monado_svc_ld_stderr: str = "",
    monado_svc_omit_soname: str | None = None,
) -> tuple[str, dict[str, str], dict[str, str]]:
    manifest = load_manifest(DEFAULT_MANIFEST_PATH)
    sf_mod = _import_frico_steamframe()
    sf_manifest = sf_mod.load_systemd_manifest()
    xr_diag = _import_frico_xr_monado_diag()
    contract = xr_diag.guest_contract()
    exp_monado = contract["expected_outcomes"]["monado_active_runtime"]

    if target_digests is None:
        target_digests = {
            rel: f"{idx + 1:064x}"
            for idx, (rel, _, _) in enumerate(JOINT_TARGET_KEY_CHECKS)
        }
        target_digests["usr/share/frico/assembly-info.json"] = "a" * 64

    if libvulkan_sha is None:
        for gf in contract["required_guest_files"]:
            if gf.get("guest_path") == "/usr/lib/libvulkan.so.1.4.328":
                libvulkan_sha = gf["expected_digest"]["sha256"]
                break
    assert libvulkan_sha is not None

    fixture_digests = {
        "usr/bin/frico-xr-probe": "b" * 64,
        "usr/lib/libfrico_mock_openxr_runtime.so": "c" * 64,
    }
    assert manifest.xr_profile is not None
    xmd = manifest.xr_profile.expected_member_digests
    xf = manifest.xr_profile.expected_guest_xr_facts

    pos_json = {
        "loader": {"available": True, "mode": "dlopen", "status": "ok"},
        "runtime": {
            "available": True,
            "name": xf["expected_runtime_name"],
            "version": xf["expected_runtime_version"],
            "negotiated_api_version": xf["expected_negotiated_api_version"],
        },
        "hmd": {
            "available": True,
            "tracking_capabilities": {
                "orientation_tracking": True,
                "position_tracking": True,
                "hand_tracking_supported": True,
                "eye_gaze_interaction_supported": True,
            },
        },
        "stereo_view_configuration": {
            "available": True,
            "view_count": xf["expected_view_count"],
            "views": [
                {
                    "recommended_image_rect_width": xf["expected_recommended_width"],
                    "recommended_image_rect_height": xf["expected_recommended_height"],
                },
                {
                    "recommended_image_rect_width": xf["expected_recommended_width"],
                    "recommended_image_rect_height": xf["expected_recommended_height"],
                },
            ],
        },
        "display_refresh_rate": {
            "query_status": "enumerated_headless",
            "supported_rates_hz": xf["expected_refresh_rates_hz"],
        },
        "interaction_profile_checks": {
            "profiles": [
                {"profile": p, "status": "accepted"}
                for p in xf["expected_accepted_profiles"]
            ]
        },
        "validation_scope": {
            "privacy_and_safety": {"read_only_no_settings_changes": True}
        },
    }

    neg_json = {
        "loader": {"available": True, "mode": "dlopen", "status": "ok"},
        "runtime": {
            "available": False,
            "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
        },
        "hmd": {"available": False},
        "display_refresh_rate": {"query_status": "skipped_no_runtime"},
    }

    req_exts = [
        {"name": k, "version": v} for k, v in exp_monado["required_extensions"].items()
    ]
    while len(req_exts) < monado_ext_count:
        req_exts.append({"name": f"XR_EXTRA_TEST_{len(req_exts)}", "version": 1})
    req_exts = req_exts[:monado_ext_count]

    monado_json: dict[str, object] = {
        "loader": {"available": True, "mode": "dlopen", "status": "ok"},
        "runtime": {
            "available": monado_runtime_avail,
            "name": "Frico Mock SteamFrame Ref" if monado_inject_mock_name else None,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": monado_create_res,
        },
        "hmd": {"available": monado_hmd_avail},
        "extensions": {"total_count": monado_ext_count, "all": req_exts},
        "display_refresh_rate": {"query_status": "skipped_no_runtime"},
    }

    sf_md = sf_manifest.expected_member_digests
    lines = [
        "\x1b[0;1;39msystemd 257.7-2.2-arch running in system mode (+PAM +AUDIT)\x1b[0m",
        "Welcome to SteamOS!",
        "FRICO_SF_OK_SERVICE_START=1",
        "FRICO_SF_UNAME_S=Linux",
        "FRICO_SF_UNAME_M=aarch64",
        f"FRICO_SF_UNAME_R={uname_r}",
        "FRICO_SF_PAGESIZE=4096",
        "FRICO_SF_LONG_BIT=64",
        "FRICO_SF_GLIBC_CONF=glibc 2.42",
        "FRICO_SF_PID1_COMM=systemd",
        "FRICO_SF_PID1_EXE=/usr/lib/systemd/systemd",
        "FRICO_SF_OS_ID=steamos",
        "FRICO_SF_OS_CODENAME=holo",
        "FRICO_SF_SYSTEMCTL_VERSION=systemd 257 (257.7-2.2-arch)",
        f"FRICO_SF_SYSTEMD_SHA256={sf_md['usr/lib/systemd/systemd'].sha256}",
        f"FRICO_SF_LIBSYSTEMD_SHA256={sf_md['usr/lib/libsystemd.so.0.40.0'].sha256}",
        f"FRICO_SF_LIBC_SHA256={sf_md['usr/lib/libc.so.6'].sha256}",
        "FRICO_SF_OK_SERVICE_RAN=1",
        "FRICO_SF_FAIL_SERVICE_RAN=1",
        "FRICO_SF_FAIL_SERVICE_INTENDED_RC=42",
        "FRICO_VM_JOINT_SERVICE_START=1",
        "FRICO_VM_SYSTEMD_INVOCATION_ID=1f86269f282f4d9fb253fd7dbeed1ffc",
        f"FRICO_VM_PROC_VERSION={proc_ver}",
        "FRICO_VM_CPU_ARCH=8",
        "FRICO_VM_BUSYBOX_BANNER=BusyBox v1.36.1-2.2 multi-call binary.",
        "FRICO_VM_EXT4_ROOT_MODE=1",
        f"FRICO_VM_ROOT_FSTYPE={root_fstype}",
        "FRICO_VM_ROOT_SOURCE=/dev/root",
        "FRICO_VM_ROOT_DEV_MAJMIN=259:0",
        "FRICO_VM_ROOT_BLOCK_DEV=nvme0n1",
        f"FRICO_VM_ROOT_OPTS={root_opts}",
        f"FRICO_VM_RUN_FSTYPE={run_fstype}",
        f"FRICO_VM_ROOT_WRITE_RC={root_write_rc}",
        f"FRICO_VM_BUSYBOX_SHA256={manifest.expected_member_digests['usr/bin/busybox'].sha256}",
        f"FRICO_VM_LIBM_SHA256={xmd['usr/lib/libm.so.6'].sha256}",
        f"FRICO_VM_LIBDL_SHA256={xmd['usr/lib/libdl.so.2'].sha256}",
        "FRICO_VM_ASSEMBLY_INFO_PRESENT=1",
        f"FRICO_VM_ASSEMBLY_INFO_SHA256={target_digests['usr/share/frico/assembly-info.json']}",
    ]
    for rel, fld, _ in JOINT_TARGET_KEY_CHECKS:
        lines.append(f"{fld}={target_digests[rel]}")
    lines.extend(
        [
            f"FRICO_VM_TARGET_OMITTED_ABSENT={omitted_absent}",
            "FRICO_VM_XR_ENABLED=1",
            "FRICO_VM_XR_SIMULATION_MODE=mock_openxr_runtime",
            f"FRICO_VM_XR_LOADER_SHA256={xmd['usr/lib/libopenxr_loader.so.1.1.53'].sha256}",
            f"FRICO_VM_XR_JSONCPP_SHA256={xmd['usr/lib/libjsoncpp.so.26'].sha256}",
            f"FRICO_VM_XR_LIBSTDCXX_SHA256={xmd['usr/lib/libstdc++.so.6.0.34'].sha256}",
            f"FRICO_VM_XR_LIBGCC_SHA256={xmd['usr/lib/libgcc_s.so.1'].sha256}",
            f"FRICO_VM_XR_LIBM_SHA256={xmd['usr/lib/libm.so.6'].sha256}",
            f"FRICO_VM_XR_LIBDL_SHA256={xmd['usr/lib/libdl.so.2'].sha256}",
            f"FRICO_VM_XR_PROBE_SHA256={fixture_digests['usr/bin/frico-xr-probe']}",
            f"FRICO_VM_XR_MOCK_SHA256={fixture_digests['usr/lib/libfrico_mock_openxr_runtime.so']}",
            "FRICO_VM_XR_LDD_LOADER_BEGIN",
            "  libjsoncpp.so.26 => /usr/lib/libjsoncpp.so.26",
            "  libstdc++.so.6 => /usr/lib/libstdc++.so.6",
            "  libgcc_s.so.1 => /usr/lib/libgcc_s.so.1",
            "  libm.so.6 => /usr/lib/libm.so.6",
            "  libc.so.6 => /usr/lib/libc.so.6",
            "  /usr/lib/ld-linux-aarch64.so.1",
            "FRICO_VM_XR_LDD_LOADER_END",
            "FRICO_VM_XR_LDD_PROBE_BEGIN",
            "  libc.so.6 => /usr/lib/libc.so.6",
            "  /usr/lib/ld-linux-aarch64.so.1",
            "FRICO_VM_XR_LDD_PROBE_END",
            "FRICO_VM_XR_POS_JSON_BEGIN",
            json.dumps(pos_json),
            "FRICO_VM_XR_POS_JSON_END",
            "FRICO_VM_XR_POS_RC=0",
            "FRICO_VM_XR_NEG_JSON_BEGIN",
            json.dumps(neg_json),
            "FRICO_VM_XR_NEG_JSON_END",
            "FRICO_VM_XR_NEG_RC=1",
            "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware",
            f"FRICO_VM_XR_MONADO_ACTIVE_LINK={active_symlink}",
            f"FRICO_VM_XR_LIBVULKAN_SHA256={libvulkan_sha}",
            "FRICO_VM_XR_LDD_MONADO_BEGIN",
            "  libvulkan.so.1 => /usr/lib/libvulkan.so.1",
            "  libstdc++.so.6 => /usr/lib/libstdc++.so.6",
            "  libm.so.6 => /usr/lib/libm.so.6",
            "  libgcc_s.so.1 => /usr/lib/libgcc_s.so.1",
            "  libc.so.6 => /usr/lib/libc.so.6",
            "  /usr/lib/ld-linux-aarch64.so.1",
            monado_ldd_extra,
            "FRICO_VM_XR_LDD_MONADO_END",
            "FRICO_VM_XR_MONADO_JSON_BEGIN",
            json.dumps(monado_json),
            "FRICO_VM_XR_MONADO_JSON_END",
            f"FRICO_VM_XR_MONADO_RC={monado_rc}",
            "FRICO_VM_XR_MONADO_STDERR_BEGIN",
            monado_stderr,
            "FRICO_VM_XR_MONADO_STDERR_END",
        ]
    )
    if enable_driver_smoke:
        drv_mod = _import_frico_xr_driver_smoke()
        drv_manifest = drv_mod.load_manifest()
        delta = drv_mod.load_service_basalt_delta()
        exp_drv_probe_sha = "f" * 64
        fixture_digests["usr/bin/frico-driver-smoke"] = exp_drv_probe_sha
        monado_svc_sha = delta.expected_member_digests["usr/bin/monado-service"].sha256
        basalt_sha = delta.expected_member_digests["usr/lib/libbasalt.so.2.0.1"].sha256
        target_digests["usr/bin/monado-service"] = monado_svc_sha
        target_digests["usr/lib/libbasalt.so.2.0.1"] = basalt_sha

        facts = drv_manifest.expected_smoke_facts
        bfacts = delta.expected_linkage_facts["basalt"]
        mfacts = delta.expected_linkage_facts["monado_service"]

        drv_json = {
            "ok": True,
            "init_called": driver_init_called,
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
            "unsupported_rc": driver_unsupported_rc,
            "reported_interface_versions": (
                list(driver_ifaces_override)
                if driver_ifaces_override is not None
                else list(facts["expected_interface_versions"])
            ),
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
            "tracking_api_called": vit_tracking_called,
            "machine": "aarch64",
            "page_size": 4096,
            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL",
            "vit_version_rc": 0,
            "vit_version": list(vit_version) if vit_version is not None else [2, 0, 1],
            "found_vit_exports": (
                list(vit_exports_override)
                if vit_exports_override is not None
                else list(bfacts["required_vit_exports"])
            ),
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
        ld_lines = [
            f"  {so} => /usr/lib/{so} (0x0000ffff80000000)"
            for so in mfacts["required_resolved_sonames"]
            if so != monado_svc_omit_soname
        ]
        ld_lines.append("  /usr/lib/ld-linux-aarch64.so.1 (0x0000ffff90000000)")
        if monado_svc_ld_extra:
            ld_lines.append(monado_svc_ld_extra)

        lines.extend(
            [
                "FRICO_VM_XR_DRIVER_ENABLED=1",
                f"FRICO_VM_XR_DRIVER_PROBE_SHA256={driver_probe_sha or exp_drv_probe_sha}",
                f"FRICO_VM_XR_MONADO_SERVICE_SHA256={monado_svc_sha}",
                f"FRICO_VM_XR_BASALT_SHA256={basalt_sha}",
                "FRICO_VM_XR_DRIVER_JSON_BEGIN",
                "{bad json" if driver_malformed_json else json.dumps(drv_json),
                "FRICO_VM_XR_DRIVER_JSON_END",
                f"FRICO_VM_XR_DRIVER_RC={driver_rc}",
                "FRICO_VM_XR_VIT_JSON_BEGIN",
                "{bad json" if vit_malformed_json else json.dumps(vit_json),
                "FRICO_VM_XR_VIT_JSON_END",
                f"FRICO_VM_XR_VIT_RC={vit_rc}",
                "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN",
                *ld_lines,
                "FRICO_VM_XR_LDD_MONADO_SERVICE_END",
                f"FRICO_VM_XR_LDD_MONADO_SERVICE_RC={monado_svc_ld_rc}",
                "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN",
                monado_svc_ld_stderr,
                "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END",
            ]
        )
    lines.extend(
        [
            f"FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256={post_active_sha or target_digests['etc/openxr/1/active_runtime.json']}",
            "FRICO_VM_HANDSHAKE_READY",
            f"FRICO_VM_HANDSHAKE_PONG={nonce}",
            f"FRICO_VM_PROBE_MODE={'force-fail' if forced_fail else 'normal'}",
        ]
    )
    if forced_fail:
        lines.append("FRICO_VM_FORCED_FAILURE=1")
    lines.extend(
        [
            f"FRICO_VM_RESULT={result}",
            "FRICO_VM_JOINT_SERVICE_RAN=1",
            "FRICO_SF_OK_IS_ACTIVE=active",
            "FRICO_SF_OK_ACTIVE_STATE=active",
            "FRICO_SF_OK_SUB_STATE=exited",
            "FRICO_SF_OK_RESULT=success",
            "FRICO_SF_OK_EXIT_STATUS=0",
            "FRICO_SF_FAIL_IS_FAILED=failed",
            "FRICO_SF_FAIL_ACTIVE_STATE=failed",
            "FRICO_SF_FAIL_SUB_STATE=failed",
            "FRICO_SF_FAIL_RESULT=exit-code",
            "FRICO_SF_FAIL_EXIT_STATUS=42",
            "FRICO_SF_REPORT_COMPLETE=1",
            "FRICO_SF_SHUTDOWN_REQUEST=1",
            "[    6.120000] reboot: Power down",
        ]
    )
    return "\n".join(lines) + "\n", target_digests, fixture_digests
