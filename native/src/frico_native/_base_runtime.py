# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline runtime and semantic prerequisites of the prepared base."""

from __future__ import annotations

from pathlib import Path
from types import ModuleType
from typing import Any

from ._base_health import _check_pipewire_abi
from ._base_integrations import (
    _evaluate_base_standalone_session_integration,
    _evaluate_base_wifi_integration,
)
from ._base_inventory import (
    MAX_BASE_ENTRIES,
    MAX_TOML_BYTES,
    NON_GPU_KEY_FIRMWARE_CHECK_PATHS,
    OPENXR_HIGHER_PRECEDENCE_PATHS,
    _BaseEntry,
    _load_repo_json,
    _probe_base_firmware_file,
    _read_regular_text_nofollow,
    _resolve_entry_in_base,
    _verify_confined_aarch64_elf,
)
from ._imports import import_frico_target, import_system_audio


def _check_runtime_prerequisites(
    entries: dict[str, _BaseEntry],
    rootfs_audit: dict[str, Any],
    *,
    base_abs: Path,
    dtb_path: Path | None,
    include_manager_profile: bool,
    include_standalone_session: bool,
    include_wifi: bool,
    include_audio: bool,
    target_dir: Path | None,
    audio_overlay_dir: Path | None,
    expected_target_manifest_sha256: str | None,
    expected_audio_manifest_sha256: str | None,
    require_pinned_audio_plugin: bool,
    scan_truncated: bool = False,
    max_base_entries: int = MAX_BASE_ENTRIES,
    escaping_symlink_paths: frozenset[str] = frozenset(),
    sf_manager: ModuleType,
    sf_elf: ModuleType,
    sys_vfs: ModuleType,
    sys_integrity: ModuleType,
) -> dict[str, Any]:
    """Check runtime prerequisites and semantic conflicts read-only against ``base_dir``."""
    basalt_delta = _load_repo_json("xr/driver/manifests/pico4_monado_basalt_delta.json")
    required_basalt_sonames: list[str] = list(
        ((basalt_delta.get("expected_linkage_facts") or {}).get("basalt") or {}).get(
            "required_resolved_sonames", []
        )
    )

    def _lib_ok(rel_path: str) -> bool:
        ok, _, _ = _verify_confined_aarch64_elf(
            entries, rel_path, sys_vfs, sf_elf, require_executable=False
        )
        return ok

    def _exec_check(
        rel_path: str, *, require_world_executable: bool = False
    ) -> tuple[bool, str | None, str]:
        return _verify_confined_aarch64_elf(
            entries,
            rel_path,
            sys_vfs,
            sf_elf,
            require_executable=True,
            require_world_executable=require_world_executable,
        )

    verified_turnip = any(
        icd.get("is_turnip_declared") and icd.get("status") == "verified_aarch64_elf"
        for icd in rootfs_audit.get("vulkan_icds", [])
    )

    basalt_present: list[str] = []
    basalt_missing: list[dict[str, str]] = []
    for soname in required_basalt_sonames:
        ok, _, detail = _verify_confined_aarch64_elf(
            entries, f"usr/lib/{soname}", sys_vfs, sf_elf, require_executable=False
        )
        if ok:
            basalt_present.append(soname)
        else:
            basalt_missing.append({"soname": soname, "detail": detail})

    nm_ok, _, nm_detail = _exec_check("usr/bin/NetworkManager")
    iwd_daemon_ok, _, iwd_detail = _exec_check("usr/lib/iwd/iwd")
    bluetoothd_ok, _, _ = _exec_check("usr/lib/bluetooth/bluetoothd")
    openxr_loader_ok = _lib_ok("usr/lib/libopenxr_loader.so.1")
    systemd_init_ok, _, _ = _exec_check("usr/lib/systemd/systemd")
    systemctl_ok, systemctl_res, systemctl_detail = _exec_check(
        "usr/bin/systemctl", require_world_executable=True
    )
    env_ok, env_res, env_detail = _exec_check(
        "usr/bin/env", require_world_executable=True
    )
    python3_ok, python3_res, python3_detail = _exec_check(
        "usr/bin/python3", require_world_executable=True
    )
    pipewire_ok, _, _ = _exec_check("usr/bin/pipewire")
    wireplumber_ok, _, _ = _exec_check("usr/bin/wireplumber")
    gamescope_ok, _, _ = _exec_check("usr/bin/gamescope")

    runtime_components: dict[str, dict[str, Any]] = {
        "glibc_aarch64_loader": {
            "present": _lib_ok("usr/lib/ld-linux-aarch64.so.1")
            and _lib_ok("usr/lib/libc.so.6"),
            "checked": ["/usr/lib/ld-linux-aarch64.so.1", "/usr/lib/libc.so.6"],
        },
        "systemd_init": {
            "present": systemd_init_ok,
            "checked": ["/usr/lib/systemd/systemd"],
        },
        "systemd_systemctl": {
            "present": systemctl_ok,
            "resolved_path": systemctl_res,
            "detail": systemctl_detail,
            "checked": ["/usr/bin/systemctl"],
        },
        "coreutils_env": {
            "present": env_ok,
            "resolved_path": env_res,
            "detail": env_detail,
            "checked": ["/usr/bin/env"],
        },
        "python3_runtime": {
            "present": python3_ok,
            "resolved_path": python3_res,
            "detail": python3_detail,
            "checked": ["/usr/bin/python3"],
        },
        "mesa_turnip_vulkan_icd": {
            "present": verified_turnip,
            "checked": [
                "verified aarch64 Freedreno/Turnip ICD ELF via frico_steamframe.audit_rootfs"
            ],
        },
        "openxr_loader": {
            "present": openxr_loader_ok,
            "checked": ["/usr/lib/libopenxr_loader.so.1"],
        },
        "pipewire_wireplumber": {
            "present": pipewire_ok and wireplumber_ok,
            "checked": ["/usr/bin/pipewire", "/usr/bin/wireplumber"],
        },
        "networkmanager_iwd_bluez": {
            "present": nm_ok and iwd_daemon_ok and bluetoothd_ok,
            "daemons": {
                "NetworkManager": nm_ok,
                "iwd": iwd_daemon_ok,
                "bluetoothd": bluetoothd_ok,
            },
            "checked": [
                "/usr/bin/NetworkManager",
                "/usr/lib/iwd/iwd",
                "/usr/lib/bluetooth/bluetoothd",
            ],
            "note": "Checks actual executable AArch64 daemon binaries only; CLI tools (iwctl, bluetoothctl) do not satisfy daemon checks.",
        },
        "gamescope": {
            "present": gamescope_ok,
            "checked": ["/usr/bin/gamescope"],
        },
        "basalt_opencv_runtime_libs": {
            "present": bool(required_basalt_sonames) and len(basalt_missing) == 0,
            "manifest_source": "xr/driver/manifests/pico4_monado_basalt_delta.json",
            "required_sonames": required_basalt_sonames,
            "verified_aarch64_sonames": basalt_present,
            "missing_or_invalid_sonames": basalt_missing,
        },
    }

    missing_runtime_components = sorted(
        k for k, v in runtime_components.items() if not v["present"]
    )

    # Semantic conflict checks
    semantic_conflicts: list[dict[str, Any]] = []

    shadowing_openxr = ["/" + p for p in OPENXR_HIGHER_PRECEDENCE_PATHS if p in entries]
    if shadowing_openxr:
        semantic_conflicts.append(
            {
                "id": "openxr_search_order_shadowing",
                "severity": "warning",
                "paths": shadowing_openxr,
                "detail": (
                    "Base rootfs defines higher-precedence OpenXR active_runtime manifest(s) that "
                    "shadow the overlay's /etc/openxr/1/active_runtime.json under Khronos loader search order."
                ),
            }
        )

    fdm_layers = sorted(
        "/" + p for p in entries if p.endswith("XrApiLayer_VALVE_fdm_injection.json")
    )
    if fdm_layers:
        semantic_conflicts.append(
            {
                "id": "steam_frame_foveation_layer_conflict",
                "severity": "warning",
                "paths": fdm_layers,
                "detail": (
                    "Base rootfs contains Valve Steam Frame eye-tracking foveation OpenXR layer "
                    "(XrApiLayer_VALVE_fdm_injection.json); standard PICO 4 has no eye tracking and "
                    "pico4-swapchain-usage documents a conflict with this layer."
                ),
            }
        )

    pipewire_spa_alsa_status = _check_pipewire_abi(
        entries, sys_vfs, sys_integrity, sf_elf
    )

    # SteamOS Manager /usr/share/steamos-manager/devices/*.toml offline DTB shadowing check
    sm_devices_prefix = f"{sf_manager.STEAMOS_MANAGER_DEVICES_DIR}/"
    base_manager_tomls: list[tuple[str, _BaseEntry]] = sorted(
        (path, ent)
        for path, ent in entries.items()
        if path.startswith(sm_devices_prefix)
        and "/" not in path[len(sm_devices_prefix) :]
        and path.endswith(".toml")
        and ent.kind == "file"
    )
    steamos_manager_comparison: dict[str, Any] = {
        "opt_in_manager_profile_included": include_manager_profile,
        "base_profile_files": ["/" + p for p, _ in base_manager_tomls],
        "existing_matching_base_profiles": [],
        "ambiguous_shadowing_with_opt_in_profile": False,
        "offline_match_scope": (
            "Offline TOML/FDT evaluation only; does NOT execute steamos-manager binary, D-Bus, or services."
        ),
        "manager_binary_executed": False,
    }
    if dtb_path is not None and base_manager_tomls:
        parsed_base_profiles: list[dict[str, Any]] = []
        for rel_p, ent in base_manager_tomls:
            txt = _read_regular_text_nofollow(ent.host_path, MAX_TOML_BYTES)
            if txt is None:
                continue
            parsed_base_profiles.append(
                sf_manager.validate_device_config_toml("/" + rel_p, txt)
            )
        if parsed_base_profiles:
            base_only_eval = sf_manager.evaluate_profiles_against_dtb(
                dtb_path, profiles=parsed_base_profiles
            )
            steamos_manager_comparison["existing_matching_base_profiles"] = (
                base_only_eval.get("matched_profiles", [])
            )
            if include_manager_profile:
                non_same_path = [
                    p
                    for p in parsed_base_profiles
                    if p.get("path") != f"/{sf_manager.PICO4_PROFILE_RELPATH}"
                ]
                frico_prof = sf_manager.validate_device_config_toml(
                    f"/{sf_manager.PICO4_PROFILE_RELPATH}",
                    sf_manager.render_pico4_identity_profile(),
                )
                combined_eval = sf_manager.evaluate_profiles_against_dtb(
                    dtb_path, profiles=[*non_same_path, frico_prof]
                )
                if combined_eval.get("ambiguous_shadowing"):
                    steamos_manager_comparison[
                        "ambiguous_shadowing_with_opt_in_profile"
                    ] = True
                    other_paths = [
                        m["profile_path"]
                        for m in combined_eval.get("matched_profiles", [])
                        if m.get("profile_path")
                        != f"/{sf_manager.PICO4_PROFILE_RELPATH}"
                    ]
                    semantic_conflicts.append(
                        {
                            "id": "steamos_manager_profile_shadowing",
                            "severity": "warning",
                            "paths": other_paths,
                            "detail": (
                                "Base rootfs already contains steamos-manager device profile(s) matching "
                                "this PICO 4 DTB. Because steamos-manager scans /usr/share/steamos-manager/devices/*.toml "
                                "in unsorted directory order (first match wins), adding pico-phoenix.toml "
                                "alongside them creates ambiguous shadowing."
                            ),
                        }
                    )

    # Device firmware informational check (presence only; never validates contents or signatures)
    target_catalog, _, _ = import_frico_target()
    adreno_fw = target_catalog.evaluate_adreno650_firmware_paths(
        lambda rel: _probe_base_firmware_file(
            entries, rel, sys_vfs, escaping_symlink_paths=escaping_symlink_paths
        )
    )
    present_fw: list[str] = list(adreno_fw["present_paths"])
    missing_fw: list[str] = list(adreno_fw["missing_paths"])
    for rel_fw in NON_GPU_KEY_FIRMWARE_CHECK_PATHS:
        fw_status, _, _ = _probe_base_firmware_file(
            entries, rel_fw, sys_vfs, escaping_symlink_paths=escaping_symlink_paths
        )
        if fw_status == "present":
            present_fw.append("/" + rel_fw)
        else:
            missing_fw.append("/" + rel_fw)

    # Actual ARM64 SteamVR binary indicator check (distinct from an empty /opt/steamvr directory)
    steamvr_dir_present = (
        "opt/steamvr" in entries and entries["opt/steamvr"].kind == "dir"
    )
    vrserver_ok, vrserver_res, vrserver_det = _verify_confined_aarch64_elf(
        entries,
        "opt/steamvr/bin/linuxarm64/vrserver",
        sys_vfs,
        sf_elf,
        require_executable=True,
    )
    vrcomp_ok, vrcomp_res, vrcomp_det = _verify_confined_aarch64_elf(
        entries,
        "opt/steamvr/bin/linuxarm64/vrcompositor",
        sys_vfs,
        sf_elf,
        require_executable=True,
    )
    steamxr_ent, _, _ = _resolve_entry_in_base(
        entries, "opt/steamvr/steamxr_linuxarm64.json", sys_vfs
    )
    steamxr_manifest_present = steamxr_ent is not None and steamxr_ent.kind == "file"

    has_verified_arm64_steamvr = vrserver_ok and vrcomp_ok
    if has_verified_arm64_steamvr:
        steamvr_status = "verified_arm64_steamvr_indicators"
    elif steamvr_dir_present or any(p.startswith("opt/steamvr/") for p in entries):
        steamvr_status = "incomplete_or_empty_directory"
    else:
        steamvr_status = "absent"

    owner_steamvr_check = {
        "status": steamvr_status,
        "directory_present": steamvr_dir_present,
        "arm64_vrserver": {
            "verified": vrserver_ok,
            "resolved_path": vrserver_res,
            "detail": vrserver_det,
        },
        "arm64_vrcompositor": {
            "verified": vrcomp_ok,
            "resolved_path": vrcomp_res,
            "detail": vrcomp_det,
        },
        "steamxr_manifest_present": steamxr_manifest_present,
        "binaries_executed": False,
    }

    wifi_integration, wifi_sem_conflicts = _evaluate_base_wifi_integration(
        entries,
        nm_ok=nm_ok,
        nm_detail=nm_detail,
        iwd_daemon_ok=iwd_daemon_ok,
        iwd_detail=iwd_detail,
        bluetoothd_ok=bluetoothd_ok,
        include_wifi=include_wifi,
        target_dir=target_dir,
        sys_vfs=sys_vfs,
    )
    semantic_conflicts.extend(wifi_sem_conflicts)

    standalone_integration, standalone_sem_conflicts = (
        _evaluate_base_standalone_session_integration(
            entries,
            verified_turnip=verified_turnip,
            openxr_loader_ok=openxr_loader_ok,
            basalt_libs_ok=runtime_components["basalt_opencv_runtime_libs"]["present"],
            systemctl_ok=systemctl_ok,
            systemctl_detail=systemctl_detail,
            env_ok=env_ok,
            env_detail=env_detail,
            python3_ok=python3_ok,
            python3_detail=python3_detail,
            include_standalone_session=include_standalone_session,
        )
    )
    semantic_conflicts.extend(standalone_sem_conflicts)

    audio_integration: dict[str, Any] | None = None
    audio_blocking_errors: list[str] = []
    if target_dir is not None:
        audio_mod = import_system_audio()
        audio_state = audio_mod.inspect_audio_integration_state(
            base_abs,
            target_dir,
            optin_overlay=audio_overlay_dir,
            expected_pico4_manifest_sha256=expected_target_manifest_sha256,
            expected_optin_manifest_sha256=expected_audio_manifest_sha256,
            require_pinned_plugin=require_pinned_audio_plugin,
        )
        missing_audio_cfgs = list(
            (audio_state.get("overlay_checks") or {}).get("pico4_configs_missing", [])
        )
        if include_audio:
            expected_status = (
                "selected" if audio_overlay_dir is not None else "staged-only"
            )
            if missing_audio_cfgs:
                audio_blocking_errors.append(
                    "--include-audio requires core PICO 4 audio configs in target/overlay; missing: "
                    + ", ".join(missing_audio_cfgs)
                )
            if audio_state.get("selection_status") != expected_status:
                detail = "; ".join(audio_state.get("errors", [])) or (
                    f"selection_status={audio_state.get('selection_status')!r}, expected {expected_status!r}"
                )
                audio_blocking_errors.append(
                    f"--include-audio base integration check failed: {detail}"
                )
        audio_integration = {
            **audio_state,
            "opt_in_audio_included": include_audio,
            "blocking_errors": audio_blocking_errors,
            "stock_files_replaced": [],
            "services_activated": False,
            "hardware_audio_verified": False,
        }
    elif include_audio:
        audio_blocking_errors.append(
            "--include-audio requires a verified target/ directory to inspect PipeWire 1:1.6.8 integration"
        )
        audio_integration = {
            "opt_in_audio_included": True,
            "selection_status": "unknown",
            "blocking_errors": audio_blocking_errors,
            "stock_files_replaced": [],
            "services_activated": False,
            "hardware_audio_verified": False,
        }

    if scan_truncated:
        trunc_msg = (
            f"Base rootfs scan was capped at {max_base_entries} entries (incomplete/inconclusive); "
            "cannot approve opt-in base integration."
        )
        if include_standalone_session:
            standalone_integration["blocking_errors"].append(trunc_msg)
        if include_wifi:
            wifi_integration["blocking_errors"].append(trunc_msg)
        if include_audio and audio_integration is not None:
            audio_integration["blocking_errors"].append(trunc_msg)

    return {
        "scan_complete": not scan_truncated,
        "runtime_components": runtime_components,
        "missing_runtime_components": missing_runtime_components,
        "semantic_conflicts": semantic_conflicts,
        "pipewire_spa_alsa": pipewire_spa_alsa_status,
        "steamos_manager_profiles_comparison": steamos_manager_comparison,
        "wifi_network_integration": wifi_integration,
        "standalone_session_integration": standalone_integration,
        "audio_integration": audio_integration,
        "device_firmware_check": {
            "present_count": len(present_fw),
            "missing_count": len(missing_fw),
            "present_paths": present_fw,
            "missing_paths": missing_fw,
            "adreno_gpu_firmware": adreno_fw,
            "contents_validated": False,
            "note": (
                "Frico never bundles or downloads proprietary vendor firmware; owners must supply "
                "device-owned firmware separately. Presence checks verify regular files (or safe "
                "in-root symlinks resolving to regular files) at kernel lookup paths only; they do "
                "not validate firmware contents, split-segment completeness, or signatures."
            ),
        },
        "owner_steamvr_check": owner_steamvr_check,
        "owner_steamvr_present_in_base": has_verified_arm64_steamvr,
    }
