# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Readiness decisions, report assembly, and host-path redaction."""

from __future__ import annotations

from contextlib import suppress
import getpass
import os
from pathlib import Path
from typing import Any, TypedDict, overload

from ._active_user import ActiveUserReport
from ._paths import MAX_INSPECT_ELF_BYTES
from ._steamvr import SteamVRInspection
from ._user_units import GamescopeLaunch


class TargetStageReport(TypedDict):
    format: str
    verified: bool | None
    errors: list[str]


@overload
def redact_report(
    obj: dict[str, Any], sensitive_roots: list[tuple[str, str]]
) -> dict[str, Any]: ...


@overload
def redact_report(obj: object, sensitive_roots: list[tuple[str, str]]) -> object: ...


def redact_report(obj: object, sensitive_roots: list[tuple[str, str]]) -> object:
    """Recursively replace raw host paths and current username with redacted tokens."""
    pairs = sorted(
        [(raw, tok) for raw, tok in sensitive_roots if raw],
        key=lambda item: len(item[0]),
        reverse=True,
    )

    def _scrub_str(s: str) -> str:
        out = s
        for raw, tok in pairs:
            out = out.replace(raw, tok)
        return out

    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, list):
        return [redact_report(x, pairs) for x in obj]
    if isinstance(obj, tuple):
        return [redact_report(x, pairs) for x in obj]
    if isinstance(obj, dict):
        return {str(k): redact_report(v, pairs) for k, v in obj.items()}
    return obj


def _build_redaction_pairs(
    *,
    base_root: Path | None = None,
    target_stage: Path | None = None,
    seed_dir: Path | None = None,
    user_config_dir: Path | None = None,
) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for path_val, token in (
        (base_root, "<BASE_ROOT>"),
        (target_stage, "<TARGET_STAGE>"),
        (seed_dir, "<SEED_DIR>"),
        (user_config_dir, "<USER_CONFIG_DIR>"),
    ):
        if path_val is not None:
            pairs.append((str(path_val.resolve(strict=False)), token))
            pairs.append((os.path.abspath(os.fspath(path_val)), token))
            pairs.append((str(path_val), token))
    try:
        home_str = str(Path.home().resolve())
        pairs.append((home_str, "<REDACTED_HOME>"))
    except RuntimeError:
        pass
    # Username lookup is supplemental to redacting the explicit input and home paths.
    with suppress(Exception):
        user = getpass.getuser()
        if user and user not in ("root", "steamos"):
            pairs.append((f"/home/{user}", "<REDACTED_HOME>"))
    return pairs


def report_gamescope_launch(
    launch: GamescopeLaunch,
    *,
    owner_steamvr_present: bool,
    foss_errors: list[dict[str, str]],
    owner_gaps: list[dict[str, str]],
) -> None:
    status = launch["status"]
    if status == "seed_override_forbidden":
        foss_errors.append(
            {
                "code": "gamescope_seed_override_forbidden",
                "message": "The private seed must not define or override gamescope-session.service.",
            }
        )
    elif launch["unsafe"]:
        foss_errors.append(
            {
                "code": f"gamescope_service_{status}",
                "message": f"Unsafe staged Gamescope service or drop-in path: {status}.",
            }
        )
    elif owner_steamvr_present and status != "ok":
        owner_gaps.append(
            {
                "code": f"gamescope_service_{status}",
                "message": f"Effective gamescope-session.service for the staged nested session: {status}.",
            }
        )


def build_systemd_report(
    *,
    dropin: dict[str, object],
    required_executables: dict[str, Any],
    steamvr_env_dropins: dict[str, Any],
    gamescope_launch: GamescopeLaunch,
    base_user_units: dict[str, str],
) -> dict[str, object]:
    return {
        "gamescope_dropin": dropin,
        "displays_turn_off_drm_master": required_executables[
            "displays_turn_off_drm_master"
        ]["status"],
        "monado_service_wrapper": required_executables["monado_service_wrapper"][
            "status"
        ],
        "required_executables": required_executables,
        "steamvr_env_dropins": steamvr_env_dropins,
        "gamescope_launch_units": gamescope_launch,
        "base_user_units_observed": base_user_units,
        "mutual_exclusion_note": (
            "Do not run standalone monado-service concurrently with SteamVR driver_monado; "
            "both require exclusive DRM, SLPI IMU, OV7251 camera, SPI19, and UART1 ownership."
        ),
    }


def build_report(
    *,
    steamvr: SteamVRInspection,
    active_user_report: ActiveUserReport,
    gamescope_launch_status: str,
    user_config_dir_provided: bool,
    redact_paths: bool,
    target_manifest_report: TargetStageReport,
    basalt_report: dict[str, Any],
    openxr_conflicts_report: dict[str, Any],
    graphics_report: dict[str, Any],
    systemd_report: dict[str, object],
    foss_errors: list[dict[str, str]],
    foss_warnings: list[dict[str, str]],
    owner_gaps: list[dict[str, str]],
) -> dict[str, Any]:
    owner_steamvr_status = steamvr.owner_status
    remap_frame_ready = steamvr.remap_frame_ready
    # Final structured status classification
    if not foss_errors:
        foss_status = "ready"
    elif any(
        e["code"].endswith(
            (
                "wrong_elf_arch",
                "wrong_elf_format",
                "wrong_elf_type",
                "not_elf",
                "truncated_elf",
                "invalid_elf_structure",
                "not_executable",
                "empty_file",
                "missing_openvr_backend",
                "escaping_symlink",
                "symlink_loop",
                "unsafe_path",
                "_unsafe",
                "_seed_symlink",
                "_outside_home",
                "directory_decoy",
                "special",
                "unreadable",
            )
        )
        or e["code"]
        in (
            "forbidden_privilege_or_tuning_staged",
            "steamvr_contract_error",
            "sdl2_compat_missing_libSDL3",
            "vulkan_icd_unsafe_path",
            "egl_vendor_unsafe_path",
            "egl_vendor_malformed_json",
            "mesa_zink_dril_stub_without_gallium",
            "mesa_zink_provider_unbacked",
            "basalt_missing_vit_exports",
            "basalt_so_unexpected_target",
            "basalt_vio_config_malformed_json",
            "swapchain_layer_manifest_malformed_json",
            "swapchain_layer_unsafe_path",
            "swapchain_layer_missing_negotiate_export",
            "steam_frame_fdm_implicit_layer_conflict",
            "user_steamvr_dropin_not_inert_env_only",
            "user_seed_dropin_symlink",
            "user_seed_symlinked_parent",
            "user_seed_unit_override_forbidden",
            "user_seed_dropin_dir_invalid",
            "active_openvrpaths_seed_symlink",
            "active_steamvr_settings_seed_symlink",
            "active_openvrpaths_config_outside_home",
            "active_openvrpaths_log_outside_home",
            "gamescope_dropin_unsupported_override",
            "gamescope_seed_override_forbidden",
        )
        for e in foss_errors
    ):
        foss_status = "incompatible"
    else:
        foss_status = "incomplete"

    if foss_status != "ready":
        overall_status = "blocked"
    elif owner_steamvr_status == "present_aarch64":
        if (
            active_user_report["ready_for_owner_bringup"]
            and remap_frame_ready
            and gamescope_launch_status == "ok"
        ):
            overall_status = "prerequisites-ready-for-owner-bringup"
        else:
            overall_status = "blocked"
    elif owner_steamvr_status == "absent_owner_prerequisite":
        if active_user_report["blocking"]:
            overall_status = "blocked"
        else:
            overall_status = "foss-ready-pending-owner-steamvr"
    else:
        overall_status = "blocked"

    report: dict[str, Any] = {
        "schema_version": 1,
        "scope_boundaries": {
            "offline_prerequisite_only": True,
            "staged_configuration_only": True,
            "live_runtime_proven": False,
            "base_files_executed": False,
            "session_executed": False,
            "hardware_tested": False,
            "tracking_verified": False,
            "host_home_touched": False,
            "user_config_dir_provided": user_config_dir_provided,
            "redacted": redact_paths,
            "max_inspect_elf_bytes": MAX_INSPECT_ELF_BYTES,
            "dependency_inspection_scope": (
                "Static direct DT_NEEDED checks (64 MiB per-ELF cap; pinned Gallium excludes LLVM/Lavapipe) "
                "for driver_monado.so, libbasalt.so, libVkLayer_PICO4_swapchain_usage.so, vrserver, vrcompositor, vrclient.so, "
                "GLVND/EGL/GLX/GBM dispatchers, Mesa EGL/GLX/GBM/DRI providers, and every linked libgallium-*.so "
                "library, plus selected core graphics libraries and sdl2-compat->libSDL3.so.0 for gamescope/Xwayland; "
                "targets modern Mesa direct-linked Gallium + split dri_gbm.so (pre-split non-Gallium GBM layouts "
                "remain conservatively unverified); checks staged/offline configuration only and does not execute "
                "binaries, verify full transitive dependency closures, bind symbols, or prove live runtime behavior."
            ),
        },
        "overall_status": overall_status,
        "foss_integration_status": foss_status,
        "owner_steamvr_status": owner_steamvr_status,
        "target_stage_verification": target_manifest_report,
        "template_contracts": steamvr.templates,
        "active_user_config": active_user_report,
        "driver_monado": steamvr.driver,
        "basalt_slam": basalt_report,
        "openxr_and_layer_conflicts": openxr_conflicts_report,
        "owner_steamvr_runtime": steamvr.runtime,
        "nested_compositor_and_graphics": graphics_report,
        "systemd_user_session": systemd_report,
        "foss_errors": foss_errors,
        "foss_warnings": foss_warnings,
        "owner_prerequisites": owner_gaps,
    }
    return report
