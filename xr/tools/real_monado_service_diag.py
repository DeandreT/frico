#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline isolated ARM64 genuine Monado service + OpenXR client diagnostic.

Runs genuine pinned ARM64 /usr/bin/monado-service (from pico4-monado-25.1.0-41)
and genuine Holo Core libopenxr_loader.so.1.1.53 + libopenxr_monado.so inside a
closed network-free bwrap --unshare-all --clearenv + qemu-aarch64 (-cpu cortex-a76)
sandbox, with zero host services, zero hardware/DRM/GPU/camera devices, zero
SteamVR, and zero proprietary software.

Design boundaries:
  - Strictly offline at verification time (no downloads inside verify-inputs/run/self-test).
  - Reuses existing read-only repo manifests (xr/driver/manifests/pico4_driver_monado_closure.json,
    xr/driver/manifests/pico4_monado_basalt_delta.json, graphics/manifests/holo_core_arm64_lavapipe.json,
    and xr/tools/real_monado_openxr_diag.py pins) without modifying sibling modules or
    altering real_monado_openxr_diag.guest_contract().
  - Resolves the 3 known Steam Frame vs Holo preview package conflicts explicitly
    (preferring Frame libdrm 2.4.134-1, systemd-libs 257.7-2.2, and wayland 1.26.0-1)
    and fails closed on any unexpected conflict or duplicate extracted library path.
  - Clearly labels all simulated HMD / null-compositor / CPU Lavapipe runs as
    software simulation only (never claiming real PICO 4 tracking, controller input,
    or physical panel refresh rate).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
XR_DIR = TOOLS_DIR.parent
DEFAULT_REPO_ROOT = XR_DIR.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import real_monado_openxr_diag as client_diag  # noqa: E402

MAX_COMPRESSED_BYTES = 320 * 1024 * 1024
MAX_DECOMPRESSED_TAR_BYTES = 400 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 180 * 1024 * 1024  # libLLVM is ~140 MiB uncompressed
DEFAULT_QEMU_CPU = "cortex-a76"

# Explicit conflict resolution policy across xr/driver manifests and graphics lavapipe manifest.
# Steam Frame hotfix (packages.lock) versions are deliberately preferred over older/newer Holo preview
# packages so exactly one coherent ABI set exists in the sandbox (no silent overwrites).
EXPLICIT_CONFLICT_POLICY: dict[str, dict[str, Any]] = {
    "libdrm": {
        "chosen_version": "2.4.134-1",
        "chosen_sha256": "62437cdbd0a9d388f1720160610ce988c988e1494b837f8444221e5a3d675ccb",
        "rejected_sha256s": ("3307b5732bdaa2fbe0a0a5ec3d1612b07259df7e608a8180bf6af2e74d4775d8",),
        "rationale": "Prefer Steam Frame hotfix 0.3.x packages.lock pin (2.4.134-1) over Holo preview 2.4.129-1.",
    },
    "systemd-libs": {
        "chosen_version": "257.7-2.2",
        "chosen_sha256": "7d75b02a6b0637f8a5ad8d674b23d748bec456a08b9ed675c83dd8e4176e128d",
        "rejected_sha256s": ("0cce448dd881fc70fcdb827801b07f9ea9e382e2d7cfb1189f8f436271d3e343",),
        "rationale": (
            "Prefer Steam Frame hotfix 0.3.x packages.lock pin (257.7-2.2) over newer Holo preview 258.2-2 "
            "to match the target Steam Frame systemd ABI."
        ),
    },
    "wayland": {
        "chosen_version": "1.26.0-1",
        "chosen_sha256": "0419170c5c145d11a245ac800c20b49c4d171b8b37d00388504f958b4c444ba6",
        "rejected_sha256s": ("a7869a1679eeb0d8a02e690bf13939a5f103cb354e7f46dca3f5395b14c8f940",),
        "rationale": "Prefer Steam Frame hotfix 0.3.x packages.lock pin (1.26.0-1) over Holo preview 1.24.0-1.",
    },
}

# Packages in pico4_monado_basalt_delta.json that are specific to Basalt VIO only (not needed by
# monado-service simulated/null-compositor + OpenXR client + Lavapipe).
BASALT_ONLY_EXCLUDED_PACKAGES: frozenset[str] = frozenset({"pico4-basalt", "fmt"})

# FOSS license tokens permitted when checking the Lavapipe delta .PKGINFO files
# (libbsd and blas use legacy Arch 'custom' in .PKGINFO, verified as BSD/MIT in xr/driver manifests).
ALLOWED_SERVICE_PKGINFO_LICENSES: frozenset[str] = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "BSD",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-3-Clause OR GPL-2.0-only",
        "BSL-1.0",
        "CC0-1.0",
        "GFDL-1.3-or-later",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-2.0-or-later WITH Linux-syscall-note",
        "GPL-3.0-with-GCC-exception",
        "HPND-sell-variant",
        "IJG",
        "ISC",
        "LGPL-2.1-or-later",
        "LicenseRef-Unicode-3.0",
        "MIT",
        "MIT AND BSD-3-Clause AND SGI-B-2.0",
        "MIT AND X11",
        "MIT-open-group",
        "NAIST-2003",
        "X11",
        "X11-distribute-modifications-variant",
        "Zlib",
        "custom",
        "custom:Public_Domain",
        "libpng-2.0",
        "libtiff",
    }
)

# Only these two packages may carry legacy Arch 'custom' in .PKGINFO (verified BSD/MIT in xr/driver).
CUSTOM_PKGINFO_ALLOWLIST: frozenset[str] = frozenset({"blas", "libbsd"})

# Files staged into the separate Lavapipe ICD overlay (omitted during the no-ICD negative control).
LAVAPIPE_ICD_FILES: frozenset[str] = frozenset(
    {
        "usr/lib/libvulkan_lvp.so",
        "usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
    }
)

# Exact systemName reported by genuine Monado v25.1.0 for the simulated HMD device.
EXPECTED_SIMULATED_SYSTEM_NAME = "Monado: Simulated HMD"


class ServiceDiagError(RuntimeError):
    """Raised on manifest conflict, hash/license verification, sandbox, or execution failures."""


def _import_driver_smoke(repo_root: Path = DEFAULT_REPO_ROOT) -> Any:
    """Import read-only public API from sibling xr/driver/frico_xr_driver/smoke.py."""
    driver_root = str(repo_root / "xr/driver")
    if driver_root not in sys.path:
        sys.path.insert(0, driver_root)
    from frico_xr_driver import smoke as driver_smoke  # type: ignore[import-not-found]

    return driver_smoke


def resolve_service_closure_pins(
    repo_root: Path = DEFAULT_REPO_ROOT,
    *,
    extra_conflicts: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Compose the pinned ARM64 monado-service + OpenXR client + Lavapipe closure.

    Directly reuses xr/driver/frico_xr_driver/smoke.py's compose_service_basalt_manifest
    (39 pinned archives), xr/tools/real_monado_openxr_diag.py's client ABI pins
    (+2: openxr, jsoncpp), and graphics/manifests/holo_core_arm64_lavapipe.json
    (+10 Lavapipe-only packages; 51 total = 197,409,859 B <= 320 MiB).

    Applies EXPLICIT_CONFLICT_POLICY deterministically for libdrm, systemd-libs, and
    wayland, and fails closed on any unexpected SHA-256 mismatch across manifests.
    """
    driver_smoke = _import_driver_smoke(repo_root)
    drv_manifest = driver_smoke.load_manifest(repo_root / "xr/driver/manifests/pico4_driver_monado_closure.json")
    delta_manifest = driver_smoke.load_service_basalt_delta(
        repo_root / "xr/driver/manifests/pico4_monado_basalt_delta.json"
    )
    full_driver_manifest = driver_smoke.compose_service_basalt_manifest(drv_manifest, delta_manifest)

    lava_path = repo_root / "graphics/manifests/holo_core_arm64_lavapipe.json"
    if not lava_path.is_file():
        raise ServiceDiagError(f"Required pinned manifest missing: {lava_path}")
    lava = json.loads(lava_path.read_text(encoding="utf-8"))
    oxr = client_diag.resolve_diagnostic_pins(repo_root)

    lava_root = lava["primary_sources"]["holo_core_preview_root"].rstrip("/")
    full_driver_pkgs = [
        {
            "name": p.name,
            "repo": p.repo,
            "version": p.version,
            "arch": p.arch,
            "filename": p.filename,
            "url": p.url,
            "license": list(p.license),
            "size": int(p.size),
            "sha256": p.sha256,
            "source_manifest": "xr/driver/frico_xr_driver.smoke.compose_service_basalt_manifest",
        }
        for p in full_driver_manifest.packages
    ]
    lava_pkgs = [
        {
            "name": p["name"],
            "repo": p["repo"],
            "version": p["version"],
            "arch": "aarch64",
            "filename": p["filename"],
            "url": f"{lava_root}/{p['repo']}/os/aarch64/{urllib.parse.quote(p['filename'])}",
            "license": list(p["license"]),
            "size": int(p["size"]),
            "sha256": p["sha256"],
            "source_manifest": "graphics/manifests/holo_core_arm64_lavapipe.json",
        }
        for p in lava["packages"]
    ]

    all_sources: list[tuple[str, list[dict[str, Any]]]] = [
        ("xr/driver/frico_xr_driver.smoke.compose_service_basalt_manifest", full_driver_pkgs),
        (
            "xr/tools/real_monado_openxr_diag.py",
            [
                {**p, "source_manifest": "xr/tools/real_monado_openxr_diag.py"}
                for p in oxr["packages"]
            ],
        ),
        ("graphics/manifests/holo_core_arm64_lavapipe.json", lava_pkgs),
    ]

    grouped: dict[str, list[dict[str, Any]]] = {}
    for _, pkgs in all_sources:
        for pkg in pkgs:
            grouped.setdefault(pkg["name"], []).append(pkg)

    if extra_conflicts:
        for name, extra_list in extra_conflicts.items():
            grouped.setdefault(name, []).extend(extra_list)

    resolved_packages: list[dict[str, Any]] = []
    conflict_resolutions: dict[str, dict[str, Any]] = {}

    for name in sorted(grouped):
        candidates = grouped[name]
        unique_by_sha: dict[str, dict[str, Any]] = {}
        manifest_refs_by_sha: dict[str, list[str]] = {}
        for c in candidates:
            sha = c["sha256"]
            manifest_refs_by_sha.setdefault(sha, []).append(c["source_manifest"])
            if sha not in unique_by_sha:
                unique_by_sha[sha] = c
            else:
                if int(unique_by_sha[sha]["size"]) != int(c["size"]) or unique_by_sha[sha]["filename"] != c["filename"]:
                    raise ServiceDiagError(f"Inconsistent metadata for identical SHA-256 on package {name!r}")

        if len(unique_by_sha) == 1:
            chosen = next(iter(unique_by_sha.values()))
        else:
            policy = EXPLICIT_CONFLICT_POLICY.get(name)
            if policy is None:
                raise ServiceDiagError(
                    f"Unresolved SHA-256 conflict across manifests for package {name!r}: "
                    f"{sorted(unique_by_sha)}"
                )
            chosen_sha = policy["chosen_sha256"]
            expected_shas = {chosen_sha, *policy["rejected_sha256s"]}
            if set(unique_by_sha) != expected_shas:
                raise ServiceDiagError(
                    f"Unexpected candidate SHA-256 set for conflict {name!r}: "
                    f"expected {sorted(expected_shas)}, got {sorted(unique_by_sha)}"
                )
            chosen = unique_by_sha[chosen_sha]
            conflict_resolutions[name] = {
                "chosen": {
                    "version": chosen["version"],
                    "filename": chosen["filename"],
                    "sha256": chosen_sha,
                    "size": int(chosen["size"]),
                    "sources": manifest_refs_by_sha[chosen_sha],
                },
                "rejected": [
                    {
                        "version": unique_by_sha[rsha]["version"],
                        "filename": unique_by_sha[rsha]["filename"],
                        "sha256": rsha,
                        "size": int(unique_by_sha[rsha]["size"]),
                        "sources": manifest_refs_by_sha[rsha],
                    }
                    for rsha in policy["rejected_sha256s"]
                ],
                "rationale": policy["rationale"],
            }

        resolved_packages.append(
            {
                "name": name,
                "repo": chosen["repo"],
                "version": chosen["version"],
                "arch": chosen.get("arch", "aarch64"),
                "filename": chosen["filename"],
                "url": chosen["url"],
                "license": list(chosen["license"]),
                "size": int(chosen["size"]),
                "sha256": chosen["sha256"],
                "pin_sources": sorted(set(manifest_refs_by_sha[chosen["sha256"]])),
            }
        )

    total_compressed_bytes = sum(p["size"] for p in resolved_packages)
    if total_compressed_bytes > MAX_COMPRESSED_BYTES:
        raise ServiceDiagError(
            f"Resolved closure compressed size ({total_compressed_bytes} B) exceeds cap ({MAX_COMPRESSED_BYTES} B)"
        )

    driver_pkg_names = {p.name for p in full_driver_manifest.packages}
    lavapipe_delta_pkg_names = sorted(p["name"] for p in lava_pkgs if p["name"] not in driver_pkg_names)

    return {
        "schema_version": 1,
        "scope": "arm64_monado_service_simulated_null_compositor_lavapipe",
        "max_compressed_bytes": MAX_COMPRESSED_BYTES,
        "unique_package_count": len(resolved_packages),
        "total_compressed_bytes": total_compressed_bytes,
        "driver_composed_package_count": len(driver_pkg_names),
        "openxr_client_delta_packages": ["openxr", "jsoncpp"],
        "lavapipe_delta_packages": lavapipe_delta_pkg_names,
        "manifest_references": [
            "xr/driver/manifests/pico4_driver_monado_closure.json",
            "xr/driver/manifests/pico4_monado_basalt_delta.json",
            "graphics/manifests/holo_core_arm64_lavapipe.json",
            "xr/tools/real_monado_openxr_diag.py",
        ],
        "overpressure_packages_lock": oxr["pin_references"]["overpressure_packages_lock"],
        "icd_manifest_path": lava["icd_manifest_path"],
        "conflict_resolutions": conflict_resolutions,
        "packages": resolved_packages,
        "expected_member_digests": dict(oxr["expected_member_digests"]),
    }


def service_guest_contract(repo_root: Path = DEFAULT_REPO_ROOT) -> dict[str, Any]:
    """Return a compact reusable contract for vm/ systemd or isolated service integration."""
    pins = resolve_service_closure_pins(repo_root)
    return {
        "schema_version": 1,
        "contract_name": "frico-real-monado-service-simulated-null-compositor",
        "scope_boundaries": {
            "hardware_hmd_required": False,
            "steamvr_executed": False,
            "gpu_drm_device_used": False,
            "simulated_hmd_only": True,
            "claims_real_tracking_input_or_panel_hz": False,
        },
        "manifest_references": pins["manifest_references"],
        "conflict_resolutions": pins["conflict_resolutions"],
        "unique_package_count": pins["unique_package_count"],
        "total_compressed_bytes": pins["total_compressed_bytes"],
        "icd_manifest_path": pins["icd_manifest_path"],
        "service_env_simulated_null_lavapipe": {
            "XDG_RUNTIME_DIR": "/run",
            "XRT_NO_STDIN": "1",
            "IPC_EXIT_ON_DISCONNECT": "1",
            "XRT_COMPOSITOR_NULL": "1",
            "SIMULATED_ENABLE": "1",
            "P_OVERRIDE_ACTIVE_CONFIG": "simulated",
            "SIMULATED_LEFT": "simple",
            "SIMULATED_RIGHT": "simple",
            "VK_DRIVER_FILES": pins["icd_manifest_path"],
            "VK_ICD_FILENAMES": pins["icd_manifest_path"],
            "VK_LOADER_LAYERS_DISABLE": "~all~",
            "LP_NUM_THREADS": "2",
        },
        "guest_commands": {
            "service": "/usr/bin/monado-service",
            "client_probe": "/usr/bin/frico-xr-probe --format json",
            "client_headless_session": "/usr/bin/frico-xr-headless-session-check",
        },
        "expected_cases": {
            "service_no_icd_control": {
                "socket_ready": True,
                "allowed_exit_codes": [0, 1],
                "probe_loader_available": True,
                "probe_enumerate_extensions_result": "XR_SUCCESS",
                "probe_hmd_available": False,
                "requires_vulkan_init_failure_evidence": True,
            },
            "service_simulated_disabled_control": {
                "socket_ready": True,
                "service_env_override": {"SIMULATED_ENABLE": "false"},
                "purpose": "Observe HMD selection only; this software control does not verify a frame or poses.",
                "accepted_observations": ["simulated_fallback_observed", "hmd_unavailable"],
            },
            "service_lavapipe_probe": {
                "socket_ready": True,
                "exit_code": 0,
                "loader_available": True,
                "runtime_available": True,
                "runtime_name_contains": "Monado",
                "hmd_available": True,
                "stereo_view_count": 2,
                "required_accepted_profiles": [
                    "/interaction_profiles/khr/simple_controller",
                    "/interaction_profiles/bytedance/pico4_controller",
                ],
                "refresh_query_status": "enumerated_headless",
            },
            "service_lavapipe_headless_session": {
                "socket_ready": True,
                "exit_code": 0,
                "runtime_name_contains": "Monado",
                "expected_system_name": EXPECTED_SIMULATED_SYSTEM_NAME,
                "stereo_view_count": 2,
                "requires_valid_headless_session_and_poses": True,
                "headless_frame_loop_note": (
                    "XR_MND_headless has no graphics swapchain binding; Monado v25.1.0 returns "
                    "wait_frame(shouldRender=false, time=0) and begin_frame=XR_ERROR_CALL_ORDER_INVALID, "
                    "while supporting XR_KHR_convert_timespec_time + xrLocateViews + xrLocateSpace."
                ),
                "session_lifecycle_ok": True,
            },
        },
    }


def evaluate_service_probe_outcome(
    case_name: str,
    rc: int,
    report: dict[str, Any] | None,
    client_stderr: str,
    service_log: str,
    socket_ready: bool,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly evaluate frico-xr-probe output against genuine monado-service expectations."""
    errors: list[str] = []
    if not socket_ready:
        errors.append(f"{case_name}: monado-service did not create /run/monado_comp_ipc socket")

    summary = client_diag.classify_openxr_outcome(rc, report, client_stderr)
    if summary.get("schema_errors"):
        errors.extend(f"{case_name}: {e}" for e in summary["schema_errors"])
        return False, errors, summary

    assert isinstance(report, dict)
    runtime = report["runtime"]
    hmd = report["hmd"]
    stereo = report.get("stereo_view_configuration") if isinstance(report.get("stereo_view_configuration"), dict) else {}
    refresh = report.get("display_refresh_rate") if isinstance(report.get("display_refresh_rate"), dict) else {}
    profiles_blk = report.get("interaction_profile_checks") if isinstance(report.get("interaction_profile_checks"), dict) else {}

    if case_name == "service_no_icd_control":
        # A normal probe returns 0 after instance creation, or 1 if creation fails.
        expected_rc = 0 if summary["live_instance_created"] else 1
        if rc != expected_rc:
            errors.append(f"{case_name}: expected frico-xr-probe exit code {expected_rc}, got {rc}")
        if summary["loader_available"] is not True or summary["loader_status"] != "ok":
            errors.append(f"{case_name}: loader must be ok")
        if summary["enumerate_extensions_result"] != "XR_SUCCESS":
            errors.append(
                f"{case_name}: expected XR_SUCCESS extension enumeration over real loader, "
                f"got {summary['enumerate_extensions_result']!r}"
            )
        if summary["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
            errors.append(
                f"{case_name}: expected {client_diag.EXPECTED_MONADO_EXTENSION_COUNT} Monado extensions, "
                f"got {summary['extension_count']}"
            )
        if summary["live_hmd_reported"] is not False or hmd.get("get_system_result") == "XR_SUCCESS":
            errors.append(f"{case_name}: hmd.available must be false without Vulkan ICD")
        # Require genuine Vulkan / ICD failure evidence in service log or client stderr
        log_lines = f"{service_log}\n{client_stderr}".lower().splitlines()
        if not any(
            "vk_error_" in line
            or "xrt_error_vulkan" in line
            or (
                any(component in line for component in ("vulkan", "vk_", "icd"))
                and any(failure in line for failure in ("fail", "no drivers", "not found", "could not", "cannot"))
            )
            for line in log_lines
        ):
            errors.append(f"{case_name}: missing Vulkan/ICD initialization failure evidence in service/client logs")
        # Reject contradictory claim of stereo views or refresh rates when HMD is unavailable
        if stereo.get("available") is True or stereo.get("view_count", 0) != 0:
            errors.append(f"{case_name}: contradictory stereo views reported while HMD unavailable")
        if refresh.get("query_status") == "enumerated_headless":
            errors.append(f"{case_name}: contradictory headless refresh query succeeded without HMD/ICD")
    elif case_name == "service_lavapipe_probe":
        if rc != 0:
            errors.append(f"{case_name}: expected frico-xr-probe exit code 0, got {rc}")
        if summary["classification"] != "hmd_reported":
            errors.append(f"{case_name}: expected classification 'hmd_reported', got {summary['classification']!r}")
        if summary["loader_available"] is not True or summary["loader_status"] != "ok":
            errors.append(f"{case_name}: loader must be ok")
        if summary["enumerate_extensions_result"] != "XR_SUCCESS":
            errors.append(f"{case_name}: enumerate_extensions_result must be XR_SUCCESS")
        if summary["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
            errors.append(f"{case_name}: expected {client_diag.EXPECTED_MONADO_EXTENSION_COUNT} extensions")
        rt_name = runtime.get("name")
        if not isinstance(rt_name, str) or "Monado" not in rt_name:
            errors.append(f"{case_name}: expected runtime.name containing 'Monado', got {rt_name!r}")
        if runtime.get("available") is not True or hmd.get("available") is not True:
            errors.append(f"{case_name}: expected runtime.available=true and hmd.available=true")
        if hmd.get("get_system_result") != "XR_SUCCESS":
            errors.append(f"{case_name}: expected hmd.get_system_result='XR_SUCCESS', got {hmd.get('get_system_result')!r}")
        tracking = hmd.get("tracking_capabilities") if isinstance(hmd.get("tracking_capabilities"), dict) else {}
        if tracking.get("orientation_tracking") is not True or tracking.get("position_tracking") is not True:
            errors.append(f"{case_name}: expected simulated HMD orientation+position tracking capability flags true")
        if stereo.get("available") is not True or stereo.get("view_count") != 2:
            errors.append(f"{case_name}: expected stereo_view_configuration available=true, view_count=2")
        views = stereo.get("views")
        if not isinstance(views, list) or len(views) != 2:
            errors.append(f"{case_name}: expected 2 stereo view entries")
        else:
            for idx, v in enumerate(views):
                if not isinstance(v, dict) or not (
                    isinstance(v.get("recommended_image_rect_width"), int)
                    and v["recommended_image_rect_width"] > 0
                    and isinstance(v.get("recommended_image_rect_height"), int)
                    and v["recommended_image_rect_height"] > 0
                ):
                    errors.append(f"{case_name}: stereo view[{idx}] missing positive recommended dimensions")
        prof_list = profiles_blk.get("profiles")
        accepted_profiles = {
            p.get("profile")
            for p in (prof_list if isinstance(prof_list, list) else [])
            if isinstance(p, dict) and p.get("status") == "accepted"
        }
        for req_prof in (
            "/interaction_profiles/khr/simple_controller",
            "/interaction_profiles/bytedance/pico4_controller",
        ):
            if req_prof not in accepted_profiles:
                errors.append(f"{case_name}: expected accepted interaction profile {req_prof!r}")
        if refresh.get("query_status") != "enumerated_headless":
            errors.append(
                f"{case_name}: expected real XR_MND_headless session refresh query 'enumerated_headless', "
                f"got {refresh.get('query_status')!r}"
            )
        rates = refresh.get("supported_rates_hz")
        if not isinstance(rates, list) or not rates or not all(isinstance(x, (int, float)) and x > 0 for x in rates):
            errors.append(f"{case_name}: expected non-empty positive supported_rates_hz from null compositor")
    else:
        errors.append(f"unknown service probe case: {case_name!r}")

    return len(errors) == 0, errors, {
        **summary,
        "socket_ready": socket_ready,
        "runtime_name": runtime.get("name"),
        "runtime_version": runtime.get("version"),
        "hmd_get_system_result": hmd.get("get_system_result"),
        "stereo_view_count": stereo.get("view_count"),
        "refresh_query_status": refresh.get("query_status"),
        "supported_rates_hz": refresh.get("supported_rates_hz"),
    }


def evaluate_headless_session_outcome(
    rc: int,
    report: dict[str, Any] | None,
    socket_ready: bool,
    *,
    expect_simulated_hmd: bool = True,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate output of test-only frico-xr-headless-session-check."""
    errors: list[str] = []
    if not socket_ready:
        errors.append("headless_session: monado-service socket not ready")
    if type(rc) is not int:
        errors.append(f"headless_session: exit code must be int, got {rc!r}")
    if not isinstance(report, dict) or report.get("tool") != "frico-xr-headless-session-check":
        return False, errors + ["headless_session: invalid JSON object from frico-xr-headless-session-check"], {}

    def _req_bool(key: str, expected: bool) -> None:
        val = report.get(key)
        if type(val) is not bool or val is not expected:
            errors.append(f"headless_session: expected {key}={expected}, got {val!r}")

    def _req_str(key: str, expected: str) -> None:
        val = report.get(key)
        if val != expected:
            errors.append(f"headless_session: expected {key}={expected!r}, got {val!r}")

    if rc != 0:
        errors.append(f"headless_session: expected rc=0, got {rc}")
    _req_bool("loader_ok", True)
    _req_str("enumerate_extensions_result", "XR_SUCCESS")
    if type(report.get("extension_count")) is not int or report["extension_count"] != client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
        errors.append(
            f"headless_session: expected extension_count={client_diag.EXPECTED_MONADO_EXTENSION_COUNT}, "
            f"got {report.get('extension_count')!r}"
        )
    _req_bool("headless_extension_advertised", True)
    _req_str("create_instance_result", "XR_SUCCESS")
    rt_name = report.get("runtime_name")
    if not isinstance(rt_name, str) or "Monado" not in rt_name:
        errors.append(f"headless_session: expected runtime_name containing 'Monado', got {rt_name!r}")
    _req_str("get_system_result", "XR_SUCCESS")
    _req_str("get_system_properties_result", "XR_SUCCESS")
    sys_name = report.get("system_name")
    if expect_simulated_hmd and sys_name != EXPECTED_SIMULATED_SYSTEM_NAME:
        errors.append(
            f"headless_session: expected system_name={EXPECTED_SIMULATED_SYSTEM_NAME!r}, got {sys_name!r}"
        )
    _req_bool("orientation_tracking", True)
    _req_bool("position_tracking", True)
    if type(report.get("stereo_view_count")) is not int or report["stereo_view_count"] != 2:
        errors.append(f"headless_session: expected stereo_view_count=2, got {report.get('stereo_view_count')!r}")
    rec_size = report.get("recommended_view_size")
    if (
        not isinstance(rec_size, list)
        or len(rec_size) != 2
        or not all(type(v) is int and v > 0 for v in rec_size)
    ):
        errors.append(f"headless_session: expected positive [w, h] recommended_view_size, got {rec_size!r}")
    _req_bool("simple_controller_profile_accepted", True)
    _req_bool("pico4_controller_profile_accepted", True)
    _req_str("create_session_result", "XR_SUCCESS")
    _req_bool("saw_session_ready", True)
    _req_str("begin_session_result", "XR_SUCCESS")

    locate_source = report.get("locate_time_source")
    locate_time = report.get("locate_display_time")
    if locate_source not in ("wait_frame", "convert_timespec"):
        errors.append(
            f"headless_session: expected locate_time_source in ('wait_frame', 'convert_timespec'), got {locate_source!r}"
        )
    if type(locate_time) is not int or locate_time <= 0:
        errors.append(f"headless_session: expected positive locate_display_time, got {locate_time!r}")

    if locate_source == "wait_frame":
        _req_str("wait_frame_result", "XR_SUCCESS")
        if type(report.get("predicted_display_time")) is not int or report["predicted_display_time"] != locate_time:
            errors.append("headless_session: predicted_display_time must match positive locate_display_time")
        if type(report.get("predicted_display_period")) is not int or report["predicted_display_period"] <= 0:
            errors.append("headless_session: expected positive predicted_display_period")
        _req_str("begin_frame_result", "XR_SUCCESS")
        _req_str("end_frame_result", "XR_SUCCESS")
        _req_bool("frame_loop_supported", True)
    elif locate_source == "convert_timespec":
        _req_bool("timespec_extension_advertised", True)
        _req_str("convert_timespec_result", "XR_SUCCESS")
        if type(report.get("converted_display_time")) is not int or report["converted_display_time"] != locate_time:
            errors.append("headless_session: converted_display_time must match positive locate_display_time")
        wf_res = report.get("wait_frame_result")
        if wf_res == "XR_SUCCESS":
            _req_bool("wait_frame_should_render", False)
            if report.get("predicted_display_time") != 0:
                errors.append("headless_session: contradictory wait_frame predicted_display_time under convert_timespec")
        elif wf_res != "XR_ERROR_FEATURE_UNSUPPORTED":
            errors.append(f"headless_session: unexpected wait_frame_result under headless mode: {wf_res!r}")
        bf_res = report.get("begin_frame_result")
        if not isinstance(bf_res, str) or not bf_res.startswith("XR_ERROR_"):
            errors.append(
                f"headless_session: expected explicit XR_ERROR_* begin_frame_result on headless session, got {bf_res!r}"
            )
        if report.get("end_frame_result") is not None:
            errors.append(
                f"headless_session: expected end_frame_result=None when begin_frame failed, got {report.get('end_frame_result')!r}"
            )
        _req_bool("frame_loop_supported", False)

    _req_str("locate_views_result", "XR_SUCCESS")
    if type(report.get("located_view_count")) is not int or report["located_view_count"] != 2:
        errors.append(f"headless_session: expected located_view_count=2, got {report.get('located_view_count')!r}")
    _req_bool("views_orientation_valid", True)
    _req_bool("views_position_valid", True)
    _req_bool("views_math_valid", True)
    sep_m = report.get("stereo_view_separation_m")
    if not isinstance(sep_m, (int, float)) or isinstance(sep_m, bool) or not (0.0 < float(sep_m) < 0.25):
        errors.append(f"headless_session: expected plausible stereo_view_separation_m in (0, 0.25), got {sep_m!r}")
    _req_str("locate_space_result", "XR_SUCCESS")
    _req_bool("space_orientation_valid", True)
    _req_bool("space_position_valid", True)
    _req_bool("space_math_valid", True)
    _req_str("end_session_result", "XR_SUCCESS")
    _req_bool("session_lifecycle_ok", True)

    return len(errors) == 0, errors, {
        "socket_ready": socket_ready,
        "exit_code": rc,
        "runtime_name": rt_name,
        "runtime_version": report.get("runtime_version"),
        "system_name": sys_name,
        "stereo_view_count": report.get("stereo_view_count"),
        "recommended_view_size": report.get("recommended_view_size"),
        "located_view_count": report.get("located_view_count"),
        "stereo_view_separation_m": sep_m,
        "locate_time_source": locate_source,
        "frame_loop_supported": report.get("frame_loop_supported"),
        "wait_frame_result": report.get("wait_frame_result"),
        "begin_frame_result": report.get("begin_frame_result"),
        "predicted_display_period_ns": report.get("predicted_display_period"),
        "enumerated_refresh_rates_hz": report.get("enumerated_refresh_rates_hz"),
        "reported_refresh_rate_hz": report.get("reported_refresh_rate_hz"),
        "session_lifecycle_ok": report.get("session_lifecycle_ok"),
    }


def _service_execution_errors(case_name: str, result: dict[str, Any]) -> list[str]:
    errors = []
    if result["supervisor_rc"] != 0:
        errors.append(f"{case_name}: sandbox supervisor exited {result['supervisor_rc']}")
    if result["client_timed_out"]:
        errors.append(f"{case_name}: client timed out")
    return errors


def _simulated_disabled_observation(report: dict[str, Any] | None) -> str:
    if not report or report.get("tool") != "frico-xr-headless-session-check":
        return "inconclusive"
    runtime_name = report.get("runtime_name")
    if not isinstance(runtime_name, str) or "Monado" not in runtime_name:
        return "inconclusive"
    if report.get("get_system_result") == "XR_ERROR_FORM_FACTOR_UNAVAILABLE":
        return "hmd_unavailable"
    if (
        report.get("get_system_result") == "XR_SUCCESS"
        and report.get("get_system_properties_result") == "XR_SUCCESS"
        and report.get("system_name") == EXPECTED_SIMULATED_SYSTEM_NAME
    ):
        return "simulated_fallback_observed"
    return "inconclusive"


# Extra XCB libraries needed specifically by Mesa Lavapipe (libvulkan_lvp.so) from the
# already-verified libxcb archive (non-overlapping with xr/driver's libxcb.so.1/libxcb-randr.so.0).
LAVAPIPE_EXTRA_XCB_LIBS: frozenset[str] = frozenset(
    {
        "usr/lib/libxcb-dri3.so.0",
        "usr/lib/libxcb-dri3.so.0.1.0",
        "usr/lib/libxcb-present.so.0",
        "usr/lib/libxcb-present.so.0.0.0",
        "usr/lib/libxcb-shm.so.0",
        "usr/lib/libxcb-shm.so.0.0.0",
        "usr/lib/libxcb-sync.so.1",
        "usr/lib/libxcb-sync.so.1.0.0",
        "usr/lib/libxcb-xfixes.so.0",
        "usr/lib/libxcb-xfixes.so.0.0.0",
    }
)


def _select_extract_member(pkg_name: str, rel: str) -> bool:
    """Allowlist ONLY delta runtime files not already staged by xr/driver stage_verified_sysroot."""
    if pkg_name == "vulkan-swrast":
        return rel in LAVAPIPE_ICD_FILES
    if pkg_name == "libxcb":
        return rel in LAVAPIPE_EXTRA_XCB_LIBS
    # Top-level usr/lib/*.so* only for the 10 Lavapipe-only packages
    if rel.startswith("usr/lib/") and "/" not in rel[len("usr/lib/") :]:
        base = rel[len("usr/lib/") :]
        return base.endswith(".so") or ".so." in base
    return False


def _extract_pkg_to_tree(
    pkg_name: str,
    pkg_path: Path,
    base_root: Path,
    icd_root: Path,
    seen_paths: dict[str, str],
) -> tuple[list[str], int]:
    """Verify .PKGINFO FOSS licenses and extract ONLY Lavapipe delta files with zero overwrites."""
    if shutil.which("zstd") is None:
        raise ServiceDiagError("zstd binary is required to decompress .pkg.tar.zst archives")

    proc = subprocess.Popen(
        ["zstd", "-dc", "--", str(pkg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None

    licenses: list[str] = []
    extracted_count = 0
    total_read = 0

    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                if member.name in (".", "./"):
                    continue
                rel = client_diag._normalize_tar_path(member.name)
                if rel == ".PKGINFO" and member.isfile():
                    if member.size > 1024 * 1024:
                        raise ServiceDiagError(f"{pkg_path.name}: oversized .PKGINFO")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    licenses = client_diag._parse_pkginfo_licenses(fobj.read())
                    continue

                if not _select_extract_member(pkg_name, rel):
                    continue

                dst_root = icd_root if rel in LAVAPIPE_ICD_FILES else base_root
                if member.issym():
                    target = client_diag._validate_symlink_target(rel, member.linkname)
                    _stage_bytes_or_symlink_no_overwrite(dst_root, rel, "symlink", target, seen_paths, pkg_name)
                    extracted_count += 1
                elif member.isfile():
                    if member.size > MAX_EXTRACTED_FILE_BYTES:
                        raise ServiceDiagError(f"{pkg_path.name}: {rel} exceeds max file limit ({member.size})")
                    total_read += member.size
                    if total_read > MAX_DECOMPRESSED_TAR_BYTES:
                        raise ServiceDiagError(f"{pkg_path.name}: exceeded max decompressed tar limit")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    data = fobj.read(MAX_EXTRACTED_FILE_BYTES + 1)
                    if len(data) > MAX_EXTRACTED_FILE_BYTES:
                        raise ServiceDiagError(f"{pkg_path.name}: {rel} read exceeded limit")
                    _stage_bytes_or_symlink_no_overwrite(dst_root, rel, "file", data, seen_paths, pkg_name)
                    extracted_count += 1
                else:
                    raise ServiceDiagError(f"{pkg_path.name}: disallowed tar entry kind for {rel}")
    finally:
        proc.stdout.close()
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            raise ServiceDiagError(f"zstd failed on {pkg_path.name} (rc={rc}): {stderr_out.strip()}")

    if not licenses:
        raise ServiceDiagError(f"{pkg_path.name}: .PKGINFO declared no license")
    for lic in licenses:
        if lic not in ALLOWED_SERVICE_PKGINFO_LICENSES:
            raise ServiceDiagError(f"{pkg_path.name}: disallowed license {lic!r}")
        if lic == "custom" and pkg_name not in CUSTOM_PKGINFO_ALLOWLIST:
            raise ServiceDiagError(f"{pkg_path.name}: unreviewed 'custom' license")
    if extracted_count == 0:
        raise ServiceDiagError(f"{pkg_path.name}: no runtime files extracted")
    return licenses, extracted_count


def _stage_bytes_or_symlink_no_overwrite(
    root: Path,
    rel: str,
    kind: str,
    payload: bytes | str,
    seen_paths: dict[str, str],
    owner_label: str,
) -> None:
    dst = root / rel
    if dst.exists() or dst.is_symlink():
        # Verify byte/target identity if already staged by xr/driver; fail closed on any divergence!
        if kind == "symlink":
            if not dst.is_symlink() or os.readlink(dst) != payload:
                raise ServiceDiagError(f"Conflicting staged symlink for {rel!r} from {owner_label}")
        else:
            assert isinstance(payload, bytes)
            if dst.is_symlink() or not dst.is_file() or dst.read_bytes() != payload:
                raise ServiceDiagError(f"Conflicting staged file for {rel!r} from {owner_label}")
        return
    if rel in seen_paths:
        raise ServiceDiagError(
            f"Duplicate delta extracted path {rel!r} across {seen_paths[rel]!r} and {owner_label!r}"
        )
    seen_paths[rel] = owner_label
    dst.parent.mkdir(parents=True, exist_ok=True)
    if kind == "symlink":
        assert isinstance(payload, str)
        dst.symlink_to(payload)
    else:
        assert isinstance(payload, bytes)
        dst.write_bytes(payload)
        is_exec = rel.startswith("usr/bin/") or rel.endswith(".so") or ".so." in rel
        os.chmod(dst, 0o755 if is_exec else 0o644)


def verify_and_stage_service_inputs(
    inputs_dir: Path,
    base_root: Path,
    icd_root: Path,
    *,
    packages_lock: Path | None = None,
    repo_root: Path = DEFAULT_REPO_ROOT,
) -> dict[str, Any]:
    """Verify all 51 pinned packages and stage base + ICD trees by reusing xr/driver & client_diag APIs."""
    pins = resolve_service_closure_pins(repo_root)
    driver_smoke = _import_driver_smoke(repo_root)
    full_driver_manifest = driver_smoke.compose_service_basalt_manifest(
        driver_smoke.load_manifest(repo_root / "xr/driver/manifests/pico4_driver_monado_closure.json"),
        driver_smoke.load_service_basalt_delta(
            repo_root / "xr/driver/manifests/pico4_monado_basalt_delta.json"
        ),
    )

    lock_entries: dict[str, str] | None = None
    if packages_lock is not None:
        lock_entries = client_diag._parse_packages_lock(
            packages_lock, pins["overpressure_packages_lock"]["sha256"]
        )

    # Pre-check every pinned package nonblockingly (rejects FIFOs/symlinks/size/SHA mismatches before any extraction)
    pkg_by_name = {p["name"]: p for p in pins["packages"]}
    total_bytes = 0
    for pkg in pins["packages"]:
        pkg_path = inputs_dir / pkg["filename"]
        actual_size, actual_sha = client_diag._sha256_regular_file(
            pkg_path, max_bytes=128 * 1024 * 1024, nofollow=True, label=pkg["filename"]
        )
        if actual_size != pkg["size"]:
            raise ServiceDiagError(
                f"{pkg['filename']}: size mismatch (expected {pkg['size']}, got {actual_size})"
            )
        if actual_sha != pkg["sha256"]:
            raise ServiceDiagError(
                f"{pkg['filename']}: SHA-256 mismatch (expected {pkg['sha256']}, got {actual_sha})"
            )
        if lock_entries is not None and pkg["filename"] in lock_entries:
            if lock_entries[pkg["filename"]] != actual_sha:
                raise ServiceDiagError(f"{pkg['filename']}: packages.lock mismatch")
        total_bytes += actual_size

    # Layer 1: Reuse xr/driver's verified stage_verified_sysroot directly (39 pinned archives, 64 verified ARM64 ELF members)
    driver_stage_rep = driver_smoke.stage_verified_sysroot(full_driver_manifest, inputs_dir, base_root)

    seen_paths: dict[str, str] = {}
    for rel in driver_stage_rep.get("verified_members", {}):
        seen_paths[rel] = "xr/driver"

    # Layer 2: Reuse client_diag.verify_inputs_dir for OpenXR loader + jsoncpp + pico4-monado OpenXR client files
    oxr_rep, oxr_extracted = client_diag.verify_inputs_dir(
        inputs_dir, packages_lock=packages_lock, repo_root=repo_root
    )
    for rel, (kind, payload) in oxr_extracted.items():
        _stage_bytes_or_symlink_no_overwrite(base_root, rel, kind, payload, seen_paths, "xr/openxr_client")

    # Layer 3: Extract ONLY the 10 Lavapipe-only packages + extra non-overlapping XCB libs needed by libvulkan_lvp.so
    delta_pkgs = [*pins["lavapipe_delta_packages"], "libxcb"]
    for pname in delta_pkgs:
        pkg = pkg_by_name[pname]
        pkg_path = inputs_dir / pkg["filename"]
        _extract_pkg_to_tree(
            pname,
            pkg_path,
            base_root,
            icd_root,
            seen_paths,
        )

    for icd_rel in LAVAPIPE_ICD_FILES:
        if not (icd_root / icd_rel).is_file():
            raise ServiceDiagError(f"Lavapipe ICD artifact missing from staging overlay: {icd_rel}")

    return {
        "verified_package_count": len(pins["packages"]),
        "total_compressed_bytes": total_bytes,
        "driver_staged_entries": driver_stage_rep["staged_entries_count"],
        "driver_verified_elf_members": driver_stage_rep["verified_elf_members_count"],
        "openxr_client_verified_members": len(oxr_rep["verified_member_digests"]),
        "packages_lock_verified": lock_entries is not None,
        "conflict_resolutions": pins["conflict_resolutions"],
    }


def _parse_supervisor_output(stdout_text: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in stdout_text.splitlines():
        for key in (
            "FRICO_SVC_SOCKET_READY",
            "FRICO_SVC_EXITED_EARLY",
            "FRICO_SVC_RC",
            "FRICO_CLI_RC",
            "FRICO_CLI_TIMED_OUT",
        ):
            if line.startswith(key + "="):
                kv[key] = line.split("=", 1)[1].strip()

    def _extract_block(begin_tag: str, end_tag: str) -> str:
        lines = stdout_text.splitlines()
        try:
            i0 = lines.index(begin_tag) + 1
            i1 = lines.index(end_tag, i0)
        except ValueError:
            return ""
        return "\n".join(lines[i0:i1]).strip()

    return {
        "socket_ready": kv.get("FRICO_SVC_SOCKET_READY") == "1",
        "service_exited_early": kv.get("FRICO_SVC_EXITED_EARLY") == "1",
        "service_rc": int(kv.get("FRICO_SVC_RC", "-1")),
        "client_rc": int(kv.get("FRICO_CLI_RC", "-1")),
        "client_timed_out": kv.get("FRICO_CLI_TIMED_OUT") == "1",
        "client_stdout": _extract_block("FRICO_CLI_STDOUT_BEGIN", "FRICO_CLI_STDOUT_END"),
        "client_stderr": _extract_block("FRICO_CLI_STDERR_BEGIN", "FRICO_CLI_STDERR_END"),
        "service_log": _extract_block("FRICO_SVC_LOG_BEGIN", "FRICO_SVC_LOG_END"),
    }


def _compile_sandbox_supervisor(out_path: Path) -> None:
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise ServiceDiagError("Host C compiler (gcc or clang) required to build in-sandbox supervisor")
    src = XR_DIR / "tests/frico_xr_sandbox_exec.c"
    proc = subprocess.run(
        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", str(src), "-o", str(out_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise ServiceDiagError(f"Failed compiling in-sandbox supervisor: {proc.stderr.strip()}")
    os.chmod(out_path, 0o755)


def _build_hardlinked_usr_with_icd(base_usr: Path, icd_usr: Path, out_usr: Path) -> None:
    """Create a read-only-ready usr/ tree hardlinking base_usr + icd_usr (zero duplicate bytes)."""
    for src_root in (base_usr, icd_usr):
        if not src_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(src_root):
            rel_dir = Path(dirpath).relative_to(src_root)
            dst_dir = out_usr / rel_dir
            dst_dir.mkdir(parents=True, exist_ok=True)
            for name in list(dirnames) + list(filenames):
                src = Path(dirpath) / name
                dst = dst_dir / name
                if src.is_symlink():
                    if not (dst.exists() or dst.is_symlink()):
                        dst.symlink_to(os.readlink(src))
                    if name in dirnames:
                        dirnames.remove(name)
                elif src.is_file():
                    if not (dst.exists() or dst.is_symlink()):
                        os.link(src, dst)


def _run_service_case_in_bwrap(
    *,
    usr_root: Path,
    etc_root: Path,
    supervisor_bin: Path,
    ldso_host: str,
    emu_binds: list[str],
    qemu_cpu: str,
    client_argv: list[str],
    extra_env: dict[str, str],
    socket_timeout_s: int,
    client_timeout_s: int,
) -> dict[str, Any]:
    cmd: list[str] = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--ro-bind",
        str(usr_root),
        "/usr",
        "--ro-bind",
        str(etc_root),
        "/etc",
    ]
    cmd.extend(
        [
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            *emu_binds,
            "--ro-bind",
            str(supervisor_bin),
            "/host-emu/supervisor",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp/empty_home",
            "--setenv",
            "XDG_RUNTIME_DIR",
            "/run",
            "--setenv",
            "XDG_CACHE_HOME",
            "/tmp/empty_cache",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_CONFIG_DIRS",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_DATA_HOME",
            "/tmp/empty_data",
            "--setenv",
            "XDG_DATA_DIRS",
            "/tmp/empty_data",
            "--setenv",
            "XR_API_LAYER_PATH",
            "/tmp/empty_layers",
            "--setenv",
            "VK_LOADER_LAYERS_DISABLE",
            "~all~",
        ]
    )
    for k, v in extra_env.items():
        cmd.extend(["--setenv", k, v])

    svc_cmd = [
        ldso_host,
        "--library-path",
        "/host-emu/lib",
        "/host-emu/qemu-aarch64",
        "-cpu",
        qemu_cpu,
        "/usr/bin/monado-service",
    ]
    cli_cmd = [
        ldso_host,
        "--library-path",
        "/host-emu/lib",
        "/host-emu/qemu-aarch64",
        "-cpu",
        qemu_cpu,
        *client_argv,
    ]
    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/supervisor",
            "/run/monado_comp_ipc",
            str(socket_timeout_s),
            str(client_timeout_s),
            *svc_cmd,
            "--",
            *cli_cmd,
        ]
    )

    outer_timeout = socket_timeout_s + client_timeout_s + 15
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=outer_timeout)
    parsed = _parse_supervisor_output(proc.stdout)
    parsed["supervisor_rc"] = proc.returncode
    parsed["supervisor_stderr"] = proc.stderr.strip()
    return parsed


def run_isolated_service_diagnostic(
    inputs_dir: Path,
    probe_bin: Path,
    headless_bin: Path,
    *,
    packages_lock: Path | None = None,
    work_dir: Path | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    socket_timeout_s: int = 20,
    client_timeout_s: int = 45,
    repo_root: Path = DEFAULT_REPO_ROOT,
) -> dict[str, Any]:
    """Run all 4 isolated bwrap + qemu-aarch64 genuine monado-service + OpenXR client checks."""
    probe_bytes = client_diag._read_regular_file_bytes(
        probe_bin, max_bytes=client_diag.MAX_EXTRACTED_FILE_BYTES, nofollow=True, label=str(probe_bin)
    )
    client_diag._parse_aarch64_elf_info(probe_bytes, str(probe_bin))
    headless_bytes = client_diag._read_regular_file_bytes(
        headless_bin, max_bytes=client_diag.MAX_EXTRACTED_FILE_BYTES, nofollow=True, label=str(headless_bin)
    )
    client_diag._parse_aarch64_elf_info(headless_bytes, str(headless_bin))

    ldso_host, emu_binds = client_diag._collect_host_qemu_emu_binds()
    pins = resolve_service_closure_pins(repo_root)
    icd_path = pins["icd_manifest_path"]
    base_tmp = str(work_dir) if work_dir is not None else None

    all_errors: list[str] = []
    cases: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="frico-monado-svc-", dir=base_tmp) as td:
        td_path = Path(td)
        base_root = td_path / "base_root"
        icd_root = td_path / "icd_root"
        icd_root.mkdir(parents=True, exist_ok=True)

        # base_root must remain non-existent until stage_verified_sysroot creates it fresh
        staging_report = verify_and_stage_service_inputs(
            inputs_dir, base_root, icd_root, packages_lock=packages_lock, repo_root=repo_root
        )
        (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
        (base_root / "etc/openxr/1").mkdir(parents=True, exist_ok=True)

        # Install the two cross-compiled ARM64 test clients into read-only base_root/usr/bin
        (base_root / "usr/bin/frico-xr-probe").write_bytes(probe_bytes)
        os.chmod(base_root / "usr/bin/frico-xr-probe", 0o755)
        (base_root / "usr/bin/frico-xr-headless-session-check").write_bytes(headless_bytes)
        os.chmod(base_root / "usr/bin/frico-xr-headless-session-check", 0o755)

        # Hardlinked read-only usr/ overlay adding ONLY Lavapipe ICD + libvulkan_lvp.so (zero extra bytes)
        usr_no_icd = base_root / "usr"
        usr_with_icd = td_path / "usr_with_icd"
        _build_hardlinked_usr_with_icd(usr_no_icd, icd_root / "usr", usr_with_icd)
        etc_root = base_root / "etc"

        supervisor_bin = td_path / "supervisor"
        _compile_sandbox_supervisor(supervisor_bin)

        base_svc_env = {
            "XRT_NO_STDIN": "1",
            "IPC_EXIT_ON_DISCONNECT": "1",
            "XRT_COMPOSITOR_NULL": "1",
            "SIMULATED_ENABLE": "1",
            "P_OVERRIDE_ACTIVE_CONFIG": "simulated",
            "SIMULATED_LEFT": "simple",
            "SIMULATED_RIGHT": "simple",
        }
        lavapipe_env = {
            **base_svc_env,
            "VK_DRIVER_FILES": icd_path,
            "VK_ICD_FILENAMES": icd_path,
            "LP_NUM_THREADS": "2",
        }

        def _parse_json_obj(text: str) -> dict[str, Any] | None:
            try:
                obj = json.loads(text)
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None

        # Case 1: Negative/control — genuine monado-service + client WITHOUT any Vulkan ICD
        r1 = _run_service_case_in_bwrap(
            usr_root=usr_no_icd,
            etc_root=etc_root,
            supervisor_bin=supervisor_bin,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-probe", "--format", "json"],
            extra_env=base_svc_env,
            socket_timeout_s=socket_timeout_s,
            client_timeout_s=client_timeout_s,
        )
        rep1 = _parse_json_obj(r1["client_stdout"])
        _, err1, sum1 = evaluate_service_probe_outcome(
            "service_no_icd_control",
            r1["client_rc"],
            rep1,
            r1["client_stderr"],
            r1["service_log"],
            r1["socket_ready"],
        )
        err1.extend(_service_execution_errors("service_no_icd_control", r1))
        all_errors.extend(err1)
        cases["service_no_icd_control"] = {
            "passed": not err1,
            "errors": err1,
            **sum1,
            "service_rc": r1["service_rc"],
            "supervisor_rc": r1["supervisor_rc"],
            "supervisor_stderr": r1["supervisor_stderr"],
            "client_stderr_excerpt": r1["client_stderr"].splitlines()[:8],
            "service_log_excerpt": r1["service_log"].splitlines()[:20],
        }

        # Case 2: Fallback observation with Lavapipe, without forcing the simulated builder.
        sim_off_env = {
            "XRT_NO_STDIN": "1",
            "IPC_EXIT_ON_DISCONNECT": "1",
            "XRT_COMPOSITOR_NULL": "1",
            "SIMULATED_ENABLE": "false",
            "VK_DRIVER_FILES": icd_path,
            "VK_ICD_FILENAMES": icd_path,
            "LP_NUM_THREADS": "2",
        }
        r2 = _run_service_case_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            supervisor_bin=supervisor_bin,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-headless-session-check"],
            extra_env=sim_off_env,
            socket_timeout_s=socket_timeout_s,
            client_timeout_s=client_timeout_s,
        )
        rep2 = _parse_json_obj(r2["client_stdout"])
        err2 = _service_execution_errors("service_simulated_disabled_control", r2)
        if not r2["socket_ready"]:
            err2.append("service_simulated_disabled_control: monado-service socket not ready")
        elif r2["client_rc"] not in (0, 1):
            err2.append(f"service_simulated_disabled_control: unexpected client exit {r2['client_rc']}")
        observation = _simulated_disabled_observation(rep2) if not err2 else "inconclusive"
        if observation == "inconclusive":
            err2.append("service_simulated_disabled_control: no conclusive software HMD observation")
        all_errors.extend(err2)
        cases["service_simulated_disabled_control"] = {
            "passed": not err2,
            "errors": err2,
            "socket_ready": r2["socket_ready"],
            "client_rc": r2["client_rc"],
            "service_rc": r2["service_rc"],
            "supervisor_rc": r2["supervisor_rc"],
            "supervisor_stderr": r2["supervisor_stderr"],
            "get_system_result": rep2.get("get_system_result") if isinstance(rep2, dict) else None,
            "system_name": rep2.get("system_name") if rep2 else None,
            "observation": observation,
            "simulated_fallback_occurred_despite_SIMULATED_ENABLE_false": {
                "simulated_fallback_observed": True,
                "hmd_unavailable": False,
            }.get(observation),
            "service_log_excerpt": [
                line
                for line in r2["service_log"].splitlines()
                if any(k in line.lower() for k in ("builder", "legacy", "simulated", "pico", "prober", "result:"))
            ][:15],
        }

        # Case 3: Positive — genuine monado-service + CPU Lavapipe + frico-xr-probe
        r3 = _run_service_case_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            supervisor_bin=supervisor_bin,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-probe", "--format", "json"],
            extra_env=lavapipe_env,
            socket_timeout_s=socket_timeout_s,
            client_timeout_s=client_timeout_s,
        )
        rep3 = _parse_json_obj(r3["client_stdout"])
        _, err3, sum3 = evaluate_service_probe_outcome(
            "service_lavapipe_probe",
            r3["client_rc"],
            rep3,
            r3["client_stderr"],
            r3["service_log"],
            r3["socket_ready"],
        )
        err3.extend(_service_execution_errors("service_lavapipe_probe", r3))
        all_errors.extend(err3)
        cases["service_lavapipe_probe"] = {
            "passed": not err3,
            "errors": err3,
            **sum3,
            "service_rc": r3["service_rc"],
            "supervisor_rc": r3["supervisor_rc"],
            "supervisor_stderr": r3["supervisor_stderr"],
            "probe_report": rep3,
            "service_log_excerpt": r3["service_log"].splitlines()[:20],
        }

        # Case 4: Positive — genuine monado-service + CPU Lavapipe + bounded XR_MND_headless session check
        r4 = _run_service_case_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            supervisor_bin=supervisor_bin,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-headless-session-check"],
            extra_env=lavapipe_env,
            socket_timeout_s=socket_timeout_s,
            client_timeout_s=client_timeout_s,
        )
        rep4 = _parse_json_obj(r4["client_stdout"])
        _, err4, sum4 = evaluate_headless_session_outcome(
            r4["client_rc"], rep4, r4["socket_ready"], expect_simulated_hmd=True
        )
        err4.extend(_service_execution_errors("service_lavapipe_headless_session", r4))
        all_errors.extend(err4)
        cases["service_lavapipe_headless_session"] = {
            "passed": not err4,
            "errors": err4,
            **sum4,
            "service_rc": r4["service_rc"],
            "supervisor_rc": r4["supervisor_rc"],
            "supervisor_stderr": r4["supervisor_stderr"],
            "headless_report": rep4,
            "client_stderr_excerpt": r4["client_stderr"].splitlines()[:8],
            "service_log_excerpt": r4["service_log"].splitlines()[:20],
        }

    return {
        "schema_version": 1,
        "diagnostic": "frico-real-monado-service-isolated-sandbox",
        "status": "pass" if not all_errors else "fail",
        "isolation": {
            "runner": f"bwrap --unshare-all --clearenv + qemu-aarch64 -cpu {qemu_cpu}",
            "network_access": False,
            "host_user_files_mounted": False,
            "host_sockets_mounted": False,
            "hardware_devices_mounted": False,
            "steamvr_executed": False,
            "simulated_hmd_and_null_compositor_only": True,
        },
        "staging": staging_report,
        "cases": cases,
        "errors": all_errors,
    }


def run_self_test(repo_root: Path = DEFAULT_REPO_ROOT) -> int:
    """Strictly offline self-tests (zero network, zero downloads, zero sandbox execution)."""
    pins = resolve_service_closure_pins(repo_root)
    assert pins["unique_package_count"] == 51, f"expected 51 unique pkgs (39 driver+2 oxr+10 lavapipe), got {pins['unique_package_count']}"
    assert pins["driver_composed_package_count"] == 39
    assert pins["total_compressed_bytes"] == 197_409_859
    assert {
        name: (resolution["chosen"]["version"], [pin["version"] for pin in resolution["rejected"]])
        for name, resolution in pins["conflict_resolutions"].items()
    } == {
        "libdrm": ("2.4.134-1", ["2.4.129-1"]),
        "systemd-libs": ("257.7-2.2", ["258.2-2"]),
        "wayland": ("1.26.0-1", ["1.24.0-1"]),
    }

    # Fail closed on any unexpected SHA-256 conflict across manifests
    try:
        resolve_service_closure_pins(
            repo_root,
            extra_conflicts={
                "zlib": [
                    {
                        "name": "zlib",
                        "repo": "core",
                        "version": "9.9.9-1",
                        "filename": "zlib-9.9.9-1-aarch64.pkg.tar.zst",
                        "url": "https://example.invalid/zlib",
                        "license": ["Zlib"],
                        "size": 100,
                        "sha256": "f" * 64,
                        "source_manifest": "synthetic-conflict",
                    }
                ]
            },
        )
    except ServiceDiagError as exc:
        assert "Unresolved SHA-256 conflict across manifests for package 'zlib'" in str(exc), exc
    else:
        raise AssertionError("must fail closed on undeclared manifest SHA-256 conflict")

    contract = service_guest_contract(repo_root)
    assert contract["scope_boundaries"]["simulated_hmd_only"] is True
    assert contract["scope_boundaries"]["claims_real_tracking_input_or_panel_hz"] is False

    # Evaluator positive + negative/contradiction regressions
    synth_exts = [{"name": k, "version": v} for k, v in client_diag.REQUIRED_MONADO_EXTENSIONS.items()]
    while len(synth_exts) < client_diag.EXPECTED_MONADO_EXTENSION_COUNT:
        synth_exts.append({"name": f"XR_SYNTH_{len(synth_exts)}", "version": 1})

    good_probe = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
            "name": "Monado(XRT) by Collabora et al",
            "version": "25.1.0",
        },
        "hmd": {
            "available": True,
            "get_system_result": "XR_SUCCESS",
            "tracking_capabilities": {"orientation_tracking": True, "position_tracking": True},
        },
        "stereo_view_configuration": {
            "available": True,
            "view_count": 2,
            "views": [
                {"recommended_image_rect_width": 1280, "recommended_image_rect_height": 1280},
                {"recommended_image_rect_width": 1280, "recommended_image_rect_height": 1280},
            ],
        },
        "display_refresh_rate": {"query_status": "enumerated_headless", "supported_rates_hz": [20.0]},
        "interaction_profile_checks": {
            "profiles": [
                {"profile": "/interaction_profiles/khr/simple_controller", "status": "accepted"},
                {"profile": "/interaction_profiles/bytedance/pico4_controller", "status": "accepted"},
            ]
        },
        "extensions": {"total_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT, "truncated": False, "all": synth_exts},
    }
    ok, errs, _ = evaluate_service_probe_outcome("service_lavapipe_probe", 0, good_probe, "", "", True)
    assert ok and not errs, errs

    # Reject missing socket, contradictory HMD without ICD, or missing refresh query
    ok_ns, _, _ = evaluate_service_probe_outcome("service_lavapipe_probe", 0, good_probe, "", "", False)
    assert not ok_ns, "must reject when socket_ready=False"

    ok_no_icd_bad, _, _ = evaluate_service_probe_outcome("service_no_icd_control", 0, good_probe, "", "XRT_ERROR_VULKAN", True)
    assert not ok_no_icd_bad, "no-ICD control must reject hmd.available=True"

    no_icd_good = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
            "name": "Monado",
        },
        "hmd": {"available": False, "get_system_result": "XR_ERROR_FORM_FACTOR_UNAVAILABLE"},
        "stereo_view_configuration": {"available": False, "view_count": 0, "views": []},
        "display_refresh_rate": {"query_status": "skipped_no_hmd"},
        "extensions": {"total_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT, "truncated": False, "all": synth_exts},
    }
    ok_nicd, errs_nicd, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 0, no_icd_good, "", "ERROR [compositor_init_vulkan] XRT_ERROR_VULKAN", True
    )
    assert ok_nicd and not errs_nicd, errs_nicd

    no_icd_instance_failed = dict(
        no_icd_good,
        runtime={
            "available": False,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        },
        hmd={"available": False, "get_system_result": None},
    )
    ok_nicd_instance, errs_nicd_instance, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 1, no_icd_instance_failed, "", "VK_ERROR_INCOMPATIBLE_DRIVER", True
    )
    assert ok_nicd_instance and not errs_nicd_instance, errs_nicd_instance

    ok_nicd_nolog, _, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 0, no_icd_good, "", "Vulkan loader started\nfailed to create socket", True
    )
    assert not ok_nicd_nolog, "no-ICD control must require genuine Vulkan/ICD failure evidence"
    ok_nicd_crash, _, _ = evaluate_service_probe_outcome(
        "service_no_icd_control", 139, no_icd_good, "", "XRT_ERROR_VULKAN", True
    )
    assert not ok_nicd_crash, "no-ICD control must reject a crashed client even with a valid report"

    good_session_headless = {
        "tool": "frico-xr-headless-session-check",
        "loader_ok": True,
        "enumerate_extensions_result": "XR_SUCCESS",
        "extension_count": client_diag.EXPECTED_MONADO_EXTENSION_COUNT,
        "headless_extension_advertised": True,
        "timespec_extension_advertised": True,
        "create_instance_result": "XR_SUCCESS",
        "runtime_name": "Monado(XRT) by Collabora et al 'v25.1.0'",
        "runtime_version": "25.1.0",
        "get_system_result": "XR_SUCCESS",
        "get_system_properties_result": "XR_SUCCESS",
        "system_name": EXPECTED_SIMULATED_SYSTEM_NAME,
        "orientation_tracking": True,
        "position_tracking": True,
        "stereo_view_count": 2,
        "recommended_view_size": [320, 240],
        "simple_controller_profile_accepted": True,
        "pico4_controller_profile_accepted": True,
        "create_session_result": "XR_SUCCESS",
        "enumerated_refresh_rates_hz": [20.0],
        "saw_session_ready": True,
        "begin_session_result": "XR_SUCCESS",
        "convert_timespec_result": "XR_SUCCESS",
        "converted_display_time": 23180166,
        "wait_frame_result": "XR_SUCCESS",
        "wait_frame_should_render": False,
        "predicted_display_time": 0,
        "predicted_display_period": 0,
        "begin_frame_result": "XR_ERROR_CALL_ORDER_INVALID",
        "locate_time_source": "convert_timespec",
        "locate_display_time": 23180166,
        "locate_views_result": "XR_SUCCESS",
        "located_view_count": 2,
        "views_orientation_valid": True,
        "views_position_valid": True,
        "views_math_valid": True,
        "stereo_view_separation_m": 0.063,
        "locate_space_result": "XR_SUCCESS",
        "space_orientation_valid": True,
        "space_position_valid": True,
        "space_math_valid": True,
        "end_frame_result": None,
        "frame_loop_supported": False,
        "end_session_result": "XR_SUCCESS",
        "session_lifecycle_ok": True,
    }
    ok_s, errs_s, _ = evaluate_headless_session_outcome(0, good_session_headless, True)
    assert ok_s and not errs_s, errs_s

    good_session_frame_loop = {
        **good_session_headless,
        "wait_frame_should_render": True,
        "predicted_display_time": 1000000000,
        "predicted_display_period": 50000000,
        "begin_frame_result": "XR_SUCCESS",
        "locate_time_source": "wait_frame",
        "locate_display_time": 1000000000,
        "end_frame_result": "XR_SUCCESS",
        "frame_loop_supported": True,
    }
    ok_sf, errs_sf, _ = evaluate_headless_session_outcome(0, good_session_frame_loop, True)
    assert ok_sf and not errs_sf, errs_sf

    for key, invalid in (
        ("system_name", "Simulated HMD"),
        ("begin_session_result", "XR_ERROR_SESSION_NOT_READY"),
        ("locate_time_source", None),
        ("locate_display_time", 0),
        ("convert_timespec_result", "XR_ERROR_TIME_INVALID"),
        ("begin_frame_result", "XR_SUCCESS"),
        ("begin_frame_result", None),
        ("frame_loop_supported", True),
        ("views_math_valid", False),
        ("stereo_view_separation_m", 0.0),
        ("space_position_valid", False),
        ("pico4_controller_profile_accepted", False),
    ):
        bad_session = {**good_session_headless, key: invalid}
        ok_bad, _, _ = evaluate_headless_session_outcome(0, bad_session, True)
        assert not ok_bad, f"must reject invalid {key}={invalid!r} on headless session"

    for key, invalid in (
        ("predicted_display_period", 0),
        ("end_frame_result", None),
        ("frame_loop_supported", False),
    ):
        bad_fl = {**good_session_frame_loop, key: invalid}
        ok_bad, _, _ = evaluate_headless_session_outcome(0, bad_fl, True)
        assert not ok_bad, f"must reject invalid {key}={invalid!r} on frame-loop session"

    assert _simulated_disabled_observation(good_session_headless) == "simulated_fallback_observed"
    assert _simulated_disabled_observation(dict(good_session_headless, system_name="Simulated HMD")) == "inconclusive"
    assert _simulated_disabled_observation(dict(good_session_headless, system_name="PICO 4")) == "inconclusive"
    assert _simulated_disabled_observation(dict(good_session_headless, get_system_result=None)) == "inconclusive"
    no_hmd = dict(good_session_headless, get_system_result="XR_ERROR_FORM_FACTOR_UNAVAILABLE", system_name=None)
    assert _simulated_disabled_observation(no_hmd) == "hmd_unavailable"
    assert not _service_execution_errors("test", {"supervisor_rc": 0, "client_timed_out": False})
    assert len(_service_execution_errors("test", {"supervisor_rc": 2, "client_timed_out": True})) == 2

    # FIFO nonblocking rejection check
    with tempfile.TemporaryDirectory(prefix="frico-svc-selftest-") as td:
        td_path = Path(td)
        fifo = td_path / pins["packages"][0]["filename"]
        os.mkfifo(fifo)
        try:
            verify_and_stage_service_inputs(td_path, td_path / "b", td_path / "i", repo_root=repo_root)
        except (ServiceDiagError, client_diag.DiagError):
            pass
        else:
            raise AssertionError("verify_and_stage_service_inputs must reject FIFO without blocking")

    print("PASS: real_monado_service_diag offline self-test succeeded")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Isolated offline ARM64 genuine monado-service + OpenXR client diagnostic."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pins", help="Print resolved 51-package closure pins and three conflict resolutions (JSON)")
    sub.add_parser("service-contract", help="Print compact reusable guest service contract for vm/ (JSON)")
    sub.add_parser("self-test", help="Run strictly offline unit self-tests")

    p_ver = sub.add_parser(
        "verify-inputs",
        help="Verify all 51 local package archives offline",
        description="Verify and temporarily stage the 51 pinned packages (197,409,859 bytes); run no services.",
    )
    p_ver.add_argument("--inputs-dir", type=Path, required=True, help="Flat directory of pinned package archives")
    p_ver.add_argument("--packages-lock", type=Path, help="Optional local pinned Overpressure packages.lock")

    p_run = sub.add_parser(
        "run",
        help="Run isolated ARM64 Monado and OpenXR software simulation checks",
        description="Run no-ICD and simulated-fallback controls plus Lavapipe probe and headless frame/pose checks.",
    )
    p_run.add_argument("--inputs-dir", type=Path, required=True, help="Flat directory of pinned package archives")
    p_run.add_argument("--probe-bin", type=Path, required=True, help="ARM64 frico-xr-probe executable")
    p_run.add_argument("--headless-bin", type=Path, required=True, help="ARM64 frico-xr-headless-session-check executable")
    p_run.add_argument("--packages-lock", type=Path, help="Optional local pinned Overpressure packages.lock")
    p_run.add_argument("--work-dir", type=Path, help="Existing parent directory for temporary staging")
    p_run.add_argument("--qemu-cpu", default=DEFAULT_QEMU_CPU, help="QEMU CPU model (default: %(default)s)")
    p_run.add_argument("--socket-timeout", type=int, default=20, help="Seconds to wait for the socket (default: %(default)s)")
    p_run.add_argument("--client-timeout", type=int, default=45, help="Client timeout in seconds (default: %(default)s)")

    args = parser.parse_args(argv)
    if args.cmd == "run" and (args.socket_timeout <= 0 or args.client_timeout <= 0):
        p_run.error("--socket-timeout and --client-timeout must be positive")
    try:
        if args.cmd == "pins":
            print(json.dumps(resolve_service_closure_pins(), indent=2))
            return 0
        if args.cmd == "service-contract":
            print(json.dumps(service_guest_contract(), indent=2))
            return 0
        if args.cmd == "self-test":
            return run_self_test()
        if args.cmd == "verify-inputs":
            with tempfile.TemporaryDirectory(prefix="frico-svc-ver-") as td:
                rep = verify_and_stage_service_inputs(
                    args.inputs_dir,
                    Path(td) / "base",
                    Path(td) / "icd",
                    packages_lock=args.packages_lock,
                )
            print(json.dumps({"status": "ok", **rep}, indent=2))
            return 0
        if args.cmd == "run":
            rep = run_isolated_service_diagnostic(
                args.inputs_dir,
                args.probe_bin,
                args.headless_bin,
                packages_lock=args.packages_lock,
                work_dir=args.work_dir,
                qemu_cpu=args.qemu_cpu,
                socket_timeout_s=args.socket_timeout,
                client_timeout_s=args.client_timeout,
            )
            print(json.dumps(rep, indent=2))
            return 0 if rep["status"] == "pass" else 1
    except (ServiceDiagError, client_diag.DiagError, RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
