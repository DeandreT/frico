#!/usr/bin/env python3
# ruff: noqa: EXE001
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
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any, BinaryIO
import urllib.parse

TOOLS_DIR = Path(__file__).resolve().parent
XR_DIR = TOOLS_DIR.parent
DEFAULT_REPO_ROOT = XR_DIR.parent

if not sys.path or sys.path[0] != str(TOOLS_DIR):
    sys.path.insert(0, str(TOOLS_DIR))

import _monado_service_evidence
import _monado_service_inputs
import _monado_service_sandbox
import _monado_service_selftest
import _monado_verified_inputs as _verified_inputs
import real_monado_openxr_diag as client_diag

MAX_COMPRESSED_BYTES = 320 * 1024 * 1024
MAX_DECOMPRESSED_TAR_BYTES = 400 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 180 * 1024 * 1024  # libLLVM is ~140 MiB uncompressed
# Explicit conflict resolution policy across xr/driver manifests and graphics lavapipe manifest.
# Steam Frame hotfix (packages.lock) versions are deliberately preferred over older/newer Holo preview
# packages so exactly one coherent ABI set exists in the sandbox (no silent overwrites).
EXPLICIT_CONFLICT_POLICY: dict[str, dict[str, Any]] = {
    "libdrm": {
        "chosen_version": "2.4.134-1",
        "chosen_sha256": "62437cdbd0a9d388f1720160610ce988c988e1494b837f8444221e5a3d675ccb",
        "rejected_sha256s": (
            "3307b5732bdaa2fbe0a0a5ec3d1612b07259df7e608a8180bf6af2e74d4775d8",
        ),
        "rationale": "Prefer Steam Frame hotfix 0.3.x packages.lock pin (2.4.134-1) over Holo preview 2.4.129-1.",
    },
    "systemd-libs": {
        "chosen_version": "257.7-2.2",
        "chosen_sha256": "7d75b02a6b0637f8a5ad8d674b23d748bec456a08b9ed675c83dd8e4176e128d",
        "rejected_sha256s": (
            "0cce448dd881fc70fcdb827801b07f9ea9e382e2d7cfb1189f8f436271d3e343",
        ),
        "rationale": (
            "Prefer Steam Frame hotfix 0.3.x packages.lock pin (257.7-2.2) over newer Holo preview 258.2-2 "
            "to match the target Steam Frame systemd ABI."
        ),
    },
    "wayland": {
        "chosen_version": "1.26.0-1",
        "chosen_sha256": "0419170c5c145d11a245ac800c20b49c4d171b8b37d00388504f958b4c444ba6",
        "rejected_sha256s": (
            "a7869a1679eeb0d8a02e690bf13939a5f103cb354e7f46dca3f5395b14c8f940",
        ),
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

# Public and private entrypoint names used by the controller and stereo tools.
ServiceDiagError = _monado_service_inputs.ServiceDiagError
DEFAULT_QEMU_CPU = _monado_service_sandbox.DEFAULT_QEMU_CPU
EXPECTED_SIMULATED_SYSTEM_NAME = _monado_service_evidence.EXPECTED_SIMULATED_SYSTEM_NAME
evaluate_service_probe_outcome = _monado_service_evidence.evaluate_service_probe_outcome
evaluate_headless_session_outcome = (
    _monado_service_evidence.evaluate_headless_session_outcome
)
_service_execution_errors = _monado_service_evidence._service_execution_errors
_simulated_disabled_observation = (
    _monado_service_evidence._simulated_disabled_observation
)
_stage_bytes_or_symlink_no_overwrite = (
    _monado_service_inputs._stage_bytes_or_symlink_no_overwrite
)
_parse_supervisor_output = _monado_service_sandbox._parse_supervisor_output
_compile_sandbox_supervisor = _monado_service_sandbox._compile_sandbox_supervisor
_build_hardlinked_usr_with_icd = _monado_service_sandbox._build_hardlinked_usr_with_icd
_run_service_case_in_bwrap = _monado_service_sandbox._run_service_case_in_bwrap
tarfile = _monado_service_inputs.tarfile


def _select_extract_member(pkg_name: str, rel: str) -> bool:
    return _monado_service_inputs._select_extract_member(
        pkg_name, rel, LAVAPIPE_ICD_FILES, LAVAPIPE_EXTRA_XCB_LIBS
    )


def _extract_pkg_to_tree(
    pkg_name: str,
    pkg_path: Path,
    base_root: Path,
    icd_root: Path,
    seen_paths: dict[str, str],
    *,
    verified: BinaryIO,
) -> tuple[list[str], int]:
    return _monado_service_inputs._extract_pkg_to_tree(
        pkg_name,
        pkg_path,
        base_root,
        icd_root,
        seen_paths,
        verified=verified,
        select_member=_select_extract_member,
        store_member=_stage_bytes_or_symlink_no_overwrite,
        icd_files=LAVAPIPE_ICD_FILES,
        allowed_licenses=ALLOWED_SERVICE_PKGINFO_LICENSES,
        custom_license_packages=CUSTOM_PKGINFO_ALLOWLIST,
        max_file_bytes=MAX_EXTRACTED_FILE_BYTES,
        max_decompressed_bytes=MAX_DECOMPRESSED_TAR_BYTES,
    )


def run_self_test(repo_root: Path = DEFAULT_REPO_ROOT) -> int:
    """Run strictly offline service tests (no downloads or sandbox calls)."""
    return _monado_service_selftest.run_self_test(
        repo_root,
        resolve_pins=resolve_service_closure_pins,
        service_contract=service_guest_contract,
        verify_inputs=verify_and_stage_service_inputs,
    )


def _import_driver_smoke(repo_root: Path = DEFAULT_REPO_ROOT) -> ModuleType:
    """Import read-only public API from sibling xr/driver/frico_xr_driver/smoke.py."""
    driver_root = str(repo_root / "xr/driver")
    if driver_root not in sys.path:
        sys.path.insert(0, driver_root)
    from frico_xr_driver import smoke as driver_smoke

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
    drv_manifest = driver_smoke.load_manifest(
        repo_root / "xr/driver/manifests/pico4_driver_monado_closure.json"
    )
    delta_manifest = driver_smoke.load_service_basalt_delta(
        repo_root / "xr/driver/manifests/pico4_monado_basalt_delta.json"
    )
    full_driver_manifest = driver_smoke.compose_service_basalt_manifest(
        drv_manifest, delta_manifest
    )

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
        (
            "xr/driver/frico_xr_driver.smoke.compose_service_basalt_manifest",
            full_driver_pkgs,
        ),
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
                if (
                    int(unique_by_sha[sha]["size"]) != int(c["size"])
                    or unique_by_sha[sha]["filename"] != c["filename"]
                ):
                    raise ServiceDiagError(
                        f"Inconsistent metadata for identical SHA-256 on package {name!r}"
                    )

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
    lavapipe_delta_pkg_names = sorted(
        p["name"] for p in lava_pkgs if p["name"] not in driver_pkg_names
    )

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
        "overpressure_packages_lock": oxr["pin_references"][
            "overpressure_packages_lock"
        ],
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
                "accepted_observations": [
                    "simulated_fallback_observed",
                    "hmd_unavailable",
                ],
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


def verify_and_stage_service_inputs(
    inputs_dir: Path,
    base_root: Path,
    icd_root: Path,
    *,
    packages_lock: Path | None = None,
    repo_root: Path = DEFAULT_REPO_ROOT,
    scratch_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify all 51 pinned packages and stage base + ICD trees by reusing xr/driver & client_diag APIs."""
    pins = resolve_service_closure_pins(repo_root)
    driver_smoke = _import_driver_smoke(repo_root)
    full_driver_manifest = driver_smoke.compose_service_basalt_manifest(
        driver_smoke.load_manifest(
            repo_root / "xr/driver/manifests/pico4_driver_monado_closure.json"
        ),
        driver_smoke.load_service_basalt_delta(
            repo_root / "xr/driver/manifests/pico4_monado_basalt_delta.json"
        ),
    )

    lock_entries: dict[str, str] | None = None
    if packages_lock is not None:
        lock_entries = client_diag._parse_packages_lock(
            packages_lock,
            pins["overpressure_packages_lock"]["sha256"],
            scratch_dir=scratch_dir,
        )

    # Finish the ordered precheck before any consumer extracts a member.
    digests: dict[str, _verified_inputs.PackageDigest] = {}
    packages = pins["packages"]
    for pkg in packages:
        filename = pkg["filename"]
        digest = _verified_inputs.package_digest(inputs_dir / filename)
        _verified_inputs.check_pin(pkg, digest, error=ServiceDiagError)
        if (
            lock_entries is not None
            and filename in lock_entries
            and lock_entries[filename] != digest[0]
        ):
            raise ServiceDiagError(f"{filename}: packages.lock mismatch")
        digests[filename] = digest

    with (
        tempfile.TemporaryDirectory(
            prefix="frico-monado-service-inputs-", dir=scratch_dir
        ) as td,
        ExitStack() as stack,
    ):
        stage = Path(td)
        snapshots = {
            name: stack.enter_context(
                _verified_inputs.package_snapshot(inputs_dir / name, digest, stage)
            )
            for name, digest in digests.items()
        }
        # Keep the driver's existing protection against staging over the caller's inputs.
        driver_smoke._validate_fresh_output_dir(
            base_root, [inputs_dir], label="sysroot_dir"
        )
        driver_dir = stage / "driver-packages"
        driver_dir.mkdir(mode=0o700)
        for pkg in full_driver_manifest.packages:
            verified, _ = snapshots[pkg.filename]
            # The unchanged driver consumes regular files by their manifest basename.
            with (driver_dir / pkg.filename).open("xb") as output:
                shutil.copyfileobj(verified, output, length=1024 * 1024)
        driver_stage_rep = driver_smoke.stage_verified_sysroot(
            full_driver_manifest, driver_dir, base_root
        )

        seen_paths = dict.fromkeys(
            driver_stage_rep.get("verified_members", {}), "xr/driver"
        )
        # Layer 2: Apply the client policy to the already verified service inputs.
        oxr_rep, oxr_extracted = client_diag._verify_input_packages(
            inputs_dir,
            client_diag.resolve_diagnostic_pins(repo_root),
            lock_entries,
            stage,
            snapshots=snapshots,
        )
        for rel, (kind, payload) in oxr_extracted.items():
            _stage_bytes_or_symlink_no_overwrite(
                base_root, rel, kind, payload, seen_paths, "xr/openxr_client"
            )

        # Layer 3: Stage the allowlisted Lavapipe delta and extra XCB library members.
        pkg_by_name = {pkg["name"]: pkg for pkg in packages}
        for name in [*pins["lavapipe_delta_packages"], "libxcb"]:
            pkg_path = inputs_dir / pkg_by_name[name]["filename"]
            verified, _ = snapshots[pkg_path.name]
            verified.seek(0)
            _extract_pkg_to_tree(
                name, pkg_path, base_root, icd_root, seen_paths, verified=verified
            )

        for icd_rel in LAVAPIPE_ICD_FILES:
            if not (icd_root / icd_rel).is_file():
                raise ServiceDiagError(
                    f"Lavapipe ICD artifact missing from staging overlay: {icd_rel}"
                )

    return {
        "verified_package_count": len(packages),
        "total_compressed_bytes": sum(size for _, size in digests.values()),
        "driver_staged_entries": driver_stage_rep["staged_entries_count"],
        "driver_verified_elf_members": driver_stage_rep["verified_elf_members_count"],
        "openxr_client_verified_members": len(oxr_rep["verified_member_digests"]),
        "packages_lock_verified": lock_entries is not None,
        "conflict_resolutions": pins["conflict_resolutions"],
    }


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
        probe_bin,
        max_bytes=client_diag.MAX_EXTRACTED_FILE_BYTES,
        nofollow=True,
        label=str(probe_bin),
    )
    client_diag._parse_aarch64_elf_info(probe_bytes, str(probe_bin))
    headless_bytes = client_diag._read_regular_file_bytes(
        headless_bin,
        max_bytes=client_diag.MAX_EXTRACTED_FILE_BYTES,
        nofollow=True,
        label=str(headless_bin),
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
            inputs_dir,
            base_root,
            icd_root,
            packages_lock=packages_lock,
            repo_root=repo_root,
            scratch_dir=td_path,
        )
        (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
        (base_root / "etc/openxr/1").mkdir(parents=True, exist_ok=True)

        # Install the two cross-compiled ARM64 test clients into read-only base_root/usr/bin
        (base_root / "usr/bin/frico-xr-probe").write_bytes(probe_bytes)
        os.chmod(base_root / "usr/bin/frico-xr-probe", 0o755)
        (base_root / "usr/bin/frico-xr-headless-session-check").write_bytes(
            headless_bytes
        )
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
            err2.append(
                "service_simulated_disabled_control: monado-service socket not ready"
            )
        elif r2["client_rc"] not in (0, 1):
            err2.append(
                f"service_simulated_disabled_control: unexpected client exit {r2['client_rc']}"
            )
        observation = (
            _simulated_disabled_observation(rep2) if not err2 else "inconclusive"
        )
        if observation == "inconclusive":
            err2.append(
                "service_simulated_disabled_control: no conclusive software HMD observation"
            )
        all_errors.extend(err2)
        cases["service_simulated_disabled_control"] = {
            "passed": not err2,
            "errors": err2,
            "socket_ready": r2["socket_ready"],
            "client_rc": r2["client_rc"],
            "service_rc": r2["service_rc"],
            "supervisor_rc": r2["supervisor_rc"],
            "supervisor_stderr": r2["supervisor_stderr"],
            "get_system_result": rep2.get("get_system_result")
            if isinstance(rep2, dict)
            else None,
            "system_name": rep2.get("system_name") if rep2 else None,
            "observation": observation,
            "simulated_fallback_occurred_despite_SIMULATED_ENABLE_false": {
                "simulated_fallback_observed": True,
                "hmd_unavailable": False,
            }.get(observation),
            "service_log_excerpt": [
                line
                for line in r2["service_log"].splitlines()
                if any(
                    k in line.lower()
                    for k in (
                        "builder",
                        "legacy",
                        "simulated",
                        "pico",
                        "prober",
                        "result:",
                    )
                )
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Isolated offline ARM64 genuine monado-service + OpenXR client diagnostic."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser(
        "pins",
        help="Print resolved 51-package closure pins and three conflict resolutions (JSON)",
    )
    sub.add_parser(
        "service-contract",
        help="Print compact reusable guest service contract for vm/ (JSON)",
    )
    sub.add_parser("self-test", help="Run strictly offline unit self-tests")

    p_ver = sub.add_parser(
        "verify-inputs",
        help="Verify all 51 local package archives offline",
        description="Verify and temporarily stage the 51 pinned packages (197,409,859 bytes); run no services.",
    )
    p_ver.add_argument(
        "--inputs-dir",
        type=Path,
        required=True,
        help="Flat directory of pinned package archives",
    )
    p_ver.add_argument(
        "--packages-lock",
        type=Path,
        help="Optional local pinned Overpressure packages.lock",
    )

    p_run = sub.add_parser(
        "run",
        help="Run isolated ARM64 Monado and OpenXR software simulation checks",
        description="Run no-ICD and simulated-fallback controls plus Lavapipe probe and headless frame/pose checks.",
    )
    p_run.add_argument(
        "--inputs-dir",
        type=Path,
        required=True,
        help="Flat directory of pinned package archives",
    )
    p_run.add_argument(
        "--probe-bin", type=Path, required=True, help="ARM64 frico-xr-probe executable"
    )
    p_run.add_argument(
        "--headless-bin",
        type=Path,
        required=True,
        help="ARM64 frico-xr-headless-session-check executable",
    )
    p_run.add_argument(
        "--packages-lock",
        type=Path,
        help="Optional local pinned Overpressure packages.lock",
    )
    p_run.add_argument(
        "--work-dir", type=Path, help="Existing parent directory for temporary staging"
    )
    p_run.add_argument(
        "--qemu-cpu",
        default=DEFAULT_QEMU_CPU,
        help="QEMU CPU model (default: %(default)s)",
    )
    p_run.add_argument(
        "--socket-timeout",
        type=int,
        default=20,
        help="Seconds to wait for the socket (default: %(default)s)",
    )
    p_run.add_argument(
        "--client-timeout",
        type=int,
        default=45,
        help="Client timeout in seconds (default: %(default)s)",
    )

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
    except (
        ServiceDiagError,
        client_diag.DiagError,
        RuntimeError,
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
