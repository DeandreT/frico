# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Optional XR, Turnip, and audio staging plans."""

from __future__ import annotations

import os
from pathlib import Path
import sys

from .plan_state import StagingPlan
from .policy import (
    _FORBIDDEN_LICENSE_TOKENS,
    _TURNIP_REVIEWED_PKGINFO_CUSTOM,
    _XR_DRIVER_REVIEWED_CUSTOM_RAW,
    ALLOWED_PACKAGE_ARCHES,
    AUDIO_ABI_PINS_REL,
    AUDIO_MISMATCH_SUBDIR,
    LAVAPIPE_MANIFEST_REL,
    MAX_SINGLE_FILE_BYTES,
    TURNIP_MANIFEST_REL,
    XR_DRIVER_MANIFEST_REL,
    XR_DRIVER_SMOKE_REL,
    XR_MONADO_BASALT_DELTA_REL,
    XR_MONADO_DIAG_REL,
    XR_SERVICE_DIAG_REL,
    DevToolError,
    PinnedInput,
    _load_fixed_json,
    _load_fixed_python_module,
    _normalize_licenses,
    _resolve_fixed_repo_file,
    _validate_basename,
    _validate_foss_metadata,
    _validate_sha256,
    _validate_url,
)


def add_xr_closure_manifest(
    plan: StagingPlan,
    rel_path: Path,
    *,
    role: str,
    label_prefix: str,
    required_false_scope_keys: tuple[str, ...],
    only_filenames: set[str] | None = None,
) -> None:
    drv_data = _load_fixed_json(plan.repo_root, rel_path)
    drv_scope = drv_data.get("scope_boundaries")
    if not isinstance(drv_scope, dict) or any(
        drv_scope.get(k) is not False for k in required_false_scope_keys
    ):
        raise DevToolError(
            f"{rel_path} must declare {', '.join(f'{k}=false' for k in required_false_scope_keys)}"
        )
    drv_pkgs = drv_data.get("packages")
    if not isinstance(drv_pkgs, list) or not drv_pkgs:
        raise DevToolError(f"{rel_path} packages list is missing or empty")
    matched: set[str] = set()
    for idx, pkg in enumerate(drv_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"{label_prefix}.packages[{idx}] must be an object")
        label = f"{label_prefix}.packages[{idx}]"
        pkg_name = str(pkg.get("name", "")).strip()
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        if only_filenames is not None and fname not in only_filenames:
            continue
        matched.add(fname)
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        arch = pkg.get("arch")
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        size = pkg.get("size")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        repo = str(pkg.get("repo", ""))
        lock_match = pkg.get("overpressure_lock_match")
        if repo != "overpressure-packages-2026.12.6" and lock_match is not True:
            raise DevToolError(
                f"{label} ({fname}) must match overpressure packages.lock"
            )
        if (
            repo == "overpressure-packages-2026.12.6"
            and (None, fname) not in plan.items_by_key
        ):
            raise DevToolError(
                f"{label} ({fname}) from overpressure release must already be pinned by target/"
            )

        vspdx = pkg.get("verified_spdx_license")
        if not isinstance(vspdx, str) or not vspdx.strip():
            raise DevToolError(f"{label} is missing verified_spdx_license")
        _validate_foss_metadata(fname, (vspdx,), f"{label}.verified_spdx_license")

        raw_lics = _normalize_licenses(pkg.get("license"), f"{label}.license")
        for raw_entry in raw_lics:
            low_raw = raw_entry.strip().lower()
            if not low_raw:
                raise DevToolError(f"{label}.license contains an empty entry")
            for token in _FORBIDDEN_LICENSE_TOKENS:
                if token in low_raw:
                    raise DevToolError(
                        f"Refusing non-FOSS raw license in {label}: {raw_entry!r}"
                    )
            expected_spdx = _XR_DRIVER_REVIEWED_CUSTOM_RAW.get((pkg_name, low_raw))
            if expected_spdx is not None:
                if vspdx.strip() != expected_spdx:
                    raise DevToolError(
                        f"Unreviewed/modified verified_spdx_license for {pkg_name!r}: "
                        f"got {vspdx!r}, expected {expected_spdx!r}"
                    )
            else:
                _validate_foss_metadata(fname, (raw_entry,), f"{label}.license")

        url = _validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=size,
                max_bytes=size,
                licenses=(vspdx.strip(),),
                role=role,
                source_manifest=str(rel_path),
            )
        )
    if only_filenames is not None and matched != only_filenames:
        missing_f = sorted(only_filenames - matched)
        raise DevToolError(f"Reused package(s) missing from {rel_path}: {missing_f}")


def add_xr_service(plan: StagingPlan) -> None:
    canonical_root = plan.repo_root.resolve(strict=True)
    # Pre-verify every fixed repo file consumed by resolve_service_closure_pins
    # stays strictly inside the repository without symlinks.
    _resolve_fixed_repo_file(
        plan.repo_root, XR_SERVICE_DIAG_REL, "xr service diagnostic"
    )
    _resolve_fixed_repo_file(plan.repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic")
    _resolve_fixed_repo_file(plan.repo_root, XR_DRIVER_MANIFEST_REL, "manifest")
    _resolve_fixed_repo_file(plan.repo_root, XR_MONADO_BASALT_DELTA_REL, "manifest")
    lava_data = _load_fixed_json(plan.repo_root, LAVAPIPE_MANIFEST_REL)
    if (
        lava_data.get("license") != "MIT"
        or not isinstance(lava_data.get("packages"), list)
        or not lava_data["packages"]
    ):
        raise DevToolError(
            f"{LAVAPIPE_MANIFEST_REL} must declare MIT license and a non-empty packages list"
        )
    if os.path.lexists(canonical_root / XR_DRIVER_SMOKE_REL):
        _resolve_fixed_repo_file(plan.repo_root, XR_DRIVER_SMOKE_REL, "xr driver smoke")

    prev_sys_path = list(sys.path)
    prev_no_bytecode = sys.dont_write_bytecode
    isolated_mod_names = (
        "real_monado_openxr_diag",
        "frico_xr_driver",
        "frico_xr_driver.smoke",
    )
    saved_mods = {
        name: sys.modules.pop(name)
        for name in isolated_mod_names
        if name in sys.modules
    }
    sys.dont_write_bytecode = True
    try:
        svc_mod = _load_fixed_python_module(
            plan.repo_root, XR_SERVICE_DIAG_REL, "xr service diagnostic"
        )
        resolver = getattr(svc_mod, "resolve_service_closure_pins", None)
        if not callable(resolver):
            raise DevToolError(
                "Shipped xr service diagnostic resolve_service_closure_pins is missing or not callable"
            )
        try:
            svc_closure = resolver(canonical_root)
        except Exception as exc:
            raise DevToolError(
                f"Failed resolving xr-service closure pins: {exc}"
            ) from exc
    finally:
        sys.path[:] = prev_sys_path
        sys.dont_write_bytecode = prev_no_bytecode
        for name in isolated_mod_names:
            sys.modules.pop(name, None)
        sys.modules.update(saved_mods)

    if not isinstance(svc_closure, dict):
        raise DevToolError(
            "xr-service resolve_service_closure_pins must return an object"
        )
    svc_pkgs = svc_closure.get("packages")
    if not isinstance(svc_pkgs, list) or not svc_pkgs:
        raise DevToolError("xr-service closure packages list is missing or empty")
    declared_count = svc_closure.get("unique_package_count")
    if declared_count is not None and declared_count != len(svc_pkgs):
        raise DevToolError(
            f"xr-service unique_package_count ({declared_count!r}) != len(packages) ({len(svc_pkgs)})"
        )

    seen_svc_names: set[str] = set()
    for idx, pkg in enumerate(svc_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"xr_service.packages[{idx}] must be an object")
        label = f"xr_service.packages[{idx}]"
        pkg_name = str(pkg.get("name", "")).strip()
        if not pkg_name:
            raise DevToolError(f"{label}.name must be a non-empty package name")
        if pkg_name in seen_svc_names:
            raise DevToolError(
                f"Duplicate package name in xr-service closure: {pkg_name!r}"
            )
        seen_svc_names.add(pkg_name)
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        arch = pkg.get("arch")
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        size = pkg.get("size")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        raw_lics = _normalize_licenses(pkg.get("license"), f"{label}.license")
        validated_lics: list[str] = []
        already_staged = (None, fname) in plan.items_by_key
        for raw_entry in raw_lics:
            low_raw = raw_entry.strip().lower()
            if not low_raw:
                raise DevToolError(f"{label}.license contains an empty entry")
            for token in _FORBIDDEN_LICENSE_TOKENS:
                if token in low_raw:
                    raise DevToolError(
                        f"Refusing non-FOSS license in {label}: {raw_entry!r}"
                    )
            reviewed = (
                _XR_DRIVER_REVIEWED_CUSTOM_RAW.get((pkg_name, low_raw))
                if already_staged
                else None
            )
            if reviewed is not None:
                _validate_foss_metadata(fname, (reviewed,), f"{label}.license")
                validated_lics.append(reviewed)
            else:
                _validate_foss_metadata(fname, (raw_entry,), f"{label}.license")
                validated_lics.append(raw_entry.strip())
        url = _validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=size,
                max_bytes=size,
                licenses=tuple(validated_lics),
                role="xr-service",
                source_manifest=str(XR_SERVICE_DIAG_REL),
            )
        )


def add_turnip(plan: StagingPlan) -> None:
    turnip_data = _load_fixed_json(plan.repo_root, TURNIP_MANIFEST_REL)
    turnip_scope = turnip_data.get("scope_boundaries")
    required_false_turnip = (
        "proprietary_or_eula_artifacts",
        "firmware_or_keys_included",
        "simulated_gpu_devices",
        "kgsl_used",
    )
    if not isinstance(turnip_scope, dict) or any(
        turnip_scope.get(k) is not False for k in required_false_turnip
    ):
        raise DevToolError(
            f"{TURNIP_MANIFEST_REL} must declare "
            + ", ".join(f"{k}=false" for k in required_false_turnip)
        )
    turnip_sources = turnip_data.get("primary_sources")
    if isinstance(turnip_sources, dict):
        rel_sums = turnip_sources.get("overpressure_release_2026_12_6_sha256sums")
        if isinstance(rel_sums, dict) and (None, "SHA256SUMS") in plan.items_by_key:
            rel_sha = _validate_sha256(
                rel_sums.get("sha256"),
                "turnip.primary_sources.overpressure_release_2026_12_6_sha256sums.sha256",
            )
            if rel_sha != plan.items_by_key[(None, "SHA256SUMS")].sha256:
                raise DevToolError(
                    "Conflicting SHA256SUMS pin between turnip manifest and target catalog"
                )
    turnip_pkgs = turnip_data.get("packages")
    if not isinstance(turnip_pkgs, list) or not turnip_pkgs:
        raise DevToolError(f"{TURNIP_MANIFEST_REL} packages list is missing or empty")
    for idx, pkg in enumerate(turnip_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"turnip.packages[{idx}] must be an object")
        label = f"turnip.packages[{idx}]"
        pkg_name = str(pkg.get("name", "")).strip()
        repo = str(pkg.get("repo", "")).strip()
        lock_ok = pkg.get("overpressure_lock_match") is True
        release_ok = (
            pkg_name == "overpressure-libdisplay-info"
            and repo == "overpressure-2026.12.6"
            and pkg.get("overpressure_release_sha256sums_match") is True
        )
        if not (lock_ok or release_ok):
            raise DevToolError(
                f"{label} ({pkg_name!r}) must match overpressure packages.lock or "
                "approved overpressure-libdisplay-info release SHA256SUMS pin"
            )
        entry = plan.parse_sized_entry(
            pkg,
            role="turnip",
            label=label,
            source_manifest=str(TURNIP_MANIFEST_REL),
            require_arch=True,
        )
        if "pkginfo_license" in pkg:
            raw_pkginfo = _normalize_licenses(
                pkg.get("pkginfo_license"), f"{label}.pkginfo_license"
            )
            for raw_entry in raw_pkginfo:
                low_raw = raw_entry.strip().lower()
                if not low_raw:
                    raise DevToolError(
                        f"{label}.pkginfo_license contains an empty entry"
                    )
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_raw:
                        raise DevToolError(
                            f"Refusing non-FOSS pkginfo_license in {label}: {raw_entry!r}"
                        )
                reviewed_lics = _TURNIP_REVIEWED_PKGINFO_CUSTOM.get((pkg_name, low_raw))
                if reviewed_lics is not None:
                    lic_file = pkg.get("license_file")
                    if not isinstance(lic_file, str) or not lic_file.strip():
                        raise DevToolError(
                            f"{label} is missing license_file for reviewed custom pkginfo_license"
                        )
                    if entry.licenses != reviewed_lics:
                        raise DevToolError(
                            f"Unreviewed/modified license for {pkg_name!r}: "
                            f"got {entry.licenses!r}, expected {reviewed_lics!r}"
                        )
                else:
                    _validate_foss_metadata(
                        entry.filename, (raw_entry,), f"{label}.pkginfo_license"
                    )
        plan.add_item(entry)


def add_audio(plan: StagingPlan, norm_includes: tuple[str, ...]) -> None:
    audio_data = _load_fixed_json(plan.repo_root, AUDIO_ABI_PINS_REL)
    audio_pkgs = audio_data.get("audio_packages")
    if not isinstance(audio_pkgs, list) or not audio_pkgs:
        raise DevToolError(
            "system/audio manifest audio_packages list is missing or empty"
        )
    for idx, pkg in enumerate(audio_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"system/audio audio_packages[{idx}] must be an object")
        label = f"audio.audio_packages[{idx}]"
        if pkg.get("overpressure_lock_match") is not True:
            raise DevToolError(f"{label} must declare overpressure_lock_match=true")
        plan.add_item(
            plan.parse_sized_entry(
                pkg,
                role="audio-abi",
                label=label,
                source_manifest=str(AUDIO_ABI_PINS_REL),
                require_arch=True,
                size_key="size_bytes",
                license_key="licenses",
            )
        )

    if "audio-mismatch-fixtures" in norm_includes:
        mm_pkgs = audio_data.get("mismatch_fixture_packages")
        if not isinstance(mm_pkgs, list) or not mm_pkgs:
            raise DevToolError(
                "system/audio manifest mismatch_fixture_packages list is missing or empty"
            )
        for idx, pkg in enumerate(mm_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(
                    f"system/audio mismatch_fixture_packages[{idx}] must be an object"
                )
            label = f"audio.mismatch_fixture_packages[{idx}]"
            purpose = pkg.get("purpose")
            if not isinstance(purpose, str) or not purpose.strip():
                raise DevToolError(f"{label} is missing diagnostic purpose description")
            plan.add_item(
                plan.parse_sized_entry(
                    pkg,
                    role="audio-mismatch-fixture",
                    label=label,
                    source_manifest=str(AUDIO_ABI_PINS_REL),
                    require_arch=True,
                    size_key="size_bytes",
                    license_key="licenses",
                    subdir=AUDIO_MISMATCH_SUBDIR,
                )
            )
