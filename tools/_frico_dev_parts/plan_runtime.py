# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Networking, PICO 4 runtime, and Gamescope staging plans."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

from .plan_base import add_native_kernel_release
from .plan_state import StagingPlan
from .plan_xr import add_xr_closure_manifest
from .policy import (
    _EMULATION_ONLY_NAME_TOKENS,
    _FORBIDDEN_LICENSE_TOKENS,
    _GAMESCOPE_REVIEWED_PKGINFO,
    _GAMESCOPE_REVIEWED_SPDX_EXPRS,
    _NETWORK_REVIEWED_RAW_LICENSES,
    _PICO4_RUNTIME_REVIEWED_PKGINFO,
    _XR_DRIVER_REVIEWED_CUSTOM_RAW,
    ALLOWED_PACKAGE_ARCHES,
    AUDIO_ABI_PINS_REL,
    GAMESCOPE_DELTA_REL,
    MAX_CHECKSUM_FILE_BYTES,
    MAX_SINGLE_FILE_BYTES,
    NATIVE_PINS_REL,
    NETWORK_PINS_REL,
    PICO4_RUNTIME_DELTA_REL,
    STEAMFRAME_SYSTEMD_MANIFEST_REL,
    SYSTEM_BASE_CLI_REL,
    SYSTEM_BASE_MAIN_REL,
    SYSTEM_GAMESCOPE_CLI_REL,
    SYSTEM_GAMESCOPE_MAIN_REL,
    TARGET_CATALOG_REL,
    TURNIP_MANIFEST_REL,
    VM_MANIFEST_REL,
    XR_DRIVER_MANIFEST_REL,
    XR_MONADO_BASALT_DELTA_REL,
    DevToolError,
    PinnedInput,
    _load_fixed_json,
    _normalize_licenses,
    _resolve_fixed_repo_file,
    _validate_basename,
    _validate_foss_metadata,
    _validate_sha256,
    _validate_url,
)


def add_network(plan: StagingPlan, norm_includes: tuple[str, ...]) -> None:
    net_data = _load_fixed_json(plan.repo_root, NETWORK_PINS_REL)
    net_scope = net_data.get("scope_boundaries")
    required_false_net = (
        "proprietary_or_eula_artifacts",
        "firmware_or_keys_included",
        "networkmanager_daemon_launched",
        "iwd_or_bluez_daemon_launched",
    )
    if not isinstance(net_scope, dict) or any(
        net_scope.get(k) is not False for k in required_false_net
    ):
        raise DevToolError(
            f"{NETWORK_PINS_REL} must declare "
            + ", ".join(f"{k}=false" for k in required_false_net)
        )
    net_pkgs = net_data.get("network_packages")
    if not isinstance(net_pkgs, list) or not net_pkgs:
        raise DevToolError(
            f"{NETWORK_PINS_REL} network_packages list is missing or empty"
        )

    delta_filenames: set[str] = set()
    for idx, pkg in enumerate(net_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"network.network_packages[{idx}] must be an object")
        label = f"network.network_packages[{idx}]"
        pkg_name = str(pkg.get("pkgname", "")).strip()
        if not pkg_name:
            raise DevToolError(f"{label}.pkgname must be a non-empty string")
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        if fname in delta_filenames:
            raise DevToolError(f"Duplicate filename in {NETWORK_PINS_REL}: {fname!r}")
        delta_filenames.add(fname)
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        arch = pkg.get("arch")
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        size = pkg.get("size_bytes")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        if pkg.get("overpressure_lock_match") is not True:
            raise DevToolError(
                f"{label} ({fname}) must declare overpressure_lock_match=true"
            )

        vspdx = pkg.get("verified_spdx_license")
        if not isinstance(vspdx, str) or not vspdx.strip():
            raise DevToolError(f"{label} is missing verified_spdx_license")
        _validate_foss_metadata(fname, (vspdx,), f"{label}.verified_spdx_license")

        raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
        for raw_entry in raw_lics:
            low_raw = raw_entry.strip().lower()
            if not low_raw:
                raise DevToolError(f"{label}.licenses contains an empty entry")
            for token in _FORBIDDEN_LICENSE_TOKENS:
                if token in low_raw:
                    raise DevToolError(
                        f"Refusing non-FOSS raw license in {label}: {raw_entry!r}"
                    )
            expected_spdx = _NETWORK_REVIEWED_RAW_LICENSES.get((pkg_name, low_raw))
            if expected_spdx is not None:
                if (pkg_name, low_raw) == ("krb5", "custom"):
                    note = pkg.get("license_note")
                    if not isinstance(note, str) or not note.strip():
                        raise DevToolError(
                            f"{label} is missing license_note for reviewed krb5 custom license"
                        )
                if vspdx.strip() != expected_spdx:
                    raise DevToolError(
                        f"Unreviewed/modified verified_spdx_license for {pkg_name!r}: "
                        f"got {vspdx!r}, expected {expected_spdx!r}"
                    )
            else:
                _validate_foss_metadata(fname, (raw_entry,), f"{label}.licenses")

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
                role="network-delta",
                source_manifest=str(NETWORK_PINS_REL),
            )
        )

    lock_obj = net_data.get("packages_lock")
    if not isinstance(lock_obj, dict):
        raise DevToolError(f"{NETWORK_PINS_REL} is missing packages_lock")
    lock_fname = _validate_basename(
        lock_obj.get("filename"), "network.packages_lock.filename"
    )
    if lock_fname != "packages.lock":
        raise DevToolError(
            f"network.packages_lock.filename must be 'packages.lock': {lock_fname!r}"
        )
    lock_sha = _validate_sha256(lock_obj.get("sha256"), "network.packages_lock.sha256")
    lock_size = lock_obj.get("size_bytes")
    if (
        not isinstance(lock_size, int)
        or isinstance(lock_size, bool)
        or lock_size <= 0
        or lock_size > MAX_CHECKSUM_FILE_BYTES
    ):
        raise DevToolError(
            f"network.packages_lock.size_bytes must be a positive integer <= {MAX_CHECKSUM_FILE_BYTES} bytes"
        )
    lock_lics = _normalize_licenses(
        lock_obj.get("licenses"), "network.packages_lock.licenses"
    )
    _validate_foss_metadata(lock_fname, lock_lics, "network.packages_lock")
    lock_url_raw = lock_obj.get("github_raw_url") or lock_obj.get("url")
    lock_url = _validate_url(
        lock_url_raw,
        "network.packages_lock.url",
        allowed_hosts=plan.allowed_hosts,
        allowed_schemes=plan.allowed_schemes,
    )
    plan.add_item(
        PinnedInput(
            filename=lock_fname,
            url=lock_url,
            sha256=lock_sha,
            expected_size=lock_size,
            max_bytes=lock_size,
            licenses=lock_lics,
            role="network-lock",
            source_manifest=str(NETWORK_PINS_REL),
        )
    )

    # Combined `--steamframe --include network` resolves only the declared reused sibling pins
    # (deduplicating automatically when --native / xr-driver / xr-runtime / xr-service are also enabled).
    reused = net_data.get("reused_sources")
    if not isinstance(reused, dict):
        raise DevToolError(f"{NETWORK_PINS_REL} is missing reused_sources")
    expected_reused_paths = {
        "steamframe_systemd_manifest": str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
        "xr_driver_closure_manifest": str(XR_DRIVER_MANIFEST_REL),
        "xr_monado_basalt_delta_manifest": str(XR_MONADO_BASALT_DELTA_REL),
        "target_catalog": str(TARGET_CATALOG_REL),
        "native_kernel_pins": str(NATIVE_PINS_REL),
    }
    unknown_reused = sorted(set(reused) - set(expected_reused_paths))
    if unknown_reused:
        raise DevToolError(
            f"Unsupported reused_sources key(s) in {NETWORK_PINS_REL}: {unknown_reused}"
        )

    for src_key, expected_rel in expected_reused_paths.items():
        spec = reused.get(src_key)
        if spec is None:
            continue
        if not isinstance(spec, dict) or spec.get("path") != expected_rel:
            raise DevToolError(
                f"{NETWORK_PINS_REL} reused_sources.{src_key}.path must equal {expected_rel!r}"
            )
        names_key = "files" if src_key == "native_kernel_pins" else "packages"
        names_raw = spec.get(names_key)
        if not isinstance(names_raw, list) or not all(
            isinstance(n, str) and n for n in names_raw
        ):
            raise DevToolError(
                f"{NETWORK_PINS_REL} reused_sources.{src_key}.{names_key} is invalid"
            )
        overlap = sorted(set(names_raw) & delta_filenames)
        if overlap:
            raise DevToolError(
                f"Duplicate pin(s) between network_packages and reused_sources.{src_key}: {overlap}"
            )

        if "network" not in norm_includes:
            continue
        if src_key in ("steamframe_systemd_manifest", "target_catalog"):
            for fn in names_raw:
                if (None, fn) not in plan.items_by_key:
                    raise DevToolError(
                        f"Reused network pin {fn!r} from {src_key} is not in --steamframe plan"
                    )
        elif src_key == "xr_driver_closure_manifest":
            add_xr_closure_manifest(
                plan,
                XR_DRIVER_MANIFEST_REL,
                role="xr-driver",
                label_prefix="network.reused_xr_driver",
                required_false_scope_keys=(
                    "proprietary_or_eula_artifacts",
                    "steamvr_included",
                    "firmware_or_keys_included",
                ),
                only_filenames=set(names_raw),
            )
        elif src_key == "xr_monado_basalt_delta_manifest":
            add_xr_closure_manifest(
                plan,
                XR_MONADO_BASALT_DELTA_REL,
                role="xr-runtime",
                label_prefix="network.reused_xr_runtime",
                required_false_scope_keys=(
                    "proprietary_or_eula_artifacts",
                    "firmware_or_keys_included",
                    "monado_service_launched",
                    "basalt_tracking_api_called",
                ),
                only_filenames=set(names_raw),
            )
        elif src_key == "native_kernel_pins":
            add_native_kernel_release(plan, only_canonical_names=set(names_raw))


def add_pico4_runtime(plan: StagingPlan, *, include_pico4_runtime_delta: bool) -> None:
    canonical_root = plan.repo_root.resolve(strict=True)
    # Pre-verify fixed repo manifests and frico_system_base entry modules stay inside repo without symlinks.
    _resolve_fixed_repo_file(plan.repo_root, SYSTEM_BASE_MAIN_REL, "system base cli")
    _resolve_fixed_repo_file(plan.repo_root, SYSTEM_BASE_CLI_REL, "system base cli")
    delta_data = _load_fixed_json(plan.repo_root, PICO4_RUNTIME_DELTA_REL)
    delta_scope = delta_data.get("scope_boundaries")
    required_false_rt = (
        "lavapipe_included",
        "proprietary_or_eula_artifacts",
        "firmware_or_keys_included",
        "target_overlay_included",
    )
    if not isinstance(delta_scope, dict) or any(
        delta_scope.get(k) is not False for k in required_false_rt
    ):
        raise DevToolError(
            f"{PICO4_RUNTIME_DELTA_REL} must declare "
            + ", ".join(f"{k}=false" for k in required_false_rt)
        )
    delta_manifest_pkgs = delta_data.get("packages")
    if not isinstance(delta_manifest_pkgs, list) or not delta_manifest_pkgs:
        raise DevToolError(
            f"{PICO4_RUNTIME_DELTA_REL} packages list is missing or empty"
        )
    delta_verified_by_fname: dict[str, tuple[str, int, str]] = {}
    for idx, dpkg in enumerate(delta_manifest_pkgs):
        if not isinstance(dpkg, dict):
            raise DevToolError(f"pico4_runtime_delta.packages[{idx}] must be an object")
        dlabel = f"pico4_runtime_delta.packages[{idx}]"
        dname = str(dpkg.get("name", "")).strip()
        if not dname:
            raise DevToolError(f"{dlabel}.name must be a non-empty string")
        dfname = _validate_basename(dpkg.get("filename"), f"{dlabel}.filename")
        if dfname in delta_verified_by_fname:
            raise DevToolError(
                f"Duplicate filename in {PICO4_RUNTIME_DELTA_REL}: {dfname!r}"
            )
        dsha = _validate_sha256(dpkg.get("sha256"), f"{dlabel}.sha256")
        dsize = dpkg.get("size_bytes")
        if (
            not isinstance(dsize, int)
            or isinstance(dsize, bool)
            or dsize <= 0
            or dsize > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{dlabel}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        if dpkg.get("overpressure_lock_match") is not True:
            raise DevToolError(
                f"{dlabel} ({dfname}) must declare overpressure_lock_match=true"
            )
        dvspdx = dpkg.get("verified_spdx_license")
        if not isinstance(dvspdx, str) or not dvspdx.strip():
            raise DevToolError(f"{dlabel} is missing verified_spdx_license")
        dvspdx_clean = dvspdx.strip()
        _validate_foss_metadata(
            dfname, (dvspdx_clean,), f"{dlabel}.verified_spdx_license"
        )
        raw_pi = _normalize_licenses(
            dpkg.get("pkginfo_licenses"), f"{dlabel}.pkginfo_licenses"
        )
        if not raw_pi:
            raise DevToolError(f"{dlabel}.pkginfo_licenses must not be empty")
        for pi_entry in raw_pi:
            low_pi = pi_entry.strip().lower()
            if not low_pi:
                raise DevToolError(f"{dlabel}.pkginfo_licenses contains an empty entry")
            for token in _FORBIDDEN_LICENSE_TOKENS:
                if token in low_pi:
                    raise DevToolError(
                        f"Refusing non-FOSS pkginfo license in {dlabel}: {pi_entry!r}"
                    )
            expected_pi = _PICO4_RUNTIME_REVIEWED_PKGINFO.get((dname, low_pi))
            if expected_pi is not None:
                if dvspdx_clean != expected_pi:
                    raise DevToolError(
                        f"Unreviewed/modified verified_spdx_license for {dname!r}: "
                        f"got {dvspdx!r}, expected {expected_pi!r}"
                    )
            else:
                _validate_foss_metadata(
                    dfname, (pi_entry,), f"{dlabel}.pkginfo_licenses"
                )
        delta_verified_by_fname[dfname] = (dsha, dsize, dvspdx_clean)

    expected_reused_manifest_rels = {
        str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
        str(VM_MANIFEST_REL),
        str(XR_DRIVER_MANIFEST_REL),
        str(XR_MONADO_BASALT_DELTA_REL),
        str(TURNIP_MANIFEST_REL),
        str(AUDIO_ABI_PINS_REL),
        str(NETWORK_PINS_REL),
    }
    for rel_str in expected_reused_manifest_rels:
        _resolve_fixed_repo_file(plan.repo_root, Path(rel_str), "manifest")

    # Delegate profile resolution to the canonical frico_system_base profile-inputs CLI (strictly offline).
    sb_env = os.environ.copy()
    sb_env.pop("PYTHONPATH", None)
    sb_env["PYTHONPATH"] = str((canonical_root / "system" / "base" / "src").resolve())
    sb_env["PYTHONDONTWRITEBYTECODE"] = "1"
    sb_res = subprocess.run(
        [
            sys.executable,
            "-m",
            "frico_system_base",
            "profile-inputs",
            "--profile",
            "pico4-runtime",
            "--format",
            "json",
        ],
        cwd=str(canonical_root),
        env=sb_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if sb_res.returncode != 0:
        detail = (sb_res.stderr or sb_res.stdout or "").strip()
        raise DevToolError(
            f"Failed resolving pico4-runtime pins via frico_system_base (rc={sb_res.returncode}): {detail}"
        )
    try:
        rt_info = json.loads(sb_res.stdout)
    except json.JSONDecodeError as exc:
        raise DevToolError(
            f"Invalid JSON from frico_system_base profile-inputs: {exc}"
        ) from exc
    if not isinstance(rt_info, dict) or rt_info.get("profile") != "pico4-runtime":
        raise DevToolError(
            "frico_system_base profile-inputs returned unexpected profile payload"
        )
    if rt_info.get("lavapipe_excluded") is not True:
        raise DevToolError(
            "pico4-runtime profile-inputs must declare lavapipe_excluded=true"
        )
    if rt_info.get("delta_manifest_relpath") != str(PICO4_RUNTIME_DELTA_REL):
        raise DevToolError(
            f"Unexpected pico4-runtime delta_manifest_relpath: {rt_info.get('delta_manifest_relpath')!r}"
        )

    reused_list = rt_info.get("reused_manifests")
    if not isinstance(reused_list, list) or not reused_list:
        raise DevToolError("pico4-runtime profile-inputs is missing reused_manifests")
    for rm in reused_list:
        rel_path_str = rm.get("repo_relpath") if isinstance(rm, dict) else None
        if (
            not isinstance(rel_path_str, str)
            or rel_path_str not in expected_reused_manifest_rels
        ):
            raise DevToolError(
                f"Unsupported reused manifest in pico4-runtime: {rel_path_str!r}"
            )

    all_rt_pkgs = rt_info.get("all_packages")
    delta_rt_pkgs = rt_info.get("delta_packages")
    if not isinstance(all_rt_pkgs, list) or not all_rt_pkgs:
        raise DevToolError(
            "pico4-runtime profile-inputs all_packages is missing or empty"
        )
    if not isinstance(delta_rt_pkgs, list) or not delta_rt_pkgs:
        raise DevToolError(
            "pico4-runtime profile-inputs delta_packages is missing or empty"
        )
    if rt_info.get("package_count") != len(all_rt_pkgs):
        raise DevToolError("pico4-runtime package_count mismatch")
    if rt_info.get("delta_package_count") != len(delta_rt_pkgs):
        raise DevToolError("pico4-runtime delta_package_count mismatch")

    delta_fnames_set = {
        _validate_basename(p.get("filename"), f"pico4_runtime.delta[{i}].filename")
        for i, p in enumerate(delta_rt_pkgs)
        if isinstance(p, dict)
    }
    selected_rt_pkgs = delta_rt_pkgs if include_pico4_runtime_delta else all_rt_pkgs

    seen_rt_fnames: set[str] = set()
    for idx, pkg in enumerate(selected_rt_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"pico4_runtime.packages[{idx}] must be an object")
        label = f"pico4_runtime.packages[{idx}]"
        pkg_name = str(pkg.get("name", "")).strip()
        if not pkg_name:
            raise DevToolError(f"{label}.name must be a non-empty string")
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        if fname in seen_rt_fnames:
            raise DevToolError(f"Duplicate filename in pico4-runtime pins: {fname!r}")
        seen_rt_fnames.add(fname)
        low_fname = fname.lower()
        for emu_tok in _EMULATION_ONLY_NAME_TOKENS:
            if emu_tok in low_fname:
                raise DevToolError(
                    f"Refusing emulation-only artifact in pico4-runtime profile ({label}): {fname!r}"
                )
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        arch = pkg.get("arch")
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        size = pkg.get("size_bytes")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
        if not raw_lics:
            raise DevToolError(f"{label}.licenses must not be empty")
        validated_lics: list[str] = []
        for raw_entry in raw_lics:
            low_raw = raw_entry.strip().lower()
            if not low_raw:
                raise DevToolError(f"{label}.licenses contains an empty entry")
            for token in _FORBIDDEN_LICENSE_TOKENS:
                if token in low_raw:
                    raise DevToolError(
                        f"Refusing non-FOSS license in {label}: {raw_entry!r}"
                    )
            reviewed = _NETWORK_REVIEWED_RAW_LICENSES.get(
                (pkg_name, low_raw)
            ) or _XR_DRIVER_REVIEWED_CUSTOM_RAW.get((pkg_name, low_raw))
            if reviewed is not None:
                _validate_foss_metadata(fname, (reviewed,), f"{label}.licenses")
                validated_lics.append(reviewed)
            else:
                _validate_foss_metadata(fname, (raw_entry,), f"{label}.licenses")
                validated_lics.append(raw_entry.strip())
        url = _validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        is_delta = fname in delta_fnames_set
        if is_delta:
            expected_delta = delta_verified_by_fname.get(fname)
            if expected_delta is None:
                raise DevToolError(
                    f"pico4-runtime delta pin {fname!r} is missing from {PICO4_RUNTIME_DELTA_REL}"
                )
            if (sha, size) != expected_delta[:2]:
                raise DevToolError(
                    f"pico4-runtime delta pin mismatch for {fname!r} between profile-inputs and {PICO4_RUNTIME_DELTA_REL}"
                )
            if " AND ".join(validated_lics) != expected_delta[2]:
                raise DevToolError(
                    f"pico4-runtime delta license mismatch for {fname!r}: "
                    f"got {validated_lics!r}, expected {expected_delta[2]!r}"
                )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=size,
                max_bytes=size,
                licenses=tuple(validated_lics),
                role="pico4-runtime-delta" if is_delta else "pico4-runtime",
                source_manifest=str(PICO4_RUNTIME_DELTA_REL),
            )
        )
    missing_delta_from_cli = sorted(set(delta_verified_by_fname) - delta_fnames_set)
    if missing_delta_from_cli:
        raise DevToolError(
            f"pico4-runtime profile-inputs omitted delta pin(s) from {PICO4_RUNTIME_DELTA_REL}: "
            f"{missing_delta_from_cli}"
        )


def add_gamescope(plan: StagingPlan) -> None:
    canonical_root = plan.repo_root.resolve(strict=True)
    # Pre-verify fixed repo manifest and frico_system_gamescope CLI entry modules stay inside repo without symlinks.
    _resolve_fixed_repo_file(
        plan.repo_root, SYSTEM_GAMESCOPE_MAIN_REL, "system gamescope cli"
    )
    _resolve_fixed_repo_file(
        plan.repo_root, SYSTEM_GAMESCOPE_CLI_REL, "system gamescope cli"
    )
    gs_delta_data = _load_fixed_json(plan.repo_root, GAMESCOPE_DELTA_REL)
    gs_compat = gs_delta_data.get("compatible_base_profile")
    if not isinstance(gs_compat, dict) or gs_compat.get("profile") != "pico4-runtime":
        raise DevToolError(
            f"{GAMESCOPE_DELTA_REL} compatible_base_profile.profile must equal 'pico4-runtime'"
        )
    gs_scope = gs_delta_data.get("scope_boundaries")
    required_false_gs = (
        "lavapipe_included",
        "proprietary_or_eula_artifacts",
        "steamvr_or_steam_client_included",
        "firmware_or_keys_included",
        "target_overlay_included",
        "service_activation_policy_included",
        "boot_ready",
        "flashable_image",
    )
    if not isinstance(gs_scope, dict) or any(
        gs_scope.get(k) is not False for k in required_false_gs
    ):
        raise DevToolError(
            f"{GAMESCOPE_DELTA_REL} must declare "
            + ", ".join(f"{k}=false" for k in required_false_gs)
        )
    gs_sources = gs_delta_data.get("primary_sources")
    if isinstance(gs_sources, dict):
        gs_rel_sums = gs_sources.get("overpressure_release_sha256sums")
        if isinstance(gs_rel_sums, dict) and (None, "SHA256SUMS") in plan.items_by_key:
            gs_rel_sha = _validate_sha256(
                gs_rel_sums.get("sha256"),
                "gamescope_delta.primary_sources.overpressure_release_sha256sums.sha256",
            )
            if gs_rel_sha != plan.items_by_key[(None, "SHA256SUMS")].sha256:
                raise DevToolError(
                    "Conflicting SHA256SUMS pin between gamescope delta manifest and target catalog"
                )

    gs_delta_pkgs = gs_delta_data.get("packages")
    if not isinstance(gs_delta_pkgs, list) or not gs_delta_pkgs:
        raise DevToolError(f"{GAMESCOPE_DELTA_REL} packages list is missing or empty")
    gs_delta_verified_by_fname: dict[str, tuple[str, int, str]] = {}
    for idx, dpkg in enumerate(gs_delta_pkgs):
        if not isinstance(dpkg, dict):
            raise DevToolError(f"gamescope_delta.packages[{idx}] must be an object")
        dlabel = f"gamescope_delta.packages[{idx}]"
        dname = str(dpkg.get("name", "")).strip()
        if not dname:
            raise DevToolError(f"{dlabel}.name must be a non-empty string")
        dfname = _validate_basename(dpkg.get("filename"), f"{dlabel}.filename")
        dsha = _validate_sha256(dpkg.get("sha256"), f"{dlabel}.sha256")
        dsize = dpkg.get("size_bytes")
        if (
            not isinstance(dsize, int)
            or isinstance(dsize, bool)
            or dsize <= 0
            or dsize > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{dlabel}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        drepo = str(dpkg.get("repo", "")).strip()
        lock_ok = dpkg.get("overpressure_lock_match") is True
        release_ok = (
            dname == "overpressure-gamescope"
            and drepo == "overpressure-packages-2026.12.6"
            and dpkg.get("overpressure_release_match") is True
        )
        if not (lock_ok or release_ok):
            raise DevToolError(
                f"{dlabel} ({dfname}) must declare overpressure_lock_match=true or "
                "approved overpressure-gamescope release pin"
            )
        dvspdx = dpkg.get("verified_spdx_license")
        if not isinstance(dvspdx, str) or not dvspdx.strip():
            raise DevToolError(f"{dlabel} is missing verified_spdx_license")
        dvspdx_clean = dvspdx.strip()
        reviewed_spdx = _GAMESCOPE_REVIEWED_SPDX_EXPRS.get((dname, dvspdx_clean))
        if reviewed_spdx is not None:
            _validate_foss_metadata(
                dfname, reviewed_spdx, f"{dlabel}.verified_spdx_license"
            )
        else:
            _validate_foss_metadata(
                dfname, (dvspdx_clean,), f"{dlabel}.verified_spdx_license"
            )
        if "pkginfo_licenses" in dpkg:
            raw_pi = _normalize_licenses(
                dpkg.get("pkginfo_licenses"), f"{dlabel}.pkginfo_licenses"
            )
            for pi_entry in raw_pi:
                low_pi = pi_entry.strip().lower()
                if not low_pi:
                    raise DevToolError(
                        f"{dlabel}.pkginfo_licenses contains an empty entry"
                    )
                for token in _FORBIDDEN_LICENSE_TOKENS:
                    if token in low_pi:
                        raise DevToolError(
                            f"Refusing non-FOSS pkginfo license in {dlabel}: {pi_entry!r}"
                        )
                expected_pi = _GAMESCOPE_REVIEWED_PKGINFO.get((dname, low_pi))
                if expected_pi is not None:
                    if dvspdx_clean != expected_pi:
                        raise DevToolError(
                            f"Unreviewed/modified verified_spdx_license for {dname!r}: "
                            f"got {dvspdx!r}, expected {expected_pi!r}"
                        )
                else:
                    _validate_foss_metadata(
                        dfname, (pi_entry,), f"{dlabel}.pkginfo_licenses"
                    )
        gs_delta_verified_by_fname[dfname] = (dsha, dsize, dvspdx_clean)

    expected_gs_reused_manifest_rels = {
        str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
        str(XR_DRIVER_MANIFEST_REL),
        str(XR_MONADO_BASALT_DELTA_REL),
        str(TURNIP_MANIFEST_REL),
    }
    for rel_str in expected_gs_reused_manifest_rels:
        _resolve_fixed_repo_file(plan.repo_root, Path(rel_str), "manifest")

    # Delegate layer resolution to the canonical frico_system_gamescope layer-inputs CLI (strictly offline).
    gs_env = os.environ.copy()
    gs_env.pop("PYTHONPATH", None)
    gs_env["PYTHONPATH"] = str(
        (canonical_root / "system" / "gamescope" / "src").resolve()
    )
    gs_env["PYTHONDONTWRITEBYTECODE"] = "1"
    gs_res = subprocess.run(
        [
            sys.executable,
            "-m",
            "frico_system_gamescope",
            "layer-inputs",
            "--format",
            "json",
        ],
        cwd=str(canonical_root),
        env=gs_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if gs_res.returncode != 0:
        detail = (gs_res.stderr or gs_res.stdout or "").strip()
        raise DevToolError(
            f"Failed resolving gamescope pins via frico_system_gamescope (rc={gs_res.returncode}): {detail}"
        )
    try:
        gs_info = json.loads(gs_res.stdout)
    except json.JSONDecodeError as exc:
        raise DevToolError(
            f"Invalid JSON from frico_system_gamescope layer-inputs: {exc}"
        ) from exc
    if (
        not isinstance(gs_info, dict)
        or gs_info.get("layer_name") != "gamescope-xwayland"
    ):
        raise DevToolError(
            "frico_system_gamescope layer-inputs returned unexpected layer payload"
        )
    if gs_info.get("compatible_base_profile") != "pico4-runtime":
        raise DevToolError(
            "gamescope layer-inputs compatible_base_profile must equal 'pico4-runtime'"
        )
    for req_true in ("lavapipe_excluded", "proprietary_excluded", "steamvr_excluded"):
        if gs_info.get(req_true) is not True:
            raise DevToolError(f"gamescope layer-inputs must declare {req_true}=true")
    for req_false in ("boot_ready", "flashable_image"):
        if gs_info.get(req_false) is not False:
            raise DevToolError(f"gamescope layer-inputs must declare {req_false}=false")
    if gs_info.get("delta_manifest_relpath") != str(GAMESCOPE_DELTA_REL):
        raise DevToolError(
            f"gamescope delta_manifest_relpath mismatch: {gs_info.get('delta_manifest_relpath')!r}"
        )
    gs_reused_m = gs_info.get("reused_manifests")
    if not isinstance(gs_reused_m, list) or not gs_reused_m:
        raise DevToolError(
            "gamescope layer-inputs reused_manifests is missing or empty"
        )
    for rm in gs_reused_m:
        if (
            not isinstance(rm, dict)
            or rm.get("repo_relpath") not in expected_gs_reused_manifest_rels
        ):
            raise DevToolError(
                f"Unexpected gamescope reused manifest outside fixed allowlist: {rm!r}"
            )

    all_gs_pkgs = gs_info.get("all_packages")
    delta_gs_pkgs = gs_info.get("delta_packages")
    reused_gs_pkgs = gs_info.get("reused_packages")
    if not isinstance(all_gs_pkgs, list) or not all_gs_pkgs:
        raise DevToolError("gamescope layer-inputs all_packages is missing or empty")
    if not isinstance(delta_gs_pkgs, list) or not delta_gs_pkgs:
        raise DevToolError("gamescope layer-inputs delta_packages is missing or empty")
    if not isinstance(reused_gs_pkgs, list) or not reused_gs_pkgs:
        raise DevToolError("gamescope layer-inputs reused_packages is missing or empty")
    if gs_info.get("package_count") != len(all_gs_pkgs):
        raise DevToolError("gamescope package_count mismatch")
    if gs_info.get("delta_package_count") != len(delta_gs_pkgs):
        raise DevToolError("gamescope delta_package_count mismatch")
    if gs_info.get("reused_package_count") != len(reused_gs_pkgs):
        raise DevToolError("gamescope reused_package_count mismatch")
    if len(all_gs_pkgs) != len(delta_gs_pkgs) + len(reused_gs_pkgs):
        raise DevToolError(
            "gamescope all_packages count != delta_packages + reused_packages"
        )

    seen_gs_fnames: set[str] = set()
    for idx, pkg in enumerate(all_gs_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"gamescope.all_packages[{idx}] must be an object")
        label = f"gamescope.all_packages[{idx}]"
        pkg_name = str(pkg.get("name", "")).strip()
        if not pkg_name:
            raise DevToolError(f"{label}.name must be a non-empty string")
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        if fname in seen_gs_fnames:
            raise DevToolError(f"Duplicate filename in gamescope pins: {fname!r}")
        seen_gs_fnames.add(fname)
        low_fname = fname.lower()
        for emu_tok in _EMULATION_ONLY_NAME_TOKENS:
            if emu_tok in low_fname:
                raise DevToolError(
                    f"Refusing emulation-only artifact in gamescope layer ({label}): {fname!r}"
                )
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        arch = pkg.get("arch")
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        size = pkg.get("size_bytes")
        if (
            not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.size_bytes must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        raw_lics = _normalize_licenses(pkg.get("licenses"), f"{label}.licenses")
        _validate_foss_metadata(fname, raw_lics, f"{label}.licenses")
        url = _validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        role = pkg.get("role")
        if role == "reused_from_base":
            if (None, fname) not in plan.items_by_key:
                raise DevToolError(
                    f"Reused gamescope pin {fname!r} is missing from implied pico4-runtime plan"
                )
            plan.add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=raw_lics,
                    role="gamescope-reused",
                    source_manifest=str(GAMESCOPE_DELTA_REL),
                )
            )
        elif role == "delta":
            expected_delta = gs_delta_verified_by_fname.get(fname)
            if expected_delta is None:
                raise DevToolError(
                    f"Gamescope delta pin {fname!r} is missing from {GAMESCOPE_DELTA_REL}"
                )
            if (sha, size) != expected_delta[:2]:
                raise DevToolError(
                    f"Gamescope delta pin mismatch for {fname!r} between layer-inputs and {GAMESCOPE_DELTA_REL}"
                )
            plan.add_item(
                PinnedInput(
                    filename=fname,
                    url=url,
                    sha256=sha,
                    expected_size=size,
                    max_bytes=size,
                    licenses=raw_lics,
                    role="gamescope-delta",
                    source_manifest=str(GAMESCOPE_DELTA_REL),
                )
            )
        else:
            raise DevToolError(
                f"Unexpected gamescope package role for {fname!r}: {role!r}"
            )
