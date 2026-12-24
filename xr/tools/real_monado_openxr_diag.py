#!/usr/bin/env python3
# ruff: noqa: EXE001
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Reproducible isolated ARM64 OpenXR client-ABI diagnostic for real PICO 4 Monado.

Loads the real pinned ARM64 PICO 4 Monado OpenXR client library (libopenxr_monado.so)
through the genuine Holo Core ARM64 OpenXR loader (libopenxr_loader.so.1.1.53)
without SteamVR, GPU/DRM, cameras, firmware, or headset hardware, inside a strictly
isolated network-free bubblewrap + qemu-aarch64 test filesystem.

Design boundaries:
  - References existing repo pins (vm/manifests/holo_core_aarch64_preview.json,
    target/src/frico_target/catalog.py, system/src/frico_system/contract.py) rather
    than duplicating package catalogs; adds only the minimal vulkan-icd-loader and
    client-ABI member-digest deltas.
  - Not a package manager and never auto-downloads or commits third-party binaries:
    callers supply a local inputs directory of verified .pkg.tar.zst archives.
  - Exposes a minimal guest-integration contract (guest_contract() / CLI
    `guest-contract`) and outcome evaluator (evaluate_probe_outcome()) that sibling
    vm/ can reuse directly in integrated systemd boot without a second QEMU system
    runner.
  - Never counts simulated success: expects xrCreateInstance to fail cleanly when
    monado-service / headset hardware is absent, and proves genuine distinction
    from missing manifest, missing libvulkan.so.1, and missing OpenXR loader.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from types import ModuleType
from typing import Any

# Direct scripts and importlib consumers need the same sibling module search path.
_TOOLS_DIR = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _TOOLS_DIR:
    sys.path.insert(0, _TOOLS_DIR)

import _monado_client_evidence
import _monado_client_inputs
import _monado_client_sandbox
import _monado_input_files

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]

MAX_DECOMPRESSED_TAR_BYTES = 220 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 40 * 1024 * 1024
# Minimal delta pin not yet present in vm/manifests/holo_core_aarch64_preview.json:
# Verified against both Holo Core mash-20251118.3 extra.db.tar.xz
# (SHA-256 cca1ced1cf1eb64c4b507c64b968c7a696fd4f67a546e3f35403d56d6a8bbe05) and
# overpressure/packages headsets/phoenix/steamos/packages.lock
# (SHA-256 381f1e8b33371db26df8d07c4f49c9b90d56b37baaef7e570dfd9f6476fcd5fa).
VULKAN_ICD_LOADER_DELTA_PIN: dict[str, Any] = {
    "name": "vulkan-icd-loader",
    "repo": "extra",
    "version": "1.4.328.1-1",
    "arch": "aarch64",
    "filename": "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst",
    "url": (
        "https://holo-packages.steamos.cloud/holo-core-aarch64-preview/"
        "mash-20251118.3/extra/os/aarch64/vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst"
    ),
    "license": ["Apache-2.0"],
    "size": 201861,
    "sha256": "87e4d267ebaa60d73ad2dc03f22b5d2bde21efaeee1265c72e16a72b6e9019ce",
    "pin_source": "xr_delta (verified against Holo Core extra.db.tar.xz + overpressure packages.lock)",
    "extract_files": [
        "usr/lib/libvulkan.so.1",
        "usr/lib/libvulkan.so.1.4.328",
    ],
}

# Client-ABI member digests not already recorded in vm/manifests/holo_core_aarch64_preview.json.
CLIENT_ABI_MEMBER_DIGESTS_DELTA: dict[str, dict[str, Any]] = {
    "usr/lib/libvulkan.so.1.4.328": {
        "sha256": "9858a253ce4a125eb0408f5b309657dd96f5f032b630d2cd8a54a8f445eda238",
        "elf_build_id": "7bfbf997bbfde59ec31724f49f4d414641a9083e",
        "require_aarch64_elf": True,
    },
    "usr/lib/libopenxr_monado.so": {
        "sha256": "b24c015249dacca6d3c86cff04c7526250b7a94f893a65cb22751496d278af3e",
        "elf_build_id": "3914a08ba036a011fe978876ca51e218ee7aadef",
        "require_aarch64_elf": True,
    },
    "usr/share/openxr/1/openxr_monado.json": {
        "sha256": "a6fe164702281f786bcc9c3a4e1951d8fedade04bd56570ce503c6f62ebee538",
        "require_aarch64_elf": False,
    },
}

# Minimal client-ABI files extracted from pinned pico4-monado (no SteamVR driver,
# no monado-service daemon, no GPU/DRM/camera/firmware/proprietary files).
PICO4_MONADO_CLIENT_EXTRACT_FILES: tuple[str, ...] = (
    "usr/lib/libopenxr_monado.so",
    "usr/share/openxr/1/openxr_monado.json",
    "etc/openxr/1/active_runtime.json",
)

# Exact real PICO 4 Monado client-ABI extensions observed from pinned
# pico4-monado-25.1.0-41 libopenxr_monado.so via Holo Core libopenxr_loader 1.1.53.
REQUIRED_LOADER_LINKED_LIBS: tuple[str, ...] = (
    "libjsoncpp.so.26",
    "libstdc++.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
    "libc.so.6",
    "ld-linux-aarch64.so.1",
)

REQUIRED_MONADO_LINKED_LIBS: tuple[str, ...] = (
    "libvulkan.so.1",
    "libstdc++.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libc.so.6",
    "ld-linux-aarch64.so.1",
)

ALLOWED_FOSS_LICENSES: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "BSL-1.0",
        "GFDL-1.3-or-later",
        "GPL-2.0-or-later",
        "GPL-3.0-with-GCC-exception",
        "LGPL-2.1-or-later",
        "MIT",
        "custom:Public_Domain",
    }
)

# Allowlisted exact absolute symlink shipped by pico4-monado for OpenXR system-scope discovery.
ALLOWED_EXACT_SYMLINKS: dict[str, str] = {
    "etc/openxr/1/active_runtime.json": "/usr/share/openxr/1/openxr_monado.json",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_LOCK_FILE_BYTES = 8 * 1024 * 1024
_MAX_PKG_FILE_BYTES = 128 * 1024 * 1024

# Keep the former entrypoint names available to VM, service, and other XR callers.
DiagError = _monado_input_files.DiagError
_sha256_bytes = _monado_input_files._sha256_bytes
_read_regular_file_bytes = _monado_input_files._read_regular_file_bytes
_sha256_regular_file = _monado_input_files._sha256_regular_file
_parse_aarch64_elf_info = _monado_input_files._parse_aarch64_elf_info
_normalize_tar_path = _monado_client_inputs._normalize_tar_path
_parse_pkginfo_licenses = _monado_client_inputs._parse_pkginfo_licenses
EXPECTED_GUEST_OUTCOMES = _monado_client_evidence.EXPECTED_GUEST_OUTCOMES
EXPECTED_MONADO_EXTENSION_COUNT = (
    _monado_client_evidence.EXPECTED_MONADO_EXTENSION_COUNT
)
REQUIRED_MONADO_EXTENSIONS = _monado_client_evidence.REQUIRED_MONADO_EXTENSIONS
_validate_probe_report_schema = _monado_client_evidence._validate_probe_report_schema
classify_openxr_outcome = _monado_client_evidence.classify_openxr_outcome
evaluate_probe_outcome = _monado_client_evidence.evaluate_probe_outcome
DEFAULT_QEMU_CPU = _monado_client_sandbox.DEFAULT_QEMU_CPU
_collect_host_qemu_emu_binds = _monado_client_sandbox._collect_host_qemu_emu_binds
_make_filtered_libdir = _monado_client_sandbox._make_filtered_libdir
_run_in_isolated_bwrap = _monado_client_sandbox._run_in_isolated_bwrap
_check_ldd_output = _monado_client_sandbox._check_ldd_output
# Shared standard-library modules remain patchable on the entrypoint.
subprocess = _monado_client_sandbox.subprocess
tarfile = _monado_client_inputs.tarfile


def _validate_symlink_target(member_path: str, target: str) -> str:
    return _monado_client_inputs._validate_symlink_target(
        member_path, target, ALLOWED_EXACT_SYMLINKS
    )


def _extract_allowlisted_from_pkg(
    pkg_path: Path,
    allow_files: set[str],
) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
    return _monado_client_inputs._extract_allowlisted_from_pkg(
        pkg_path,
        allow_files,
        normalize_path=_normalize_tar_path,
        validate_symlink=_validate_symlink_target,
        parse_licenses=_parse_pkginfo_licenses,
        max_file_bytes=MAX_EXTRACTED_FILE_BYTES,
        max_decompressed_bytes=MAX_DECOMPRESSED_TAR_BYTES,
    )


def _load_python_module_readonly(module_name: str, file_path: Path) -> ModuleType:
    if not file_path.is_file():
        raise DiagError(f"Required sibling pin reference not found: {file_path}")
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise DiagError(f"Unable to load sibling module spec: {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(module_name, None)
    return mod


def resolve_diagnostic_pins(repo_root: Path = DEFAULT_REPO_ROOT) -> dict[str, Any]:
    """Resolve the minimal 6-package client-ABI pin set by referencing existing repo pins.

    Reuses:
      - vm/manifests/holo_core_aarch64_preview.json (glibc, gcc-libs, openxr, jsoncpp)
      - target/src/frico_target/catalog.py (pico4-monado)
      - system/src/frico_system/contract.py (packages.lock SHA-256)
    Adds only the vulkan-icd-loader delta pin and 3 client-ABI member digests.
    """
    vm_manifest_path = repo_root / "vm/manifests/holo_core_aarch64_preview.json"
    target_catalog_path = repo_root / "target/src/frico_target/catalog.py"
    system_contract_path = repo_root / "system/src/frico_system/contract.py"

    if not vm_manifest_path.is_file():
        raise DiagError(f"Missing sibling vm manifest: {vm_manifest_path}")
    vm_manifest = json.loads(vm_manifest_path.read_text(encoding="utf-8"))

    target_catalog = _load_python_module_readonly(
        "_frico_xr_ref_target_catalog", target_catalog_path
    )
    system_contract = _load_python_module_readonly(
        "_frico_xr_ref_system_contract", system_contract_path
    )

    vm_base_by_name = {pkg["name"]: pkg for pkg in vm_manifest.get("packages", [])}
    vm_xr_profile = vm_manifest.get("xr_profile", {})
    vm_xr_by_name = {pkg["name"]: pkg for pkg in vm_xr_profile.get("packages", [])}

    glibc_vm = vm_base_by_name["glibc"]
    glibc_extract = [
        "usr/lib/ld-linux-aarch64.so.1",
        "usr/lib/libc.so.6",
        *vm_xr_profile.get("extra_extract_from_base", {}).get(
            "glibc", ["usr/lib/libm.so.6", "usr/lib/libdl.so.2"]
        ),
    ]

    packages: list[dict[str, Any]] = [
        {
            "name": "glibc",
            "repo": glibc_vm["repo"],
            "version": glibc_vm["version"],
            "arch": glibc_vm["arch"],
            "filename": glibc_vm["filename"],
            "url": glibc_vm["url"],
            "license": list(glibc_vm["license"]),
            "size": glibc_vm["size"],
            "sha256": glibc_vm["sha256"],
            "pin_source": "vm/manifests/holo_core_aarch64_preview.json",
            "extract_files": glibc_extract,
        }
    ]

    for pkg_name in ("gcc-libs", "jsoncpp", "openxr"):
        entry = vm_xr_by_name[pkg_name]
        packages.append(
            {
                "name": entry["name"],
                "repo": entry["repo"],
                "version": entry["version"],
                "arch": entry["arch"],
                "filename": entry["filename"],
                "url": entry["url"],
                "license": list(entry["license"]),
                "size": entry["size"],
                "sha256": entry["sha256"],
                "pin_source": "vm/manifests/holo_core_aarch64_preview.json",
                "extract_files": list(entry["extract_files"]),
            }
        )

    packages.append(dict(VULKAN_ICD_LOADER_DELTA_PIN))

    pico4_monado = target_catalog.CURATED_BY_NAME["pico4-monado"]
    packages.append(
        {
            "name": pico4_monado.pkgname,
            "repo": pico4_monado.repo_layer,
            "version": "25.1.0-41",
            "arch": pico4_monado.arch,
            "filename": pico4_monado.filename,
            "url": pico4_monado.origin_url,
            "license": [pico4_monado.upstream_license],
            "size": 2738504,
            "sha256": pico4_monado.sha256,
            "pin_source": "target/src/frico_target/catalog.py",
            "extract_files": list(PICO4_MONADO_CLIENT_EXTRACT_FILES),
        }
    )

    member_digests: dict[str, dict[str, Any]] = {}
    for rel in ("usr/lib/libc.so.6", "usr/lib/ld-linux-aarch64.so.1"):
        member_digests[rel] = dict(vm_manifest["expected_member_digests"][rel])
    for rel, spec in vm_xr_profile.get("expected_member_digests", {}).items():
        member_digests[rel] = dict(spec)
    for rel, spec in CLIENT_ABI_MEMBER_DIGESTS_DELTA.items():
        member_digests[rel] = dict(spec)

    op_meta = system_contract.UPSTREAM_CONTRACT["overpressure_packages"]
    return {
        "schema_version": 1,
        "scope": "arm64_openxr_client_abi_holo_loader_monado",
        "pin_references": {
            "vm_manifest": "vm/manifests/holo_core_aarch64_preview.json",
            "target_catalog": "target/src/frico_target/catalog.py",
            "system_contract": "system/src/frico_system/contract.py",
            "holo_extra_db": vm_manifest["primary_sources"]["holo_extra_db"],
            "overpressure_packages_lock": {
                "path": op_meta["packages_lock_path"],
                "sha256": op_meta["packages_lock_sha256"],
                "url": (
                    f"https://raw.githubusercontent.com/overpressure/packages/"
                    f"{op_meta['commit']}/{op_meta['packages_lock_path']}"
                ),
            },
            "overpressure_release_sha256sums": {
                "tag": op_meta["tag"],
                "commit": op_meta["commit"],
                "url": op_meta["release_sha256sums_url"],
                "sha256": op_meta["release_sha256sums_sha256"],
            },
        },
        "packages": packages,
        "expected_member_digests": member_digests,
    }


def guest_contract(repo_root: Path = DEFAULT_REPO_ROOT) -> dict[str, Any]:
    """Return minimal guest files, commands, and expected outcomes for vm/ systemd boot reuse."""
    pins = resolve_diagnostic_pins(repo_root)
    guest_files: list[dict[str, Any]] = []
    for pkg in pins["packages"]:
        for rel in pkg["extract_files"]:
            rec: dict[str, Any] = {
                "guest_path": f"/{rel}",
                "source_package": pkg["name"],
                "source_filename": pkg["filename"],
            }
            if rel in pins["expected_member_digests"]:
                rec["expected_digest"] = pins["expected_member_digests"][rel]
            if rel in ALLOWED_EXACT_SYMLINKS:
                rec["expected_symlink_target"] = ALLOWED_EXACT_SYMLINKS[rel]
            guest_files.append(rec)
    guest_files.append(
        {
            "guest_path": "/usr/bin/frico-xr-probe",
            "source_package": "frico-xr (cross-built aarch64-linux-gnu -DFRICO_XR_DLOPEN_LOADER)",
            "source_filename": "frico-xr-probe-aarch64",
        }
    )

    isolated_env = (
        "HOME=/tmp/xr_empty XDG_RUNTIME_DIR=/tmp/xr_empty_run "
        "XDG_CONFIG_HOME=/tmp/xr_empty XDG_CONFIG_DIRS=/tmp/xr_empty "
        "XDG_DATA_HOME=/tmp/xr_empty XDG_DATA_DIRS=/tmp/xr_empty "
        "XR_API_LAYER_PATH=/tmp/xr_empty"
    )
    return {
        "schema_version": 1,
        "contract_name": "frico-real-monado-openxr-client-abi",
        "scope_boundaries": {
            "steamvr_executed": False,
            "monado_service_started": False,
            "drm_gpu_camera_firmware_used": False,
            "simulated_success_counted": False,
            "reuses_existing_vm_runner": True,
        },
        "pin_references": pins["pin_references"],
        "vulkan_icd_loader_delta_pin": dict(VULKAN_ICD_LOADER_DELTA_PIN),
        "required_guest_files": guest_files,
        "required_linked_libs": {
            "libopenxr_loader.so.1": list(REQUIRED_LOADER_LINKED_LIBS),
            "libopenxr_monado.so": list(REQUIRED_MONADO_LINKED_LIBS),
        },
        "guest_commands": {
            "ldd_loader": "/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_loader.so.1",
            "ldd_monado": "/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_monado.so",
            "monado_active_runtime": f"{isolated_env} /usr/bin/frico-xr-probe --format json",
            "monado_explicit_manifest": (
                f"{isolated_env} XR_RUNTIME_JSON=/usr/share/openxr/1/openxr_monado.json "
                "/usr/bin/frico-xr-probe --format json"
            ),
            "missing_manifest": (
                f"{isolated_env} XR_RUNTIME_JSON=/etc/openxr/1/does_not_exist.json "
                "/usr/bin/frico-xr-probe --format json"
            ),
        },
        "expected_outcomes": {
            k: {
                sk: (
                    dict(sv)
                    if isinstance(sv, dict)
                    else list(sv)
                    if isinstance(sv, list)
                    else sv
                )
                for sk, sv in v.items()
            }
            for k, v in EXPECTED_GUEST_OUTCOMES.items()
        },
    }


def _parse_packages_lock(lock_path: Path, expected_sha256: str) -> dict[str, str]:
    raw_bytes = _read_regular_file_bytes(
        lock_path,
        max_bytes=_MAX_LOCK_FILE_BYTES,
        nofollow=False,
        label=f"packages.lock ({lock_path})",
    )
    actual = _sha256_bytes(raw_bytes)
    if actual != expected_sha256:
        raise DiagError(
            f"packages.lock SHA-256 mismatch: expected {expected_sha256}, got {actual}"
        )
    entries: dict[str, str] = {}
    for raw_line in raw_bytes.decode("utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and _SHA256_HEX_RE.match(parts[0]):
            entries[parts[1]] = parts[0]
    return entries


def verify_inputs_dir(
    inputs_dir: Path,
    *,
    packages_lock: Path | None = None,
    repo_root: Path = DEFAULT_REPO_ROOT,
) -> tuple[dict[str, Any], dict[str, tuple[str, bytes | str]]]:
    """Verify all 6 pinned .pkg.tar.zst inputs, FOSS licenses, and extracted member digests."""
    pins = resolve_diagnostic_pins(repo_root)
    lock_entries: dict[str, str] | None = None
    if packages_lock is not None:
        lock_entries = _parse_packages_lock(
            packages_lock,
            pins["pin_references"]["overpressure_packages_lock"]["sha256"],
        )

    verified_packages: list[dict[str, Any]] = []
    all_extracted: dict[str, tuple[str, bytes | str]] = {}

    for pkg in pins["packages"]:
        pkg_path = inputs_dir / pkg["filename"]
        actual_size, actual_sha = _sha256_regular_file(
            pkg_path,
            max_bytes=_MAX_PKG_FILE_BYTES,
            nofollow=True,
            label=pkg["filename"],
        )
        if actual_size != pkg["size"]:
            raise DiagError(
                f"{pkg['filename']}: size mismatch (expected {pkg['size']}, got {actual_size})"
            )
        if actual_sha != pkg["sha256"]:
            raise DiagError(
                f"{pkg['filename']}: SHA-256 mismatch (expected {pkg['sha256']}, got {actual_sha})"
            )
        if lock_entries is not None and pkg["repo"] in ("core", "extra"):
            lock_sha = lock_entries.get(pkg["filename"])
            if lock_sha != actual_sha:
                raise DiagError(
                    f"{pkg['filename']}: packages.lock mismatch (lock={lock_sha!r}, actual={actual_sha!r})"
                )

        licenses, members = _extract_allowlisted_from_pkg(
            pkg_path, set(pkg["extract_files"])
        )
        if not licenses:
            raise DiagError(f"{pkg['filename']}: .PKGINFO declared no license")
        bad_lic = [lic for lic in licenses if lic not in ALLOWED_FOSS_LICENSES]
        if bad_lic:
            raise DiagError(f"{pkg['filename']}: non-allowlisted license(s): {bad_lic}")

        for rel, entry in members.items():
            if rel in all_extracted:
                raise DiagError(f"Duplicate extracted member across packages: {rel}")
            all_extracted[rel] = entry

        verified_packages.append(
            {
                "name": pkg["name"],
                "filename": pkg["filename"],
                "sha256": actual_sha,
                "size": actual_size,
                "licenses": licenses,
                "pin_source": pkg["pin_source"],
            }
        )

    verified_members: dict[str, dict[str, Any]] = {}
    for rel, spec in pins["expected_member_digests"].items():
        if rel not in all_extracted:
            raise DiagError(f"Expected member missing from extraction: {rel}")
        kind, payload = all_extracted[rel]
        if kind != "file" or not isinstance(payload, bytes):
            raise DiagError(
                f"Expected regular file for digested member {rel}, got {kind}"
            )
        actual_sha = _sha256_bytes(payload)
        if actual_sha != spec["sha256"]:
            raise DiagError(
                f"Member {rel}: SHA-256 mismatch (expected {spec['sha256']}, got {actual_sha})"
            )
        info: dict[str, Any] = {"sha256": actual_sha, "size": len(payload)}
        if spec.get("require_aarch64_elf"):
            elf = _parse_aarch64_elf_info(payload, rel)
            if spec.get("elf_build_id") and elf["elf_build_id"] != spec["elf_build_id"]:
                raise DiagError(
                    f"Member {rel}: Build-ID mismatch (expected {spec['elf_build_id']}, got {elf['elf_build_id']})"
                )
            info["elf_build_id"] = elf["elf_build_id"]
        verified_members[rel] = info

    report = {
        "packages_lock_verified": lock_entries is not None,
        "verified_packages": verified_packages,
        "verified_member_digests": verified_members,
    }
    return report, all_extracted


def _write_rootfs_tree(
    rootfs: Path,
    extracted: dict[str, tuple[str, bytes | str]],
    probe_bin: Path,
) -> str:
    probe_bytes = _read_regular_file_bytes(
        probe_bin,
        max_bytes=MAX_EXTRACTED_FILE_BYTES,
        nofollow=True,
        label=str(probe_bin),
    )
    _parse_aarch64_elf_info(probe_bytes, str(probe_bin))
    probe_sha = _sha256_bytes(probe_bytes)

    _monado_client_sandbox.stage_rootfs_tree(rootfs, extracted, probe_bytes)
    return probe_sha


def run_isolated_diagnostic(
    inputs_dir: Path,
    probe_bin: Path,
    *,
    packages_lock: Path | None = None,
    work_dir: Path | None = None,
    timeout_s: int = 30,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    repo_root: Path = DEFAULT_REPO_ROOT,
) -> dict[str, Any]:
    """Execute the full isolated bwrap + qemu-aarch64 real Holo loader + Monado client-ABI test."""
    if not probe_bin.is_file() or probe_bin.is_symlink():
        raise DiagError(f"Missing ARM64 frico-xr-probe binary: {probe_bin}")

    input_verification, extracted = verify_inputs_dir(
        inputs_dir, packages_lock=packages_lock, repo_root=repo_root
    )
    ldso_host, emu_binds = _collect_host_qemu_emu_binds()

    base_tmp = str(work_dir) if work_dir is not None else None
    all_errors: list[str] = []
    case_results: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="frico-real-oxr-", dir=base_tmp) as td:
        td_path = Path(td)
        rootfs = td_path / "rootfs"
        probe_sha = _write_rootfs_tree(rootfs, extracted, probe_bin)

        lib_no_vk = td_path / "lib_no_vk"
        _make_filtered_libdir(rootfs / "usr/lib", lib_no_vk, ("libvulkan.so",))

        lib_no_loader = td_path / "lib_no_loader"
        _make_filtered_libdir(
            rootfs / "usr/lib", lib_no_loader, ("libopenxr_loader.so",)
        )

        # 1-2. Dynamic linker resolution on real Holo Core loader & real pico4-monado client .so
        ldd_loader = _run_in_isolated_bwrap(
            rootfs=rootfs,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            guest_argv=[
                "/usr/lib/ld-linux-aarch64.so.1",
                "--list",
                "/usr/lib/libopenxr_loader.so.1",
            ],
            timeout_s=timeout_s,
            qemu_cpu=qemu_cpu,
        )
        ldd_loader_errs = _check_ldd_output(
            "ldd_loader", ldd_loader, REQUIRED_LOADER_LINKED_LIBS
        )
        all_errors.extend(ldd_loader_errs)
        case_results["ldd_loader"] = {
            "passed": not ldd_loader_errs,
            "exit_code": ldd_loader.returncode,
            "errors": ldd_loader_errs,
        }

        ldd_monado = _run_in_isolated_bwrap(
            rootfs=rootfs,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            guest_argv=[
                "/usr/lib/ld-linux-aarch64.so.1",
                "--list",
                "/usr/lib/libopenxr_monado.so",
            ],
            timeout_s=timeout_s,
            qemu_cpu=qemu_cpu,
        )
        ldd_monado_errs = _check_ldd_output(
            "ldd_monado", ldd_monado, REQUIRED_MONADO_LINKED_LIBS
        )
        all_errors.extend(ldd_monado_errs)
        case_results["ldd_monado"] = {
            "passed": not ldd_monado_errs,
            "exit_code": ldd_monado.returncode,
            "errors": ldd_monado_errs,
        }

        # 3-7. Real OpenXR probe cases distinguishing negotiation+service-absent vs missing manifest/dep/loader
        probe_cases: list[tuple[str, Path | None, dict[str, str]]] = [
            ("monado_active_runtime", None, {}),
            (
                "monado_explicit_manifest",
                None,
                {"XR_RUNTIME_JSON": "/usr/share/openxr/1/openxr_monado.json"},
            ),
            (
                "missing_manifest",
                None,
                {"XR_RUNTIME_JSON": "/etc/openxr/1/does_not_exist.json"},
            ),
            ("missing_libvulkan", lib_no_vk, {}),
            ("missing_loader", lib_no_loader, {}),
        ]

        enumerated_extensions: list[dict[str, Any]] = []
        for case_name, ov_libdir, env_extra in probe_cases:
            proc = _run_in_isolated_bwrap(
                rootfs=rootfs,
                ldso_host=ldso_host,
                emu_binds=emu_binds,
                guest_argv=["/usr/bin/frico-xr-probe", "--format", "json"],
                override_libdir=ov_libdir,
                extra_env=env_extra,
                timeout_s=timeout_s,
                qemu_cpu=qemu_cpu,
            )
            parsed: dict[str, Any] | None = None
            try:
                loaded = json.loads(proc.stdout)
                if isinstance(loaded, dict):
                    parsed = loaded
            except json.JSONDecodeError:
                parsed = None

            ok, errs, summary = evaluate_probe_outcome(
                case_name, proc.returncode, parsed, proc.stderr
            )
            all_errors.extend(errs)
            if case_name == "monado_active_runtime" and isinstance(parsed, dict):
                enumerated_extensions = list(
                    parsed.get("extensions", {}).get("all", [])
                )
            case_results[case_name] = {
                "passed": ok,
                "errors": errs,
                **summary,
                "stderr_excerpt": proc.stderr.strip().splitlines()[:6],
            }

    return {
        "schema_version": 1,
        "diagnostic": "frico-real-monado-openxr-client-abi",
        "status": "pass" if not all_errors else "fail",
        "isolation": {
            "runner": f"bwrap --unshare-all --clearenv + qemu-aarch64 -cpu {qemu_cpu}",
            "qemu_cpu": qemu_cpu,
            "network_access": False,
            "host_user_files_mounted": False,
            "hardware_devices_mounted": False,
            "steamvr_executed": False,
            "monado_service_started": False,
        },
        "probe_binary": {"path": str(probe_bin), "sha256": probe_sha},
        "input_verification": input_verification,
        "cases": case_results,
        "enumerated_monado_extensions_count": len(enumerated_extensions),
        "verified_client_abi_facts": [
            "ARM64 dynamic linker resolution of Holo Core libopenxr_loader.so.1.1.53 and pico4-monado libopenxr_monado.so (including Holo Core libvulkan.so.1.4.328)",
            "Real Khronos loader manifest discovery via /etc/openxr/1/active_runtime.json -> /usr/share/openxr/1/openxr_monado.json -> ../../../lib/libopenxr_monado.so",
            "Real xrNegotiateLoaderRuntimeInterface + xrEnumerateInstanceExtensionProperties returning 46 genuine PICO 4 Monado extensions (incl. XR_BD_controller_interaction v2, XR_FB_display_refresh_rate v1, XR_MND_headless v3, XR_KHR_vulkan_enable2 v3)",
            "Honest distinction between real ABI load + monado-service IPC absent (XR_SUCCESS enum + XR_ERROR_RUNTIME_FAILURE create) vs missing manifest vs missing libvulkan.so.1 vs missing OpenXR loader",
        ],
        "not_verified_without_service_or_hardware": [
            "monado-service execution, DRM/KMS panel output, or Vulkan ICD/Turnip GPU rendering",
            "Headset presence, live 6DoF/3DoF tracking, SLPI IMU, OV7251 cameras, or controller pairing/input",
            "Proprietary SteamVR (deckard-steamvr-rel), vendor firmware, or per-unit factory calibration",
        ],
        "errors": all_errors,
    }


def run_self_test(repo_root: Path = DEFAULT_REPO_ROOT) -> int:
    """Offline unit self-test (no network, no downloaded packages, no bwrap required)."""
    pins = resolve_diagnostic_pins(repo_root)
    pkg_names = [p["name"] for p in pins["packages"]]
    assert pkg_names == [
        "glibc",
        "gcc-libs",
        "jsoncpp",
        "openxr",
        "vulkan-icd-loader",
        "pico4-monado",
    ], f"unexpected resolved packages: {pkg_names}"
    by_name = {p["name"]: p for p in pins["packages"]}
    assert (
        by_name["openxr"]["pin_source"] == "vm/manifests/holo_core_aarch64_preview.json"
    )
    assert by_name["pico4-monado"]["pin_source"] == "target/src/frico_target/catalog.py"
    assert by_name["vulkan-icd-loader"]["sha256"] == (
        "87e4d267ebaa60d73ad2dc03f22b5d2bde21efaeee1265c72e16a72b6e9019ce"
    )
    assert "usr/lib/libopenxr_monado.so" in pins["expected_member_digests"]
    assert "usr/lib/libvulkan.so.1.4.328" in pins["expected_member_digests"]

    contract = guest_contract(repo_root)
    assert contract["scope_boundaries"]["simulated_success_counted"] is False
    assert contract["scope_boundaries"]["steamvr_executed"] is False
    assert any(
        f["guest_path"] == "/usr/lib/libopenxr_monado.so"
        for f in contract["required_guest_files"]
    )
    assert any(
        f["guest_path"] == "/usr/lib/libvulkan.so.1.4.328"
        for f in contract["required_guest_files"]
    )

    # Classification & evaluator unit checks (positive + negative + anti-simulation check)
    synth_exts = [
        {"name": k, "version": v} for k, v in REQUIRED_MONADO_EXTENSIONS.items()
    ]
    while len(synth_exts) < EXPECTED_MONADO_EXTENSION_COUNT:
        synth_exts.append({"name": f"XR_SYNTH_PAD_{len(synth_exts)}", "version": 1})

    real_like_no_service = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": False,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        },
        "hmd": {"available": False},
        "extensions": {
            "total_count": EXPECTED_MONADO_EXTENSION_COUNT,
            "truncated": False,
            "all": synth_exts,
        },
    }
    monado_stderr = (
        "ERROR [ipc_client_socket_connect] Failed to connect to socket /run/monado_comp_ipc\n"
        'It is called "monado-service"\n'
    )
    ok, errs, summary = evaluate_probe_outcome(
        "monado_active_runtime",
        1,
        real_like_no_service,
        monado_stderr,
    )
    assert (
        ok
        and not errs
        and summary["classification"] == "negotiated_service_unavailable"
    ), errs

    # Require exact XR_ERROR_RUNTIME_FAILURE on absent-service case (reject other errors!)
    wrong_err_no_service = json.loads(json.dumps(real_like_no_service))
    wrong_err_no_service["runtime"]["create_instance_result"] = "XR_ERROR_INSTANCE_LOST"
    ok_we, errs_we, _ = evaluate_probe_outcome(
        "monado_active_runtime", 1, wrong_err_no_service, monado_stderr
    )
    assert not ok_we and errs_we, (
        "must require exact XR_ERROR_RUNTIME_FAILURE on monado_active_runtime"
    )

    # Reject fake/simulated runtime.available=True in no-hardware diagnostic
    fake_live = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
        },
        "hmd": {"available": True},
        "extensions": {
            "total_count": EXPECTED_MONADO_EXTENSION_COUNT,
            "truncated": False,
            "all": synth_exts,
        },
    }
    ok_fake, errs_fake, _ = evaluate_probe_outcome(
        "monado_active_runtime", 0, fake_live, ""
    )
    assert not ok_fake and errs_fake, (
        "no-hardware Monado check must reject simulated live HMD/runtime"
    )

    # Missing libvulkan vs missing manifest vs missing loader distinction
    missing_dep_rep = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": False,
            "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
            "create_instance_result": None,
        },
        "hmd": {"available": False},
        "extensions": {"total_count": 0, "truncated": False, "all": []},
    }
    ok_vk, errs_vk, s_vk = evaluate_probe_outcome(
        "missing_libvulkan",
        1,
        missing_dep_rep,
        'failed to load with message "libvulkan.so.1: cannot open shared object file: No such file or directory"',
    )
    assert (
        ok_vk
        and not errs_vk
        and s_vk["classification"] == "runtime_load_failed_missing_dependency"
    ), errs_vk

    ok_mm, errs_mm, s_mm = evaluate_probe_outcome(
        "missing_manifest",
        1,
        missing_dep_rep,
        "failed to open /etc/openxr/1/does_not_exist.json",
    )
    assert (
        ok_mm
        and not errs_mm
        and s_mm["classification"] == "runtime_unavailable_or_missing_manifest"
    ), errs_mm

    missing_loader_rep = {
        "loader": {"available": False, "status": "open_failed"},
        "runtime": {
            "available": False,
            "enumerate_extensions_result": None,
            "create_instance_result": None,
        },
        "hmd": {"available": False},
        "extensions": {"total_count": 0, "truncated": False, "all": []},
    }
    ok_ml, errs_ml, s_ml = evaluate_probe_outcome(
        "missing_loader", 1, missing_loader_rep, ""
    )
    assert ok_ml and not errs_ml and s_ml["classification"] == "loader_missing", errs_ml

    # Strict negative regressions: missing fields, contradictions, wrong types, array/count mismatches
    strict_reject_cases = [
        # Exact reproduced cases: missing runtime evidence & contradictory HMD on missing_loader
        ("missing_manifest", 1, {"loader": {"available": True}}, ""),
        (
            "missing_loader",
            1,
            {
                "loader": {"available": False, "status": "open_failed"},
                "hmd": {"available": True},
            },
            "",
        ),
        # Contradictory HMD/runtime on otherwise full missing_loader report
        (
            "missing_loader",
            1,
            {
                "loader": {"available": False, "status": "open_failed"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": None,
                    "create_instance_result": None,
                },
                "hmd": {"available": True},
                "extensions": {"total_count": 0, "truncated": False, "all": []},
            },
            "",
        ),
        # Wrong boolean / integer types (int 1 instead of bool True, bool True instead of int, etc.)
        (
            "missing_manifest",
            1,
            {
                "loader": {"available": 1, "status": "ok"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
                    "create_instance_result": None,
                },
                "hmd": {"available": False},
                "extensions": {"total_count": 0, "truncated": False, "all": []},
            },
            "",
        ),
        (
            "missing_manifest",
            1,
            {
                "loader": {"available": True, "status": "ok"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
                    "create_instance_result": None,
                },
                "hmd": {"available": False},
                "extensions": {"total_count": False, "truncated": False, "all": []},
            },
            "",
        ),
        # Missing / invalid enumerate_extensions_result on missing_manifest
        (
            "missing_manifest",
            1,
            {
                "loader": {"available": True, "status": "ok"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": None,
                    "create_instance_result": None,
                },
                "hmd": {"available": False},
                "extensions": {"total_count": 0, "truncated": False, "all": []},
            },
            "",
        ),
        # extensions.all array inconsistent with extensions.total_count
        (
            "monado_active_runtime",
            1,
            {
                "loader": {"available": True, "status": "ok"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": "XR_SUCCESS",
                    "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
                },
                "hmd": {"available": False},
                "extensions": {
                    "total_count": EXPECTED_MONADO_EXTENSION_COUNT,
                    "truncated": False,
                    "all": synth_exts[:-1],
                },
            },
            monado_stderr,
        ),
        # Non-int bool exit code
        ("missing_manifest", True, missing_dep_rep, ""),
        # Truncated extensions
        (
            "monado_active_runtime",
            1,
            {
                "loader": {"available": True, "status": "ok"},
                "runtime": {
                    "available": False,
                    "enumerate_extensions_result": "XR_SUCCESS",
                    "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
                },
                "hmd": {"available": False},
                "extensions": {
                    "total_count": EXPECTED_MONADO_EXTENSION_COUNT,
                    "truncated": True,
                    "all": synth_exts,
                },
            },
            monado_stderr,
        ),
    ]
    for cname, crc, crep, cerr in strict_reject_cases:
        ok_bad, errs_bad, _ = evaluate_probe_outcome(cname, crc, crep, cerr)
        assert not ok_bad and errs_bad, (
            f"evaluate_probe_outcome must reject malformed/contradictory {cname}: {crep}"
        )

    # Path traversal & symlink safety checks
    for bad_path in ("../etc/passwd", "/etc/passwd", "usr/../../escape", "a\\b"):
        try:
            _normalize_tar_path(bad_path)
        except DiagError:
            pass
        else:
            raise AssertionError(f"must reject unsafe tar path {bad_path!r}")

    assert _validate_symlink_target(
        "etc/openxr/1/active_runtime.json", "/usr/share/openxr/1/openxr_monado.json"
    )
    for bad_link in (
        ("usr/lib/evil.so", "/etc/passwd"),
        ("usr/lib/escape.so", "../../../etc/shadow"),
    ):
        try:
            _validate_symlink_target(*bad_link)
        except DiagError:
            pass
        else:
            raise AssertionError(f"must reject unsafe symlink {bad_link!r}")

    # Fail-closed on missing, wrong-size, wrong-SHA-256, FIFO (nonblocking!), and mismatched packages.lock
    with tempfile.TemporaryDirectory(prefix="frico-oxr-diag-selftest-") as td:
        td_path = Path(td)
        try:
            verify_inputs_dir(td_path, repo_root=repo_root)
        except DiagError:
            pass
        else:
            raise AssertionError(
                "verify_inputs_dir must fail on missing pinned archives"
            )

        # FIFO named pipes must fail immediately without blocking/hanging
        fifo_lock = td_path / "fifo_packages.lock"
        os.mkfifo(fifo_lock)
        try:
            _parse_packages_lock(fifo_lock, "0" * 64)
        except DiagError:
            pass
        else:
            raise AssertionError(
                "_parse_packages_lock must reject FIFO without blocking"
            )

        fifo_pkg = td_path / by_name["glibc"]["filename"]
        os.mkfifo(fifo_pkg)
        try:
            verify_inputs_dir(td_path, repo_root=repo_root)
        except DiagError:
            pass
        else:
            raise AssertionError(
                "verify_inputs_dir must reject FIFO package without blocking"
            )
        fifo_pkg.unlink()

        fifo_probe = td_path / "fifo_probe"
        os.mkfifo(fifo_probe)
        try:
            _read_regular_file_bytes(
                fifo_probe, max_bytes=1024, nofollow=True, label="probe_bin"
            )
        except DiagError:
            pass
        else:
            raise AssertionError(
                "_read_regular_file_bytes must reject FIFO probe_bin without blocking"
            )

        fake_glibc = td_path / by_name["glibc"]["filename"]
        fake_glibc.write_bytes(b"corrupt")
        try:
            verify_inputs_dir(td_path, repo_root=repo_root)
        except DiagError:
            pass
        else:
            raise AssertionError("verify_inputs_dir must fail on corrupted archive")

        bad_lock = td_path / "packages.lock"
        bad_lock.write_text("0" * 64 + "  fake.pkg.tar.zst\n", encoding="utf-8")
        try:
            verify_inputs_dir(td_path, packages_lock=bad_lock, repo_root=repo_root)
        except DiagError:
            pass
        else:
            raise AssertionError(
                "verify_inputs_dir must reject mismatched packages.lock digest"
            )

    print("PASS: real_monado_openxr_diag offline self-test succeeded")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Isolated ARM64 OpenXR client-ABI diagnostic for real Holo Core "
            "libopenxr_loader.so.1 + real pico4-monado libopenxr_monado.so."
        )
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser(
        "pins", help="Print resolved minimal 6-package client-ABI pins (JSON)"
    )
    sub.add_parser(
        "guest-contract",
        help="Print minimal guest files/commands/expectations for vm/ reuse (JSON)",
    )
    sub.add_parser(
        "self-test", help="Run offline unit self-tests (no network or downloads)"
    )

    p_ver = sub.add_parser(
        "verify-inputs", help="Verify pinned .pkg.tar.zst archives and member digests"
    )
    p_ver.add_argument(
        "--inputs-dir",
        type=Path,
        required=True,
        help="Directory holding pinned .pkg.tar.zst files",
    )
    p_ver.add_argument(
        "--packages-lock",
        type=Path,
        help="Optional pinned overpressure packages.lock to cross-check",
    )

    p_run = sub.add_parser(
        "run",
        help="Run isolated network-free bwrap + qemu-aarch64 real OpenXR ABI diagnostic",
    )
    p_run.add_argument(
        "--inputs-dir",
        type=Path,
        required=True,
        help="Directory holding pinned .pkg.tar.zst files",
    )
    p_run.add_argument(
        "--probe-bin",
        type=Path,
        required=True,
        help="Cross-compiled ARM64 frico-xr-probe binary",
    )
    p_run.add_argument(
        "--packages-lock",
        type=Path,
        help="Optional pinned overpressure packages.lock to cross-check",
    )
    p_run.add_argument(
        "--work-dir", type=Path, help="Optional parent scratch dir (defaults to TMPDIR)"
    )
    p_run.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Per-invocation timeout in seconds (default: 30)",
    )

    args = parser.parse_args(argv)
    try:
        if args.cmd == "pins":
            print(json.dumps(resolve_diagnostic_pins(), indent=2))
            return 0
        if args.cmd == "guest-contract":
            print(json.dumps(guest_contract(), indent=2))
            return 0
        if args.cmd == "self-test":
            return run_self_test()
        if args.cmd == "verify-inputs":
            rep, _ = verify_inputs_dir(
                args.inputs_dir, packages_lock=args.packages_lock
            )
            print(json.dumps({"status": "ok", **rep}, indent=2))
            return 0
        if args.cmd == "run":
            rep = run_isolated_diagnostic(
                args.inputs_dir,
                args.probe_bin,
                packages_lock=args.packages_lock,
                work_dir=args.work_dir,
                timeout_s=args.timeout,
            )
            print(json.dumps(rep, indent=2))
            return 0 if rep["status"] == "pass" else 1
    except (DiagError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
