#!/usr/bin/env python3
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
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]

MAX_DECOMPRESSED_TAR_BYTES = 220 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 40 * 1024 * 1024
DEFAULT_QEMU_CPU = "cortex-a76"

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
REQUIRED_MONADO_EXTENSIONS: dict[str, int] = {
    "XR_BD_controller_interaction": 2,
    "XR_FB_display_refresh_rate": 1,
    "XR_MND_headless": 3,
    "XR_KHR_vulkan_enable": 9,
    "XR_KHR_vulkan_enable2": 3,
    "XR_KHR_convert_timespec_time": 1,
    "XR_KHR_binding_modification": 1,
    "XR_KHR_locate_spaces": 1,
    "XR_EXT_hand_tracking": 4,
    "XR_EXT_hand_interaction": 2,
    "XR_EXT_local_floor": 1,
    "XR_EXT_user_presence": 1,
    "XR_EXT_dpad_binding": 1,
}

EXPECTED_MONADO_EXTENSION_COUNT = 46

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


class DiagError(RuntimeError):
    """Raised when pin resolution, verification, or isolated execution fails."""


_MAX_LOCK_FILE_BYTES = 8 * 1024 * 1024
_MAX_PKG_FILE_BYTES = 128 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_file_bytes(
    path: Path,
    *,
    max_bytes: int,
    nofollow: bool = False,
    label: str = "",
) -> bytes:
    """Open nonblocking, verify fstat S_ISREG (rejecting FIFOs/devices), and read bounded bytes."""
    tag = label or str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DiagError(f"{tag}: not a regular file")
        if st.st_size > max_bytes:
            raise DiagError(f"{tag}: exceeds size limit ({st.st_size} > {max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DiagError(f"{tag}: exceeded size limit ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise DiagError(f"{tag}: unable to open/read regular file safely: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _sha256_regular_file(
    path: Path,
    *,
    max_bytes: int,
    nofollow: bool = False,
    label: str = "",
) -> tuple[int, str]:
    """Nonblocking regular-file-only SHA-256 + byte-size calculation (never hangs on FIFOs)."""
    tag = label or str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0)
    fd = -1
    h = hashlib.sha256()
    total = 0
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DiagError(f"{tag}: not a regular file")
        if st.st_size > max_bytes:
            raise DiagError(f"{tag}: exceeds size limit ({st.st_size} > {max_bytes} bytes)")
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DiagError(f"{tag}: exceeded size limit ({max_bytes} bytes)")
            h.update(chunk)
        return total, h.hexdigest()
    except OSError as exc:
        raise DiagError(f"{tag}: unable to open/read regular file safely: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _load_python_module_readonly(module_name: str, file_path: Path) -> Any:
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


def _parse_aarch64_elf_info(data: bytes, label: str) -> dict[str, Any]:
    """Validate ELF64 little-endian AArch64 header and extract GNU Build-ID if present."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise DiagError(f"{label}: not an ELF binary")
    ei_class, ei_data = data[4], data[5]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if ei_class != 2 or ei_data != 1 or e_machine != 183:
        raise DiagError(
            f"{label}: expected ELF64 LE AArch64 (class=2, data=1, machine=183), "
            f"got class={ei_class}, data={ei_data}, machine={e_machine}"
        )
    if e_type not in (2, 3):  # ET_EXEC or ET_DYN
        raise DiagError(f"{label}: unexpected ELF type {e_type} (expected ET_EXEC or ET_DYN)")

    build_id: str | None = None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    if e_shoff and e_shentsize >= 64 and e_shnum > 0:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            if sh_type != 7:  # SHT_NOTE
                continue
            sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
            if sh_offset + sh_size > len(data):
                continue
            pos = sh_offset
            end = sh_offset + sh_size
            while pos + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from("<III", data, pos)
                pos += 12
                name_end = pos + namesz
                name_aligned = pos + ((namesz + 3) & ~3)
                desc_end = name_aligned + descsz
                desc_aligned = name_aligned + ((descsz + 3) & ~3)
                if desc_end > end:
                    break
                name_bytes = data[pos:name_end].rstrip(b"\x00")
                if name_bytes == b"GNU" and ntype == 3:  # NT_GNU_BUILD_ID
                    build_id = data[name_aligned:desc_end].hex()
                    break
                pos = desc_aligned
            if build_id:
                break

    return {"e_type": e_type, "e_machine": e_machine, "elf_build_id": build_id}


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

    target_catalog = _load_python_module_readonly("_frico_xr_ref_target_catalog", target_catalog_path)
    system_contract = _load_python_module_readonly("_frico_xr_ref_system_contract", system_contract_path)

    vm_base_by_name = {pkg["name"]: pkg for pkg in vm_manifest.get("packages", [])}
    vm_xr_profile = vm_manifest.get("xr_profile", {})
    vm_xr_by_name = {pkg["name"]: pkg for pkg in vm_xr_profile.get("packages", [])}

    glibc_vm = vm_base_by_name["glibc"]
    glibc_extract = [
        "usr/lib/ld-linux-aarch64.so.1",
        "usr/lib/libc.so.6",
        *vm_xr_profile.get("extra_extract_from_base", {}).get("glibc", ["usr/lib/libm.so.6", "usr/lib/libdl.so.2"]),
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
                sk: (dict(sv) if isinstance(sv, dict) else list(sv) if isinstance(sv, list) else sv)
                for sk, sv in v.items()
            }
            for k, v in EXPECTED_GUEST_OUTCOMES.items()
        },
    }


EXPECTED_GUEST_OUTCOMES: dict[str, dict[str, Any]] = {
    "monado_active_runtime": {
        "classification": "negotiated_service_unavailable",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_SUCCESS",
        "expected_extension_count": EXPECTED_MONADO_EXTENSION_COUNT,
        "required_extensions": dict(REQUIRED_MONADO_EXTENSIONS),
        "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": ["monado_comp_ipc", "monado-service"],
    },
    "monado_explicit_manifest": {
        "classification": "negotiated_service_unavailable",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_SUCCESS",
        "expected_extension_count": EXPECTED_MONADO_EXTENSION_COUNT,
        "required_extensions": dict(REQUIRED_MONADO_EXTENSIONS),
        "create_instance_result": "XR_ERROR_RUNTIME_FAILURE",
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": ["monado_comp_ipc", "monado-service"],
    },
    "missing_manifest": {
        "classification": "runtime_unavailable_or_missing_manifest",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result_in": [
            "XR_ERROR_RUNTIME_UNAVAILABLE",
            "XR_ERROR_FILE_ACCESS_ERROR",
        ],
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
    },
    "missing_libvulkan": {
        "classification": "runtime_load_failed_missing_dependency",
        "exit_code": 1,
        "loader_available": True,
        "loader_status": "ok",
        "enumerate_extensions_result": "XR_ERROR_RUNTIME_UNAVAILABLE",
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
        "expected_stderr_substrings": ["libvulkan.so.1", "cannot open shared object file"],
    },
    "missing_loader": {
        "classification": "loader_missing",
        "exit_code": 1,
        "loader_available": False,
        "loader_status": "open_failed",
        "enumerate_extensions_result": None,
        "expected_extension_count": 0,
        "create_instance_result": None,
        "runtime_available": False,
        "hmd_available": False,
    },
}


def _validate_probe_report_schema(report: Any) -> tuple[list[str], dict[str, Any]]:
    """Strictly validate probe JSON structure, types, array counts, and cross-field consistency."""
    if not isinstance(report, dict):
        return ["probe report must be a JSON object"], {}

    errors: list[str] = []

    loader = report.get("loader")
    if not isinstance(loader, dict):
        errors.append("missing or non-object 'loader' section")
        loader = {}
    loader_avail = loader.get("available")
    if type(loader_avail) is not bool:
        errors.append(f"loader.available must be boolean, got {loader_avail!r}")
    loader_status = loader.get("status")
    if not isinstance(loader_status, str) or not loader_status:
        errors.append(f"loader.status must be a non-empty string, got {loader_status!r}")

    runtime = report.get("runtime")
    if not isinstance(runtime, dict):
        errors.append("missing or non-object 'runtime' section")
        runtime = {}
    rt_avail = runtime.get("available")
    if type(rt_avail) is not bool:
        errors.append(f"runtime.available must be boolean, got {rt_avail!r}")
    if "enumerate_extensions_result" not in runtime:
        errors.append("missing 'runtime.enumerate_extensions_result'")
        enum_res = None
    else:
        enum_res = runtime["enumerate_extensions_result"]
        if enum_res is not None and (not isinstance(enum_res, str) or not enum_res):
            errors.append(
                f"runtime.enumerate_extensions_result must be null or non-empty string, got {enum_res!r}"
            )
    if "create_instance_result" not in runtime:
        errors.append("missing 'runtime.create_instance_result'")
        create_res = None
    else:
        create_res = runtime["create_instance_result"]
        if create_res is not None and (not isinstance(create_res, str) or not create_res):
            errors.append(
                f"runtime.create_instance_result must be null or non-empty string, got {create_res!r}"
            )

    hmd = report.get("hmd")
    if not isinstance(hmd, dict):
        errors.append("missing or non-object 'hmd' section")
        hmd = {}
    hmd_avail = hmd.get("available")
    if type(hmd_avail) is not bool:
        errors.append(f"hmd.available must be boolean, got {hmd_avail!r}")

    exts = report.get("extensions")
    if not isinstance(exts, dict):
        errors.append("missing or non-object 'extensions' section")
        exts = {}
    ext_count = exts.get("total_count")
    if type(ext_count) is not int or ext_count < 0:
        errors.append(f"extensions.total_count must be a non-negative integer, got {ext_count!r}")
    ext_all = exts.get("all")
    ext_map: dict[str, int] = {}
    if not isinstance(ext_all, list):
        errors.append(f"extensions.all must be a list, got {type(ext_all).__name__}")
    else:
        for idx, item in enumerate(ext_all):
            if not isinstance(item, dict):
                errors.append(f"extensions.all[{idx}] must be an object")
                continue
            ename = item.get("name")
            ever = item.get("version")
            if not isinstance(ename, str) or not ename:
                errors.append(f"extensions.all[{idx}].name must be a non-empty string")
                continue
            if type(ever) is not int or ever < 0:
                errors.append(f"extensions.all[{idx}].version must be a non-negative integer")
                continue
            if ename in ext_map:
                errors.append(f"duplicate extension entry in extensions.all: {ename!r}")
                continue
            ext_map[ename] = ever
        if type(ext_count) is int and len(ext_all) != ext_count:
            errors.append(
                f"extensions.all length ({len(ext_all)}) does not match extensions.total_count ({ext_count})"
            )

    truncated = exts.get("truncated", False)
    if "truncated" in exts and type(truncated) is not bool:
        errors.append(f"extensions.truncated must be boolean when present, got {truncated!r}")

    # Cross-field contradiction guards (always enforced)
    if loader_avail is False:
        if rt_avail is True:
            errors.append("contradictory report: runtime.available=true while loader.available=false")
        if hmd_avail is True:
            errors.append("contradictory report: hmd.available=true while loader.available=false")
        if enum_res is not None:
            errors.append(
                f"contradictory report: enumerate_extensions_result={enum_res!r} while loader.available=false"
            )
        if create_res is not None:
            errors.append(
                f"contradictory report: create_instance_result={create_res!r} while loader.available=false"
            )
        if type(ext_count) is int and ext_count != 0:
            errors.append(f"contradictory report: extensions.total_count={ext_count} while loader.available=false")

    if rt_avail is False and hmd_avail is True:
        errors.append("contradictory report: hmd.available=true while runtime.available=false")

    if rt_avail is True and create_res != "XR_SUCCESS":
        errors.append(
            f"contradictory report: runtime.available=true requires create_instance_result='XR_SUCCESS', got {create_res!r}"
        )

    if enum_res != "XR_SUCCESS":
        if rt_avail is True:
            errors.append(
                f"contradictory report: runtime.available=true with enumerate_extensions_result={enum_res!r}"
            )
        if create_res is not None:
            errors.append(
                f"contradictory report: create_instance_result={create_res!r} without XR_SUCCESS extension enumeration"
            )
        if type(ext_count) is int and ext_count != 0:
            errors.append(
                f"contradictory report: extensions.total_count={ext_count} without XR_SUCCESS extension enumeration"
            )

    parsed = {
        "loader_available": loader_avail if type(loader_avail) is bool else None,
        "loader_status": loader_status if isinstance(loader_status, str) else None,
        "runtime_available": rt_avail if type(rt_avail) is bool else None,
        "enumerate_extensions_result": enum_res if (enum_res is None or isinstance(enum_res, str)) else None,
        "create_instance_result": create_res if (create_res is None or isinstance(create_res, str)) else None,
        "hmd_available": hmd_avail if type(hmd_avail) is bool else None,
        "extension_count": ext_count if type(ext_count) is int else None,
        "extensions_truncated": truncated if type(truncated) is bool else None,
        "ext_map": ext_map,
    }
    return errors, parsed


def classify_openxr_outcome(
    rc: int,
    report: dict[str, Any] | None,
    stderr_text: str = "",
) -> dict[str, Any]:
    """Classify a real frico-xr-probe execution without conflating service/dep/loader failures."""
    if type(rc) is not int:
        return {
            "classification": "invalid_probe_output",
            "exit_code": rc,
            "negotiated_runtime": False,
            "live_instance_created": False,
            "live_hmd_reported": False,
            "schema_errors": [f"exit code must be integer, got {rc!r}"],
        }

    schema_errors, parsed = _validate_probe_report_schema(report)
    if schema_errors:
        return {
            "classification": "invalid_probe_output",
            "exit_code": rc,
            "loader_available": parsed.get("loader_available"),
            "loader_status": parsed.get("loader_status"),
            "enumerate_extensions_result": parsed.get("enumerate_extensions_result"),
            "extension_count": parsed.get("extension_count"),
            "create_instance_result": parsed.get("create_instance_result"),
            "negotiated_runtime": False,
            "live_instance_created": False,
            "live_hmd_reported": False,
            "schema_errors": schema_errors,
        }

    loader_avail = parsed["loader_available"]
    loader_status = parsed["loader_status"]
    enum_res = parsed["enumerate_extensions_result"]
    create_res = parsed["create_instance_result"]
    rt_avail = parsed["runtime_available"]
    hmd_avail = parsed["hmd_available"]
    ext_count = parsed["extension_count"]

    if not loader_avail:
        cls = "loader_missing"
    elif enum_res != "XR_SUCCESS":
        if "cannot open shared object file" in stderr_text:
            cls = "runtime_load_failed_missing_dependency"
        else:
            cls = "runtime_unavailable_or_missing_manifest"
    elif not rt_avail:
        if create_res == "XR_ERROR_RUNTIME_FAILURE":
            cls = "negotiated_service_unavailable"
        else:
            cls = "negotiated_instance_failed_other"
    elif not hmd_avail:
        cls = "instance_created_no_hmd"
    else:
        cls = "hmd_reported"

    return {
        "classification": cls,
        "exit_code": rc,
        "loader_available": loader_avail,
        "loader_status": loader_status,
        "enumerate_extensions_result": enum_res,
        "extension_count": ext_count,
        "create_instance_result": create_res,
        "negotiated_runtime": bool(loader_avail and enum_res == "XR_SUCCESS" and ext_count > 0),
        "live_instance_created": rt_avail,
        "live_hmd_reported": hmd_avail,
    }


def evaluate_probe_outcome(
    case_name: str,
    rc: int,
    report: dict[str, Any] | None,
    stderr_text: str = "",
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate one diagnostic case against every field of EXPECTED_GUEST_OUTCOMES."""
    summary = classify_openxr_outcome(rc, report, stderr_text)
    errors: list[str] = []

    spec = EXPECTED_GUEST_OUTCOMES.get(case_name)
    if spec is None:
        return False, [f"unknown diagnostic case: {case_name!r}"], summary

    if type(rc) is not int:
        errors.append(f"{case_name}: exit code must be integer, got {rc!r}")

    schema_errors, parsed = _validate_probe_report_schema(report)
    if schema_errors:
        errors.extend(f"{case_name}: {e}" for e in schema_errors)
        return False, errors, summary

    if summary["classification"] != spec["classification"]:
        errors.append(
            f"{case_name}: expected classification {spec['classification']!r}, got {summary['classification']!r}"
        )
    if rc != spec["exit_code"]:
        errors.append(f"{case_name}: expected exit_code {spec['exit_code']}, got {rc}")
    if parsed["loader_available"] is not spec["loader_available"]:
        errors.append(
            f"{case_name}: expected loader.available={spec['loader_available']}, got {parsed['loader_available']!r}"
        )
    if parsed["loader_status"] != spec["loader_status"]:
        errors.append(
            f"{case_name}: expected loader.status={spec['loader_status']!r}, got {parsed['loader_status']!r}"
        )
    if parsed["runtime_available"] is not spec["runtime_available"]:
        errors.append(
            f"{case_name}: expected runtime.available={spec['runtime_available']}, got {parsed['runtime_available']!r}"
        )
    if parsed["hmd_available"] is not spec["hmd_available"]:
        errors.append(
            f"{case_name}: expected hmd.available={spec['hmd_available']}, got {parsed['hmd_available']!r}"
        )

    if "enumerate_extensions_result" in spec:
        if parsed["enumerate_extensions_result"] != spec["enumerate_extensions_result"]:
            errors.append(
                f"{case_name}: expected enumerate_extensions_result={spec['enumerate_extensions_result']!r}, "
                f"got {parsed['enumerate_extensions_result']!r}"
            )
    elif "enumerate_extensions_result_in" in spec:
        if parsed["enumerate_extensions_result"] not in spec["enumerate_extensions_result_in"]:
            errors.append(
                f"{case_name}: expected enumerate_extensions_result in {spec['enumerate_extensions_result_in']!r}, "
                f"got {parsed['enumerate_extensions_result']!r}"
            )

    if parsed["create_instance_result"] != spec["create_instance_result"]:
        errors.append(
            f"{case_name}: expected create_instance_result={spec['create_instance_result']!r}, "
            f"got {parsed['create_instance_result']!r}"
        )

    if parsed["extension_count"] != spec["expected_extension_count"]:
        errors.append(
            f"{case_name}: expected extension_count={spec['expected_extension_count']}, "
            f"got {parsed['extension_count']!r}"
        )
    if parsed["extensions_truncated"] is not False:
        errors.append(f"{case_name}: extensions.truncated must be false")

    ext_map = parsed["ext_map"]
    for req_ext, req_ver in spec.get("required_extensions", {}).items():
        if ext_map.get(req_ext) != req_ver:
            errors.append(
                f"{case_name}: expected extension {req_ext} v{req_ver}, got {ext_map.get(req_ext)!r}"
            )

    for token in spec.get("expected_stderr_substrings", ()):
        if token not in stderr_text:
            errors.append(f"{case_name}: expected stderr substring {token!r} not observed")

    return len(errors) == 0, errors, summary


def _normalize_tar_path(raw_name: str) -> str:
    name = raw_name
    while name.startswith("./"):
        name = name[2:]
    if name.endswith("/"):
        name = name[:-1]
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        raise DiagError(f"Unsafe tar member path: {raw_name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise DiagError(f"Path traversal or empty segment in tar member: {raw_name!r}")
    return name


def _validate_symlink_target(member_path: str, target: str) -> str:
    if not target or "\x00" in target or "\\" in target:
        raise DiagError(f"Unsafe symlink target for {member_path!r}: {target!r}")
    if target.startswith("/"):
        expected = ALLOWED_EXACT_SYMLINKS.get(member_path)
        if expected != target:
            raise DiagError(f"Disallowed absolute symlink {member_path!r} -> {target!r}")
        return target
    resolved = member_path.split("/")[:-1]
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise DiagError(f"Symlink escapes rootfs: {member_path!r} -> {target!r}")
            resolved.pop()
        else:
            resolved.append(part)
    return target


def _parse_pkginfo_licenses(pkginfo_bytes: bytes) -> list[str]:
    licenses: list[str] = []
    for line in pkginfo_bytes.decode("utf-8", errors="replace").splitlines():
        if line.startswith("license = "):
            licenses.append(line.split(" = ", 1)[1].strip())
    return licenses


def _extract_allowlisted_from_pkg(
    pkg_path: Path,
    allow_files: set[str],
) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
    """Stream-decompress one verified .pkg.tar.zst and extract ONLY allowlisted paths + .PKGINFO."""
    if shutil.which("zstd") is None:
        raise DiagError("zstd binary is required to decompress .pkg.tar.zst archives")

    proc = subprocess.Popen(
        ["zstd", "-dc", "--", str(pkg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None

    extracted: dict[str, tuple[str, bytes | str]] = {}
    licenses: list[str] = []
    total_read = 0

    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                if member.name in (".", "./"):
                    continue
                rel = _normalize_tar_path(member.name)
                if rel == ".PKGINFO" and member.isfile():
                    if member.size > 1024 * 1024:
                        raise DiagError(f"{pkg_path.name}: oversized .PKGINFO")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    licenses = _parse_pkginfo_licenses(fobj.read())
                    continue
                if rel not in allow_files:
                    continue
                if member.issym():
                    target = _validate_symlink_target(rel, member.linkname)
                    extracted[rel] = ("symlink", target)
                elif member.isfile():
                    if member.size > MAX_EXTRACTED_FILE_BYTES:
                        raise DiagError(f"{pkg_path.name}: {rel} exceeds max file bytes ({member.size})")
                    total_read += member.size
                    if total_read > MAX_DECOMPRESSED_TAR_BYTES:
                        raise DiagError(f"{pkg_path.name}: exceeded max decompressed tar ceiling")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    data = fobj.read(MAX_EXTRACTED_FILE_BYTES + 1)
                    if len(data) > MAX_EXTRACTED_FILE_BYTES:
                        raise DiagError(f"{pkg_path.name}: {rel} read exceeded ceiling")
                    extracted[rel] = ("file", data)
                else:
                    raise DiagError(f"{pkg_path.name}: unexpected tar entry kind for {rel}")
    finally:
        proc.stdout.close()
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            raise DiagError(f"zstd failed on {pkg_path.name} (rc={rc}): {stderr_out.strip()}")

    missing = sorted(allow_files - set(extracted))
    if missing:
        raise DiagError(f"{pkg_path.name}: missing expected members: {', '.join(missing)}")
    return licenses, extracted


def _parse_packages_lock(lock_path: Path, expected_sha256: str) -> dict[str, str]:
    raw_bytes = _read_regular_file_bytes(
        lock_path, max_bytes=_MAX_LOCK_FILE_BYTES, nofollow=False, label=f"packages.lock ({lock_path})"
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
            packages_lock, pins["pin_references"]["overpressure_packages_lock"]["sha256"]
        )

    verified_packages: list[dict[str, Any]] = []
    all_extracted: dict[str, tuple[str, bytes | str]] = {}

    for pkg in pins["packages"]:
        pkg_path = inputs_dir / pkg["filename"]
        actual_size, actual_sha = _sha256_regular_file(
            pkg_path, max_bytes=_MAX_PKG_FILE_BYTES, nofollow=True, label=pkg["filename"]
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

        licenses, members = _extract_allowlisted_from_pkg(pkg_path, set(pkg["extract_files"]))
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
            raise DiagError(f"Expected regular file for digested member {rel}, got {kind}")
        actual_sha = _sha256_bytes(payload)
        if actual_sha != spec["sha256"]:
            raise DiagError(f"Member {rel}: SHA-256 mismatch (expected {spec['sha256']}, got {actual_sha})")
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


def _collect_host_qemu_emu_binds() -> tuple[str, list[str]]:
    qemu_path = shutil.which("qemu-aarch64")
    if not qemu_path:
        raise DiagError("qemu-aarch64 not found on host PATH")
    bwrap_path = shutil.which("bwrap")
    if not bwrap_path:
        raise DiagError("bwrap (bubblewrap) not found on host PATH")

    proc = subprocess.run(
        ["ldd", qemu_path],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise DiagError(f"ldd {qemu_path} failed: {proc.stderr.strip()}")

    binds: list[str] = ["--ro-bind", os.path.realpath(qemu_path), "/host-emu/qemu-aarch64"]
    seen_names: set[str] = set()
    ldso_in_bwrap: str | None = None

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or "linux-vdso" in line:
            continue
        src_path: str | None = None
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip()
            if rhs.startswith("/"):
                src_path = rhs.split()[0]
        elif line.startswith("/"):
            src_path = line.split()[0]
        if not src_path or not os.path.exists(src_path):
            continue
        base = os.path.basename(src_path)
        if base in seen_names:
            continue
        seen_names.add(base)
        binds.extend(["--ro-bind", os.path.realpath(src_path), f"/host-emu/lib/{base}"])
        if base == "ld-linux-x86-64.so.2":
            ldso_in_bwrap = f"/host-emu/lib/{base}"

    if ldso_in_bwrap is None:
        raise DiagError("Unable to locate x86_64 dynamic loader for qemu-aarch64 in ldd output")
    return ldso_in_bwrap, binds


def _write_rootfs_tree(
    rootfs: Path,
    extracted: dict[str, tuple[str, bytes | str]],
    probe_bin: Path,
) -> str:
    probe_bytes = _read_regular_file_bytes(
        probe_bin, max_bytes=MAX_EXTRACTED_FILE_BYTES, nofollow=True, label=str(probe_bin)
    )
    _parse_aarch64_elf_info(probe_bytes, str(probe_bin))
    probe_sha = _sha256_bytes(probe_bytes)

    (rootfs / "usr/bin").mkdir(parents=True, exist_ok=True)
    (rootfs / "usr/lib").mkdir(parents=True, exist_ok=True)
    (rootfs / "etc/openxr/1").mkdir(parents=True, exist_ok=True)
    (rootfs / "usr/share/openxr/1").mkdir(parents=True, exist_ok=True)

    for rel, (kind, payload) in extracted.items():
        dst = rootfs / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if kind == "symlink":
            assert isinstance(payload, str)
            dst.symlink_to(payload)
        else:
            assert isinstance(payload, bytes)
            dst.write_bytes(payload)
            os.chmod(dst, 0o755 if rel.endswith(".so") or ".so." in rel else 0o644)

    dst_probe = rootfs / "usr/bin/frico-xr-probe"
    dst_probe.write_bytes(probe_bytes)
    os.chmod(dst_probe, 0o755)
    return probe_sha


def _make_filtered_libdir(src_libdir: Path, dst_libdir: Path, exclude_prefixes: tuple[str, ...]) -> None:
    dst_libdir.mkdir(parents=True, exist_ok=True)
    for entry in src_libdir.iterdir():
        if any(entry.name.startswith(pref) for pref in exclude_prefixes):
            continue
        dst = dst_libdir / entry.name
        if entry.is_symlink():
            dst.symlink_to(os.readlink(entry))
        else:
            os.link(entry, dst)


def _run_in_isolated_bwrap(
    *,
    rootfs: Path,
    ldso_host: str,
    emu_binds: list[str],
    guest_argv: list[str],
    override_libdir: Path | None = None,
    extra_env: dict[str, str] | None = None,
    timeout_s: int = 30,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> subprocess.CompletedProcess[str]:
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
        str(rootfs / "usr"),
        "/usr",
        "--ro-bind",
        str(rootfs / "etc"),
        "/etc",
    ]
    if override_libdir is not None:
        cmd.extend(["--ro-bind", str(override_libdir), "/usr/lib"])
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
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "XDG_RUNTIME_DIR",
            "/run",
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
        ]
    )
    for k, v in (extra_env or {}).items():
        cmd.extend(["--setenv", k, v])

    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *guest_argv,
        ]
    )
    return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)


def _check_ldd_output(label: str, proc: subprocess.CompletedProcess[str], required_libs: tuple[str, ...]) -> list[str]:
    errors: list[str] = []
    if proc.returncode != 0:
        errors.append(f"{label}: ld-linux-aarch64.so.1 --list failed (rc={proc.returncode}): {proc.stderr.strip()}")
        return errors
    if "not found" in proc.stdout:
        errors.append(f"{label}: unresolved dynamic library in ldd output:\n{proc.stdout}")
    for lib in required_libs:
        if lib not in proc.stdout:
            errors.append(f"{label}: expected linked library {lib!r} not seen in ldd output")
    return errors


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
        _make_filtered_libdir(rootfs / "usr/lib", lib_no_loader, ("libopenxr_loader.so",))

        # 1-2. Dynamic linker resolution on real Holo Core loader & real pico4-monado client .so
        ldd_loader = _run_in_isolated_bwrap(
            rootfs=rootfs,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            guest_argv=["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libopenxr_loader.so.1"],
            timeout_s=timeout_s,
            qemu_cpu=qemu_cpu,
        )
        ldd_loader_errs = _check_ldd_output("ldd_loader", ldd_loader, REQUIRED_LOADER_LINKED_LIBS)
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
            guest_argv=["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libopenxr_monado.so"],
            timeout_s=timeout_s,
            qemu_cpu=qemu_cpu,
        )
        ldd_monado_errs = _check_ldd_output("ldd_monado", ldd_monado, REQUIRED_MONADO_LINKED_LIBS)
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

            ok, errs, summary = evaluate_probe_outcome(case_name, proc.returncode, parsed, proc.stderr)
            all_errors.extend(errs)
            if case_name == "monado_active_runtime" and isinstance(parsed, dict):
                enumerated_extensions = list(parsed.get("extensions", {}).get("all", []))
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
    assert pkg_names == ["glibc", "gcc-libs", "jsoncpp", "openxr", "vulkan-icd-loader", "pico4-monado"], (
        f"unexpected resolved packages: {pkg_names}"
    )
    by_name = {p["name"]: p for p in pins["packages"]}
    assert by_name["openxr"]["pin_source"] == "vm/manifests/holo_core_aarch64_preview.json"
    assert by_name["pico4-monado"]["pin_source"] == "target/src/frico_target/catalog.py"
    assert by_name["vulkan-icd-loader"]["sha256"] == (
        "87e4d267ebaa60d73ad2dc03f22b5d2bde21efaeee1265c72e16a72b6e9019ce"
    )
    assert "usr/lib/libopenxr_monado.so" in pins["expected_member_digests"]
    assert "usr/lib/libvulkan.so.1.4.328" in pins["expected_member_digests"]

    contract = guest_contract(repo_root)
    assert contract["scope_boundaries"]["simulated_success_counted"] is False
    assert contract["scope_boundaries"]["steamvr_executed"] is False
    assert any(f["guest_path"] == "/usr/lib/libopenxr_monado.so" for f in contract["required_guest_files"])
    assert any(f["guest_path"] == "/usr/lib/libvulkan.so.1.4.328" for f in contract["required_guest_files"])

    # Classification & evaluator unit checks (positive + negative + anti-simulation check)
    synth_exts = [{"name": k, "version": v} for k, v in REQUIRED_MONADO_EXTENSIONS.items()]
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
        "extensions": {"total_count": EXPECTED_MONADO_EXTENSION_COUNT, "truncated": False, "all": synth_exts},
    }
    monado_stderr = (
        "ERROR [ipc_client_socket_connect] Failed to connect to socket /run/monado_comp_ipc\n"
        "It is called \"monado-service\"\n"
    )
    ok, errs, summary = evaluate_probe_outcome(
        "monado_active_runtime",
        1,
        real_like_no_service,
        monado_stderr,
    )
    assert ok and not errs and summary["classification"] == "negotiated_service_unavailable", errs

    # Require exact XR_ERROR_RUNTIME_FAILURE on absent-service case (reject other errors!)
    wrong_err_no_service = json.loads(json.dumps(real_like_no_service))
    wrong_err_no_service["runtime"]["create_instance_result"] = "XR_ERROR_INSTANCE_LOST"
    ok_we, errs_we, _ = evaluate_probe_outcome("monado_active_runtime", 1, wrong_err_no_service, monado_stderr)
    assert not ok_we and errs_we, "must require exact XR_ERROR_RUNTIME_FAILURE on monado_active_runtime"

    # Reject fake/simulated runtime.available=True in no-hardware diagnostic
    fake_live = {
        "loader": {"available": True, "status": "ok"},
        "runtime": {
            "available": True,
            "enumerate_extensions_result": "XR_SUCCESS",
            "create_instance_result": "XR_SUCCESS",
        },
        "hmd": {"available": True},
        "extensions": {"total_count": EXPECTED_MONADO_EXTENSION_COUNT, "truncated": False, "all": synth_exts},
    }
    ok_fake, errs_fake, _ = evaluate_probe_outcome("monado_active_runtime", 0, fake_live, "")
    assert not ok_fake and errs_fake, "no-hardware Monado check must reject simulated live HMD/runtime"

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
    assert ok_vk and not errs_vk and s_vk["classification"] == "runtime_load_failed_missing_dependency", errs_vk

    ok_mm, errs_mm, s_mm = evaluate_probe_outcome(
        "missing_manifest", 1, missing_dep_rep, "failed to open /etc/openxr/1/does_not_exist.json"
    )
    assert ok_mm and not errs_mm and s_mm["classification"] == "runtime_unavailable_or_missing_manifest", errs_mm

    missing_loader_rep = {
        "loader": {"available": False, "status": "open_failed"},
        "runtime": {"available": False, "enumerate_extensions_result": None, "create_instance_result": None},
        "hmd": {"available": False},
        "extensions": {"total_count": 0, "truncated": False, "all": []},
    }
    ok_ml, errs_ml, s_ml = evaluate_probe_outcome("missing_loader", 1, missing_loader_rep, "")
    assert ok_ml and not errs_ml and s_ml["classification"] == "loader_missing", errs_ml

    # Strict negative regressions: missing fields, contradictions, wrong types, array/count mismatches
    strict_reject_cases = [
        # Exact reproduced cases: missing runtime evidence & contradictory HMD on missing_loader
        ("missing_manifest", 1, {"loader": {"available": True}}, ""),
        ("missing_loader", 1, {"loader": {"available": False, "status": "open_failed"}, "hmd": {"available": True}}, ""),
        # Contradictory HMD/runtime on otherwise full missing_loader report
        (
            "missing_loader",
            1,
            {
                "loader": {"available": False, "status": "open_failed"},
                "runtime": {"available": False, "enumerate_extensions_result": None, "create_instance_result": None},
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
        assert not ok_bad and errs_bad, f"evaluate_probe_outcome must reject malformed/contradictory {cname}: {crep}"

    # Path traversal & symlink safety checks
    for bad_path in ("../etc/passwd", "/etc/passwd", "usr/../../escape", "a\\b"):
        try:
            _normalize_tar_path(bad_path)
        except DiagError:
            pass
        else:
            raise AssertionError(f"must reject unsafe tar path {bad_path!r}")

    assert _validate_symlink_target("etc/openxr/1/active_runtime.json", "/usr/share/openxr/1/openxr_monado.json")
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
            raise AssertionError("verify_inputs_dir must fail on missing pinned archives")

        # FIFO named pipes must fail immediately without blocking/hanging
        fifo_lock = td_path / "fifo_packages.lock"
        os.mkfifo(fifo_lock)
        try:
            _parse_packages_lock(fifo_lock, "0" * 64)
        except DiagError:
            pass
        else:
            raise AssertionError("_parse_packages_lock must reject FIFO without blocking")

        fifo_pkg = td_path / by_name["glibc"]["filename"]
        os.mkfifo(fifo_pkg)
        try:
            verify_inputs_dir(td_path, repo_root=repo_root)
        except DiagError:
            pass
        else:
            raise AssertionError("verify_inputs_dir must reject FIFO package without blocking")
        fifo_pkg.unlink()

        fifo_probe = td_path / "fifo_probe"
        os.mkfifo(fifo_probe)
        try:
            _read_regular_file_bytes(fifo_probe, max_bytes=1024, nofollow=True, label="probe_bin")
        except DiagError:
            pass
        else:
            raise AssertionError("_read_regular_file_bytes must reject FIFO probe_bin without blocking")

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
            raise AssertionError("verify_inputs_dir must reject mismatched packages.lock digest")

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

    sub.add_parser("pins", help="Print resolved minimal 6-package client-ABI pins (JSON)")
    sub.add_parser("guest-contract", help="Print minimal guest files/commands/expectations for vm/ reuse (JSON)")
    sub.add_parser("self-test", help="Run offline unit self-tests (no network or downloads)")

    p_ver = sub.add_parser("verify-inputs", help="Verify pinned .pkg.tar.zst archives and member digests")
    p_ver.add_argument("--inputs-dir", type=Path, required=True, help="Directory holding pinned .pkg.tar.zst files")
    p_ver.add_argument("--packages-lock", type=Path, help="Optional pinned overpressure packages.lock to cross-check")

    p_run = sub.add_parser("run", help="Run isolated network-free bwrap + qemu-aarch64 real OpenXR ABI diagnostic")
    p_run.add_argument("--inputs-dir", type=Path, required=True, help="Directory holding pinned .pkg.tar.zst files")
    p_run.add_argument("--probe-bin", type=Path, required=True, help="Cross-compiled ARM64 frico-xr-probe binary")
    p_run.add_argument("--packages-lock", type=Path, help="Optional pinned overpressure packages.lock to cross-check")
    p_run.add_argument("--work-dir", type=Path, help="Optional parent scratch dir (defaults to TMPDIR)")
    p_run.add_argument("--timeout", type=int, default=30, help="Per-invocation timeout in seconds (default: 30)")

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
            rep, _ = verify_inputs_dir(args.inputs_dir, packages_lock=args.packages_lock)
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
