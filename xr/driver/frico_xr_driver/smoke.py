# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline isolated ARM64 dlopen(RTLD_NOW), HmdDriverFactory, and Monado/Basalt linkage verifier.

Reuses read-only SHA-256, ELF64 AArch64, and allowlisted `.pkg.tar.zst` extraction
helpers from sibling ``vm/frico_vm/`` without modifying ``vm/`` or duplicating an
installer/package manager.

Offline at runtime: callers supply verified local package archives matching the
pinned SHA-256 manifests. Executes target ARM64 code strictly inside a private
``bwrap --unshare-all --clearenv`` namespace where ``/usr`` contains ONLY the
verified ARM64 sysroot and host ``qemu-aarch64`` + its x86_64 host libraries are
isolated under read-only ``/_emu/`` (zero host ``/usr``, ``/home``, ``/mnt``,
hardware devices, network, SteamVR, driver ``Init()``, daemon launch, or live
tracking/camera calls).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
from typing import Any

DRIVER_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = DRIVER_DIR.parent.parent
SIBLING_VM_DIR = REPO_ROOT / "vm"

DEFAULT_MANIFEST_PATH = DRIVER_DIR / "manifests" / "pico4_driver_monado_closure.json"
DEFAULT_SERVICE_BASALT_DELTA_PATH = DRIVER_DIR / "manifests" / "pico4_monado_basalt_delta.json"
DEFAULT_SMOKE_SRC_PATH = DRIVER_DIR / "src" / "frico_driver_smoke.cpp"
DEFAULT_OPENVR_INCLUDE_DIR = Path("/usr/include/openvr")
DEFAULT_GLIBC_TARGET = "aarch64-linux-gnu.2.34"
DEFAULT_QEMU_CPU = "cortex-a76"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SPDX_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)

ALLOWED_FOSS_SPDX_TOKENS: frozenset[str] = frozenset(
    {
        "0bsd",
        "apache-2.0",
        "beerware",
        "bsd-2-clause",
        "bsd-3-clause",
        "bsl-1.0",
        "cc0-1.0",
        "gfdl-1.3-or-later",
        "gpl-2.0-only",
        "gpl-2.0-or-later",
        "gpl-2.0-or-later with linux-syscall-note",
        "gpl-3.0-with-gcc-exception",
        "ijg",
        "isc",
        "lgpl-2.1-or-later",
        "libpng-2.0",
        "libtiff",
        "licenseref-public-domain",
        "mit",
        "mit-open-group",
        "x11",
        "zlib",
    }
)

DISALLOWED_PKG_PREFIXES: tuple[str, ...] = (
    "steam",
    "deckard-steamvr",
    "jupiter-",
    "steamos-firmware",
    "linux-firmware",
    "holo-firmware",
    "qcom-firmware",
)

DISALLOWED_LICENSE_TOKENS: tuple[str, ...] = (
    "custom",
    "proprietary",
    "eula",
    "valve",
    "steam",
    "nonfree",
    "non-free",
    "unfree",
    "unknown",
)

_FORBIDDEN_WORK_DIRS: frozenset[Path] = frozenset(
    {
        Path("/"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
    }
)


class DriverSmokeError(RuntimeError):
    """Raised on manifest, hash, license, staging, sandbox, linkage, or ABI smoke failures."""


def _import_vm_helpers() -> tuple[Any, Any]:
    """Import read-only archive extraction & ELF/SHA helpers from sibling ``vm/``."""
    try:
        from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
        from frico_vm import manifest as vm_manifest  # type: ignore[import-not-found]

        return vm_manifest, vm_initramfs
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
        from frico_vm import manifest as vm_manifest  # type: ignore[import-not-found]

        return vm_manifest, vm_initramfs


@dataclass(frozen=True)
class DriverPackageSpec:
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    license: tuple[str, ...]
    verified_spdx_license: str
    packager: str
    size: int
    sha256: str
    overpressure_lock_match: bool
    already_pinned_in: tuple[str, ...]
    extract_files: tuple[str, ...]
    additional_extract_files_over_siblings: tuple[str, ...]


@dataclass(frozen=True)
class DriverMemberSpec:
    path: str
    sha256: str
    elf_build_id: str | None
    size: int
    require_aarch64_elf: bool


@dataclass(frozen=True)
class DriverClosureManifest:
    schema_version: int
    name: str
    description: str
    scope_boundaries: dict[str, Any]
    primary_sources: dict[str, Any]
    driver_target: dict[str, Any]
    packages: tuple[DriverPackageSpec, ...]
    expected_member_digests: dict[str, DriverMemberSpec]
    expected_smoke_facts: dict[str, Any]
    source_path: Path | None = None


@dataclass(frozen=True)
class ServiceBasaltDeltaManifest:
    schema_version: int
    name: str
    description: str
    scope_boundaries: dict[str, Any]
    base_manifest_ref: str
    reused_sibling_pin_refs: tuple[str, ...]
    extra_extract_from_base: dict[str, tuple[str, ...]]
    packages: tuple[DriverPackageSpec, ...]
    expected_member_digests: dict[str, DriverMemberSpec]
    expected_linkage_facts: dict[str, Any]
    source_path: Path | None = None


def _validate_sha256(val: Any, label: str) -> str:
    if not isinstance(val, str) or not HEX64_RE.match(val):
        raise DriverSmokeError(f"{label} must be a 64-char lowercase hex SHA-256 digest")
    return val


def _validate_safe_relpath(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val:
        raise DriverSmokeError(f"{label} must be a non-empty relative path")
    if "\x00" in val or val.startswith("/") or "\\" in val:
        raise DriverSmokeError(f"{label} contains unsafe path characters: {val!r}")
    if any(seg in ("", ".", "..") for seg in val.split("/")):
        raise DriverSmokeError(f"{label} contains unsafe path segment: {val!r}")
    return val


def validate_foss_package_policy(name: str, verified_spdx_license: str) -> None:
    """Enforce strictly open FOSS package allowlist; reject proprietary/Valve/EULA tokens."""
    low_name = name.lower()
    for prefix in DISALLOWED_PKG_PREFIXES:
        if low_name == prefix or low_name.startswith(prefix):
            raise DriverSmokeError(f"Disallowed proprietary/firmware package name: {name!r}")

    if not isinstance(verified_spdx_license, str) or not verified_spdx_license.strip():
        raise DriverSmokeError(f"Package {name!r} missing verified_spdx_license")

    low_expr = verified_spdx_license.strip().lower()
    for bad in DISALLOWED_LICENSE_TOKENS:
        if bad in low_expr:
            raise DriverSmokeError(
                f"Package {name!r} has disallowed license token {bad!r} in {verified_spdx_license!r}"
            )

    tokens = [tok.strip(" ()") for tok in SPDX_SPLIT_RE.split(low_expr) if tok.strip(" ()")]
    if not tokens:
        raise DriverSmokeError(f"Package {name!r} has empty verified_spdx_license expression")
    unknown = [tok for tok in tokens if tok not in ALLOWED_FOSS_SPDX_TOKENS]
    if unknown:
        raise DriverSmokeError(
            f"Package {name!r} contains unapproved license token(s): {unknown!r} "
            f"(from {verified_spdx_license!r})"
        )


def _parse_package_specs(raw_pkgs: Any) -> tuple[DriverPackageSpec, ...]:
    if not isinstance(raw_pkgs, list) or not raw_pkgs:
        raise DriverSmokeError("Manifest must declare a non-empty packages list")

    pkgs: list[DriverPackageSpec] = []
    seen_names: set[str] = set()
    for idx, p in enumerate(raw_pkgs):
        if not isinstance(p, dict):
            raise DriverSmokeError(f"packages[{idx}] must be an object")
        name = str(p.get("name", "")).strip()
        if not name or name in seen_names:
            raise DriverSmokeError(f"Invalid or duplicate package name at packages[{idx}]: {name!r}")
        seen_names.add(name)

        verified_spdx = str(p.get("verified_spdx_license", "")).strip()
        validate_foss_package_policy(name, verified_spdx)

        arch = str(p.get("arch", ""))
        if arch not in ("aarch64", "any"):
            raise DriverSmokeError(f"Package {name!r} has unsupported arch {arch!r}")

        filename = str(p.get("filename", ""))
        if not filename or "/" in filename or "\\" in filename or ".." in filename:
            raise DriverSmokeError(f"Package {name!r} has unsafe filename {filename!r}")

        size = p.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise DriverSmokeError(f"Package {name!r} has invalid size {size!r}")

        sha = _validate_sha256(p.get("sha256"), f"packages[{name}].sha256")

        ext_raw = p.get("extract_files")
        if not isinstance(ext_raw, list) or not ext_raw:
            raise DriverSmokeError(f"Package {name!r} must have non-empty extract_files")
        extract_files = tuple(
            _validate_safe_relpath(item, f"packages[{name}].extract_files[{i}]")
            for i, item in enumerate(ext_raw)
        )
        add_raw = p.get("additional_extract_files_over_siblings", [])
        if not isinstance(add_raw, list):
            raise DriverSmokeError(
                f"Package {name!r} additional_extract_files_over_siblings must be a list"
            )
        add_files = tuple(
            _validate_safe_relpath(item, f"packages[{name}].additional_extract_files[{i}]")
            for i, item in enumerate(add_raw)
        )

        lic_raw = p.get("license", [])
        if not isinstance(lic_raw, list) or not all(isinstance(x, str) for x in lic_raw):
            raise DriverSmokeError(f"Package {name!r} license must be a list of strings")

        pinned_raw = p.get("already_pinned_in", [])
        if not isinstance(pinned_raw, list) or not all(isinstance(x, str) for x in pinned_raw):
            raise DriverSmokeError(f"Package {name!r} already_pinned_in must be a list of strings")

        pkgs.append(
            DriverPackageSpec(
                name=name,
                repo=str(p.get("repo", "")),
                version=str(p.get("version", "")),
                arch=arch,
                filename=filename,
                url=str(p.get("url", "")),
                license=tuple(lic_raw),
                verified_spdx_license=verified_spdx,
                packager=str(p.get("packager", "")),
                size=size,
                sha256=sha,
                overpressure_lock_match=bool(p.get("overpressure_lock_match", False)),
                already_pinned_in=tuple(pinned_raw),
                extract_files=extract_files,
                additional_extract_files_over_siblings=add_files,
            )
        )
    return tuple(pkgs)


def _parse_member_digests(raw_digests: Any) -> dict[str, DriverMemberSpec]:
    if not isinstance(raw_digests, dict):
        raise DriverSmokeError("expected_member_digests must be an object")
    members: dict[str, DriverMemberSpec] = {}
    for rel, spec in raw_digests.items():
        safe_rel = _validate_safe_relpath(rel, f"expected_member_digests[{rel!r}]")
        if not isinstance(spec, dict):
            raise DriverSmokeError(f"expected_member_digests[{rel!r}] must be an object")
        m_sha = _validate_sha256(spec.get("sha256"), f"expected_member_digests[{rel!r}].sha256")
        m_size = spec.get("size", 0)
        if isinstance(m_size, bool) or not isinstance(m_size, int) or m_size < 0:
            raise DriverSmokeError(f"expected_member_digests[{rel!r}].size invalid")
        bid = spec.get("elf_build_id")
        if bid is not None and not isinstance(bid, str):
            raise DriverSmokeError(f"expected_member_digests[{rel!r}].elf_build_id invalid")
        members[safe_rel] = DriverMemberSpec(
            path=safe_rel,
            sha256=m_sha,
            elf_build_id=bid,
            size=m_size,
            require_aarch64_elf=bool(spec.get("require_aarch64_elf", True)),
        )
    return members


def load_manifest(path: Path = DEFAULT_MANIFEST_PATH) -> DriverClosureManifest:
    """Load and strictly validate a pinned driver_monado closure manifest."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DriverSmokeError(f"Cannot load manifest {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise DriverSmokeError(f"Manifest root must be a JSON object: {path}")
    if raw.get("schema_version") != 1:
        raise DriverSmokeError(f"Unsupported schema_version: {raw.get('schema_version')!r}")

    pkgs = _parse_package_specs(raw.get("packages"))
    members = _parse_member_digests(raw.get("expected_member_digests", {}))

    driver_target = raw.get("driver_target")
    if not isinstance(driver_target, dict) or not isinstance(driver_target.get("path"), str):
        raise DriverSmokeError("Manifest missing driver_target.path")

    expected_facts = raw.get("expected_smoke_facts")
    if not isinstance(expected_facts, dict):
        raise DriverSmokeError("Manifest missing expected_smoke_facts")

    return DriverClosureManifest(
        schema_version=1,
        name=str(raw.get("name", "")),
        description=str(raw.get("description", "")),
        scope_boundaries=dict(raw.get("scope_boundaries", {})),
        primary_sources=dict(raw.get("primary_sources", {})),
        driver_target=dict(driver_target),
        packages=pkgs,
        expected_member_digests=members,
        expected_smoke_facts=dict(expected_facts),
        source_path=path.resolve(),
    )


def load_service_basalt_delta(
    path: Path = DEFAULT_SERVICE_BASALT_DELTA_PATH,
) -> ServiceBasaltDeltaManifest:
    """Load and strictly validate the Monado service + Basalt linkage delta manifest."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DriverSmokeError(f"Cannot load delta manifest {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise DriverSmokeError(f"Delta manifest root must be a JSON object: {path}")
    if raw.get("schema_version") != 1:
        raise DriverSmokeError(f"Unsupported schema_version: {raw.get('schema_version')!r}")

    pkgs = _parse_package_specs(raw.get("packages"))
    members = _parse_member_digests(raw.get("expected_member_digests", {}))

    raw_extra = raw.get("extra_extract_from_base", {})
    if not isinstance(raw_extra, dict):
        raise DriverSmokeError("extra_extract_from_base must be an object")
    extra_from_base: dict[str, tuple[str, ...]] = {}
    for base_name, files in raw_extra.items():
        if not isinstance(base_name, str) or not base_name.strip():
            raise DriverSmokeError("Invalid package name in extra_extract_from_base")
        if not isinstance(files, list) or not files:
            raise DriverSmokeError(f"extra_extract_from_base[{base_name!r}] must be non-empty list")
        extra_from_base[base_name] = tuple(
            _validate_safe_relpath(f, f"extra_extract_from_base[{base_name!r}][{i}]")
            for i, f in enumerate(files)
        )

    linkage_facts = raw.get("expected_linkage_facts")
    if not isinstance(linkage_facts, dict):
        raise DriverSmokeError("Delta manifest missing expected_linkage_facts")

    return ServiceBasaltDeltaManifest(
        schema_version=1,
        name=str(raw.get("name", "")),
        description=str(raw.get("description", "")),
        scope_boundaries=dict(raw.get("scope_boundaries", {})),
        base_manifest_ref=str(raw.get("base_manifest_ref", "")),
        reused_sibling_pin_refs=tuple(str(x) for x in raw.get("reused_sibling_pin_refs", [])),
        extra_extract_from_base=extra_from_base,
        packages=pkgs,
        expected_member_digests=members,
        expected_linkage_facts=dict(linkage_facts),
        source_path=path.resolve(),
    )


def compose_service_basalt_manifest(
    base_manifest: DriverClosureManifest,
    delta: ServiceBasaltDeltaManifest,
) -> DriverClosureManifest:
    """Compose the 31-package driver manifest with the 8-package service+Basalt delta."""
    base_by_name = {p.name: p for p in base_manifest.packages}
    unknown_base = sorted(set(delta.extra_extract_from_base) - set(base_by_name))
    if unknown_base:
        raise DriverSmokeError(
            f"extra_extract_from_base references unknown base package(s): {', '.join(unknown_base)}"
        )

    merged_pkgs: list[DriverPackageSpec] = []
    for p in base_manifest.packages:
        extra = delta.extra_extract_from_base.get(p.name, ())
        if extra:
            combined_files = list(p.extract_files)
            for item in extra:
                if item not in combined_files:
                    combined_files.append(item)
            merged_pkgs.append(
                DriverPackageSpec(
                    name=p.name,
                    repo=p.repo,
                    version=p.version,
                    arch=p.arch,
                    filename=p.filename,
                    url=p.url,
                    license=p.license,
                    verified_spdx_license=p.verified_spdx_license,
                    packager=p.packager,
                    size=p.size,
                    sha256=p.sha256,
                    overpressure_lock_match=p.overpressure_lock_match,
                    already_pinned_in=p.already_pinned_in,
                    extract_files=tuple(combined_files),
                    additional_extract_files_over_siblings=p.additional_extract_files_over_siblings,
                )
            )
        else:
            merged_pkgs.append(p)

    for dp in delta.packages:
        if dp.name in base_by_name:
            raise DriverSmokeError(f"Delta package {dp.name!r} duplicates base manifest package")
        merged_pkgs.append(dp)

    merged_digests = dict(base_manifest.expected_member_digests)
    for rel, spec in delta.expected_member_digests.items():
        if rel in merged_digests:
            raise DriverSmokeError(f"Delta member digest collides with base manifest: {rel}")
        merged_digests[rel] = spec

    return DriverClosureManifest(
        schema_version=1,
        name=f"{base_manifest.name}+{delta.name}",
        description=delta.description,
        scope_boundaries={**base_manifest.scope_boundaries, **delta.scope_boundaries},
        primary_sources=dict(base_manifest.primary_sources),
        driver_target=dict(base_manifest.driver_target),
        packages=tuple(merged_pkgs),
        expected_member_digests=merged_digests,
        expected_smoke_facts=dict(base_manifest.expected_smoke_facts),
        source_path=delta.source_path,
    )


def compute_integration_delta(manifest: DriverClosureManifest) -> dict[str, Any]:
    """Summarize the minimal additional packages and extra members over sibling manifests."""
    reused: list[dict[str, Any]] = []
    additional: list[dict[str, Any]] = []
    total_bytes = 0
    additional_bytes = 0

    for pkg in manifest.packages:
        total_bytes += pkg.size
        if pkg.already_pinned_in:
            reused.append(
                {
                    "name": pkg.name,
                    "version": pkg.version,
                    "filename": pkg.filename,
                    "sha256": pkg.sha256,
                    "already_pinned_in": list(pkg.already_pinned_in),
                    "additional_extract_files": list(pkg.additional_extract_files_over_siblings),
                }
            )
        else:
            additional_bytes += pkg.size
            additional.append(
                {
                    "name": pkg.name,
                    "repo": pkg.repo,
                    "version": pkg.version,
                    "filename": pkg.filename,
                    "url": pkg.url,
                    "size": pkg.size,
                    "sha256": pkg.sha256,
                    "verified_spdx_license": pkg.verified_spdx_license,
                    "overpressure_lock_match": pkg.overpressure_lock_match,
                    "extract_files": list(pkg.extract_files),
                }
            )

    return {
        "manifest_name": manifest.name,
        "total_packages": len(manifest.packages),
        "total_compressed_bytes": total_bytes,
        "reused_sibling_packages_count": len(reused),
        "reused_sibling_packages": reused,
        "additional_packages_count": len(additional),
        "additional_compressed_bytes": additional_bytes,
        "additional_packages": additional,
        "total_verified_elf_members": len(manifest.expected_member_digests),
    }


def compute_service_basalt_delta(
    base_manifest: DriverClosureManifest,
    delta: ServiceBasaltDeltaManifest,
) -> dict[str, Any]:
    """Summarize the exact delta needed for monado-service + pico4-basalt over the 31 driver pkgs."""
    base_bytes = sum(p.size for p in base_manifest.packages)
    reused_delta = [p for p in delta.packages if p.already_pinned_in]
    new_delta = [p for p in delta.packages if not p.already_pinned_in]
    delta_bytes = sum(p.size for p in delta.packages)
    new_bytes = sum(p.size for p in new_delta)

    return {
        "delta_name": delta.name,
        "base_driver_packages_count": len(base_manifest.packages),
        "base_driver_compressed_bytes": base_bytes,
        "delta_packages_count": len(delta.packages),
        "delta_compressed_bytes": delta_bytes,
        "reused_sibling_delta_packages": [
            {
                "name": p.name,
                "version": p.version,
                "filename": p.filename,
                "size": p.size,
                "sha256": p.sha256,
                "already_pinned_in": list(p.already_pinned_in),
                "extract_files": list(p.extract_files),
            }
            for p in reused_delta
        ],
        "new_packages_count": len(new_delta),
        "new_packages_compressed_bytes": new_bytes,
        "new_packages": [
            {
                "name": p.name,
                "repo": p.repo,
                "version": p.version,
                "filename": p.filename,
                "url": p.url,
                "size": p.size,
                "sha256": p.sha256,
                "verified_spdx_license": p.verified_spdx_license,
                "overpressure_lock_match": p.overpressure_lock_match,
                "extract_files": list(p.extract_files),
            }
            for p in new_delta
        ],
        "extra_extract_from_base": {k: list(v) for k, v in delta.extra_extract_from_base.items()},
        "combined_packages_count": len(base_manifest.packages) + len(delta.packages),
        "combined_compressed_bytes": base_bytes + delta_bytes,
        "delta_verified_elf_members": len(delta.expected_member_digests),
    }


def _validate_fresh_output_dir(out_dir: Path, protected_paths: list[Path], label: str = "work_dir") -> Path:
    """Enforce a private, fresh, dedicated empty non-symlink output directory."""
    raw_joined = out_dir if out_dir.is_absolute() else (Path(os.getcwd()) / out_dir)
    cur = Path(raw_joined.anchor)
    for part in raw_joined.parts[1:]:
        if part == ".":
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise DriverSmokeError(
                f"{label} must not be or traverse a symlink alias: {cur} (from {out_dir})"
            )

    raw_abs = Path(os.path.abspath(os.fspath(raw_joined)))
    for ancestor in (raw_abs, *raw_abs.parents):
        if ancestor.is_symlink():
            raise DriverSmokeError(
                f"{label} must not be or traverse a symlink alias: {ancestor} (from {out_dir})"
            )

    resolved_out = raw_abs.resolve(strict=False)
    if resolved_out in _FORBIDDEN_WORK_DIRS or resolved_out == Path.home().resolve():
        raise DriverSmokeError(
            f"Refusing broad system/home directory as {label}: {resolved_out}"
        )

    if raw_abs.exists():
        if not raw_abs.is_dir():
            raise DriverSmokeError(f"{label} exists and is not a directory: {raw_abs}")
        if any(raw_abs.iterdir()):
            raise DriverSmokeError(
                f"{label} must be empty or non-existent to avoid reusing stale state: {raw_abs}"
            )

    for prot in protected_paths:
        resolved_prot = prot.resolve()
        if (
            resolved_out == resolved_prot
            or resolved_out.is_relative_to(resolved_prot)
            or resolved_prot.is_relative_to(resolved_out)
        ):
            raise DriverSmokeError(
                f"{label} ({resolved_out}) must not equal, lie inside, or contain {resolved_prot}"
            )

    return resolved_out


def _validate_work_dir(work_dir: Path, protected_paths: list[Path]) -> Path:
    return _validate_fresh_output_dir(work_dir, protected_paths, label="work_dir")


def verify_package_inputs(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> dict[str, Any]:
    """Verify every required local package archive matches manifest size and SHA-256."""
    vm_manifest, _ = _import_vm_helpers()
    resolved_dir = pkg_dir.resolve()
    if not resolved_dir.is_dir():
        raise DriverSmokeError(f"Package directory does not exist: {pkg_dir}")

    verified: list[dict[str, Any]] = []
    errors: list[str] = []

    for pkg in manifest.packages:
        candidate = resolved_dir / pkg.filename
        if candidate.is_symlink() or not candidate.is_file():
            errors.append(f"Missing or non-regular package archive: {pkg.filename}")
            continue
        actual_size, actual_sha = vm_manifest.sha256_file(candidate)
        if actual_size != pkg.size:
            errors.append(
                f"Size mismatch for {pkg.filename}: expected {pkg.size} B, got {actual_size} B"
            )
            continue
        if actual_sha != pkg.sha256:
            errors.append(
                f"SHA-256 mismatch for {pkg.filename}: expected {pkg.sha256}, got {actual_sha}"
            )
            continue
        verified.append(
            {
                "name": pkg.name,
                "filename": pkg.filename,
                "path": str(candidate),
                "size": actual_size,
                "sha256": actual_sha,
            }
        )

    return {
        "manifest_name": manifest.name,
        "pkg_dir": str(resolved_dir),
        "passed": len(errors) == 0,
        "verified_count": len(verified),
        "expected_count": len(manifest.packages),
        "verified_packages": verified,
        "errors": errors,
    }


def _extract_elf_build_id_bytes(data: bytes) -> str | None:
    """Parse ELF64 little-endian PT_NOTE / SHT_NOTE directly in memory for NT_GNU_BUILD_ID."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)

    def _scan_note_blob(blob: bytes) -> str | None:
        pos = 0
        n = len(blob)
        while pos + 12 <= n:
            namesz, descsz, ntype = struct.unpack_from("<III", blob, pos)
            pos += 12
            name_aligned = (namesz + 3) & ~3
            desc_aligned = (descsz + 3) & ~3
            if pos + name_aligned + desc_aligned > n:
                break
            name = blob[pos : pos + namesz]
            desc = blob[pos + name_aligned : pos + name_aligned + descsz]
            if ntype == 3 and name == b"GNU\x00" and descsz > 0:
                return desc.hex()
            pos += name_aligned + desc_aligned
        return None

    # Scan PT_NOTE (type 4) program headers first
    if e_phoff and e_phentsize >= 56 and e_phnum:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            p_type, _p_flags, p_offset, _v, _p, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
            if p_type == 4 and p_offset + p_filesz <= len(data):
                found = _scan_note_blob(data[p_offset : p_offset + p_filesz])
                if found:
                    return found

    # Fallback: scan SHT_NOTE (type 7) section headers
    if e_shoff and e_shentsize >= 64 and e_shnum:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            _name, sh_type, _flags, _addr, sh_offset, sh_size = struct.unpack_from(
                "<IIQQQQ", data, off
            )
            if sh_type == 7 and sh_offset + sh_size <= len(data):
                found = _scan_note_blob(data[sh_offset : sh_offset + sh_size])
                if found:
                    return found
    return None


def _collect_verified_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> tuple[list[Any], dict[str, dict[str, Any]]]:
    """Single unified verifier + allowlisted extractor returning ``(CpioEntry[], verified_members)``.

    Verifies every archive's SHA-256 and byte size, extracts only allowlisted files/symlinks
    via ``vm/frico_vm/initramfs.py``, rejects path collisions and file/symlink-vs-directory
    ancestor conflicts before touching disk, and checks every expected member's SHA-256,
    exact size, ELF64 AArch64 header, and GNU Build ID in memory.
    """
    vm_manifest, vm_initramfs = _import_vm_helpers()

    check = verify_package_inputs(manifest, pkg_dir)
    if not check["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - " + "\n  - ".join(check["errors"])
        )

    resolved_pkg_dir = pkg_dir.resolve()
    collected: list[Any] = []
    seen_paths: dict[str, int] = {}
    required_parent_dirs: set[str] = set()
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg in manifest.packages:
        pkg_path = resolved_pkg_dir / pkg.filename
        entries = vm_initramfs.extract_allowlisted_entries(pkg_path, pkg.extract_files)
        for entry in entries:
            norm = _validate_safe_relpath(entry.path, f"extracted entry from {pkg.filename}")
            if norm in seen_paths:
                raise DriverSmokeError(f"Duplicate staged path collision: {norm}")
            seen_paths[norm] = entry.mode

            parts = norm.split("/")
            for depth in range(1, len(parts)):
                required_parent_dirs.add("/".join(parts[:depth]))

            if stat.S_ISLNK(entry.mode):
                target = entry.data.decode("utf-8")
                vm_initramfs._validate_symlink_target(norm, target)
            elif stat.S_ISREG(entry.mode):
                expected_spec = manifest.expected_member_digests.get(norm)
                if expected_spec is not None:
                    actual_sha = hashlib.sha256(entry.data).hexdigest()
                    if actual_sha != expected_spec.sha256:
                        raise DriverSmokeError(
                            f"Member SHA-256 mismatch for {norm}: "
                            f"expected {expected_spec.sha256}, got {actual_sha}"
                        )
                    if expected_spec.size and len(entry.data) != expected_spec.size:
                        raise DriverSmokeError(
                            f"Member size mismatch for {norm}: "
                            f"expected {expected_spec.size}, got {len(entry.data)}"
                        )
                    if expected_spec.require_aarch64_elf:
                        vm_manifest.validate_aarch64_elf_bytes(entry.data, norm)
                    actual_bid = _extract_elf_build_id_bytes(entry.data)
                    if expected_spec.elf_build_id and actual_bid != expected_spec.elf_build_id:
                        raise DriverSmokeError(
                            f"Member ELF Build ID mismatch for {norm}: "
                            f"expected {expected_spec.elf_build_id}, got {actual_bid}"
                        )
                    verified_members[norm] = {
                        "sha256": actual_sha,
                        "size": len(entry.data),
                        "elf_build_id": actual_bid,
                    }
            else:
                raise DriverSmokeError(f"Unsupported extracted entry mode for {norm}")

            collected.append(entry)

    # Reject any file or symlink that collides with an ancestor directory required by another entry
    ancestor_collisions = sorted(required_parent_dirs.intersection(seen_paths.keys()))
    if ancestor_collisions:
        raise DriverSmokeError(
            "Unsafe entry collision with parent directory path(s): "
            + ", ".join(ancestor_collisions)
        )

    missing_members = sorted(set(manifest.expected_member_digests) - set(verified_members))
    if missing_members:
        raise DriverSmokeError(
            f"Expected ELF members missing after extraction: {', '.join(missing_members)}"
        )

    return collected, verified_members


def verified_driver_guest_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> list[Any]:
    """Return verified ``vm/frico_vm/initramfs.CpioEntry`` files for the pinned driver closure.

    Designed for direct reuse by ``vm/`` so integrated ARM64 boot images can merge and
    deduplicate byte/property-identical entries without running a second extractor or
    pulling app stubs / system-account changes.
    """
    entries, _ = _collect_verified_entries(manifest, pkg_dir)
    return entries


def _safe_mkdir_under_root(root: Path, rel_parent: Path) -> Path:
    """Create nested directories under ``root`` component-by-component, refusing symlink ancestors."""
    cur = root
    for part in rel_parent.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise DriverSmokeError(f"Refusing to traverse symlink parent directory: {cur}")
        if cur.exists():
            if not cur.is_dir():
                raise DriverSmokeError(f"Expected directory but found non-directory: {cur}")
        else:
            os.mkdir(cur, 0o755)
    return cur


def stage_verified_sysroot(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
    sysroot_dir: Path,
) -> dict[str, Any]:
    """Verify hashes/entries in memory first, then materialize strictly into a fresh sysroot_dir."""
    resolved_sysroot = _validate_fresh_output_dir(
        sysroot_dir,
        [pkg_dir],
        label="sysroot_dir",
    )
    entries, verified_members = _collect_verified_entries(manifest, pkg_dir)

    resolved_sysroot.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_sysroot, 0o755)

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for entry in entries:
        rel_path = Path(entry.path)
        parent_dir = _safe_mkdir_under_root(resolved_sysroot, rel_path.parent)
        dest = parent_dir / rel_path.name
        if dest.exists() or dest.is_symlink():
            raise DriverSmokeError(f"Unexpected pre-existing path during staging: {dest}")
        if stat.S_ISLNK(entry.mode):
            os.symlink(entry.data.decode("utf-8"), dest)
        elif stat.S_ISREG(entry.mode):
            file_mode = stat.S_IMODE(entry.mode)
            fd = os.open(dest, open_flags, file_mode)
            try:
                os.fchmod(fd, file_mode)
                with os.fdopen(fd, "wb", closefd=False) as fh:
                    fh.write(entry.data)
            finally:
                os.close(fd)
        else:
            raise DriverSmokeError(f"Unsupported staged entry mode for {entry.path}")

    return {
        "sysroot_dir": str(resolved_sysroot),
        "staged_entries_count": len(entries),
        "verified_elf_members_count": len(verified_members),
        "verified_members": verified_members,
    }


def compile_smoke_probe(
    output_bin: Path,
    *,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    work_dir: Path,
    arch: str = "aarch64",
    glibc_target: str = DEFAULT_GLIBC_TARGET,
) -> Path:
    """Compile ``frico_driver_smoke.cpp`` for ARM64 (via zig c++) or native host (via c++)."""
    if not smoke_src.is_file():
        raise DriverSmokeError(f"Smoke probe source missing: {smoke_src}")
    if not (openvr_include_dir / "openvr_driver.h").is_file():
        raise DriverSmokeError(
            f"OpenVR BSD-3-Clause header not found: {openvr_include_dir / 'openvr_driver.h'}"
        )

    inc_stage = work_dir / "ovr_inc"
    inc_stage.mkdir(parents=True, exist_ok=True)
    ovr_link = inc_stage / "openvr"
    if ovr_link.is_symlink() or ovr_link.exists():
        ovr_link.unlink()
    os.symlink(openvr_include_dir.resolve(), ovr_link)

    output_bin.parent.mkdir(parents=True, exist_ok=True)

    if arch == "aarch64":
        zig_bin = shutil.which("zig")
        if not zig_bin:
            raise DriverSmokeError("zig executable not found on PATH for ARM64 cross-compilation")
        env = dict(os.environ)
        env["ZIG_LOCAL_CACHE_DIR"] = str(work_dir / "zig-local")
        env["ZIG_GLOBAL_CACHE_DIR"] = str(work_dir / "zig-global")
        cmd = [
            zig_bin,
            "c++",
            "-target",
            glibc_target,
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-isystem",
            str(inc_stage),
            str(smoke_src),
            "-o",
            str(output_bin),
        ]
    elif arch == "native":
        cxx_bin = shutil.which("g++") or shutil.which("clang++")
        if not cxx_bin:
            raise DriverSmokeError("Native C++ compiler (g++/clang++) not found on PATH")
        env = dict(os.environ)
        cmd = [
            cxx_bin,
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-isystem",
            str(inc_stage),
            str(smoke_src),
            "-ldl",
            "-o",
            str(output_bin),
        ]
    else:
        raise DriverSmokeError(f"Unsupported compile arch: {arch!r}")

    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise DriverSmokeError(
            f"Failed compiling {smoke_src.name} ({arch}, rc={proc.returncode}):\n"
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )

    if arch == "aarch64":
        vm_manifest, _ = _import_vm_helpers()
        vm_manifest.validate_aarch64_elf_bytes(output_bin.read_bytes(), str(output_bin))
    return output_bin


def _resolve_qemu_host_libs(qemu_bin: Path) -> tuple[Path, dict[str, Path]]:
    """Discover host x86_64 dynamic linker and shared libraries needed solely for qemu-aarch64."""
    ldd_bin = shutil.which("ldd")
    if not ldd_bin:
        raise DriverSmokeError("ldd not found on PATH")
    proc = subprocess.run([ldd_bin, str(qemu_bin)], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise DriverSmokeError(f"ldd {qemu_bin} failed: {proc.stderr.strip()}")

    interp: Path | None = None
    libs: dict[str, Path] = {}
    for raw_ln in proc.stdout.splitlines():
        ln = raw_ln.strip()
        m = re.match(r"^(\S+)\s+=>\s+(/\S+)\s+\(", ln)
        if m:
            soname, host_p = m.group(1), Path(m.group(2)).resolve()
            if "ld-linux-" in soname:
                interp = host_p
            else:
                libs[soname] = host_p
        else:
            m2 = re.match(r"^(/\S*ld-linux-\S+)\s+\(", ln)
            if m2:
                interp = Path(m2.group(1)).resolve()

    if interp is None:
        raise DriverSmokeError(f"Unable to resolve host ELF interpreter for {qemu_bin}")
    return interp, libs


def build_isolated_qemu_cmd(
    sysroot_dir: Path,
    target_argv: list[str],
    *,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct an airtight ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64`` command.

    The target ARM64 sysroot is bound read-only at ``/usr`` (with ``/lib`` -> ``usr/lib``,
    ``/lib64`` -> ``usr/lib``, ``/bin`` -> ``usr/bin``). Host ``qemu-aarch64`` and its
    exact x86_64 dynamic dependencies are bound read-only under ``/_emu/`` and invoked via
    ``/_emu/ld-linux-x86-64.so.2 --library-path /_emu/lib /_emu/qemu-aarch64 -cpu <qemu_cpu>``.
    No host ``/usr``, ``/home``, ``/etc``, ``/mnt``, hardware devices, or network exist
    inside the sandbox.
    """
    bwrap_path = shutil.which(bwrap_bin)
    if not bwrap_path:
        raise DriverSmokeError(f"bwrap executable not found on PATH: {bwrap_bin}")
    qemu_found = shutil.which(qemu_bin)
    if not qemu_found:
        raise DriverSmokeError(f"qemu-aarch64 executable not found on PATH: {qemu_bin}")
    qemu_path = Path(qemu_found).resolve()

    interp, emu_libs = _resolve_qemu_host_libs(qemu_path)
    usr_dir = (sysroot_dir / "usr").resolve()
    if not usr_dir.is_dir():
        raise DriverSmokeError(f"Sysroot missing usr/ directory: {usr_dir}")

    cmd: list[str] = [
        bwrap_path,
        "--unshare-all",
        "--clearenv",
        "--die-with-parent",
        "--ro-bind",
        str(usr_dir),
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/home",
        "--tmpfs",
        "/etc",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(qemu_path),
        "/_emu/qemu-aarch64",
        "--ro-bind",
        str(interp),
        f"/_emu/{interp.name}",
    ]
    for soname, host_p in sorted(emu_libs.items()):
        cmd.extend(["--ro-bind", str(host_p), f"/_emu/lib/{soname}"])

    cmd.extend(
        [
            "--setenv",
            "HOME",
            "/home",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/home/.config",
            "--setenv",
            "XDG_DATA_HOME",
            "/home/.local/share",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "PATH",
            "/usr/bin",
            f"/_emu/{interp.name}",
            "--library-path",
            "/_emu/lib",
            "/_emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *target_argv,
        ]
    )
    return cmd


def _validate_isolation_block(iso: Any, *, allow_empty_mnt: bool = False) -> list[str]:
    """Validate target isolation facts.

    Strict default (``allow_empty_mnt=False``) for host ``bwrap`` sandboxes requires
    ``/mnt`` to be absent. System QEMU guests (``allow_empty_mnt=True``) may have an
    empty FHS ``/mnt`` directory (``mnt_entry_count == 0``), while non-empty ``/mnt``
    is always rejected.
    """
    errors: list[str] = []
    if not isinstance(iso, dict):
        return ["Missing isolation block in probe JSON"]

    if iso.get("home_entry_count") != 0:
        errors.append(f"Sandbox /home not empty: home_entry_count={iso.get('home_entry_count')!r}")
    if iso.get("has_dev_dri") is not False:
        errors.append("Sandbox unexpectedly exposed /dev/dri")
    if iso.get("has_dev_usb") is not False:
        errors.append("Sandbox unexpectedly exposed /dev/bus/usb")

    has_mnt = iso.get("has_host_mnt")
    mnt_count = iso.get("mnt_entry_count")
    if has_mnt is False:
        pass
    elif allow_empty_mnt and has_mnt is True and mnt_count == 0:
        pass
    else:
        errors.append(
            f"Sandbox unexpectedly exposed /mnt (has_host_mnt={has_mnt!r}, "
            f"mnt_entry_count={mnt_count!r}, allow_empty_mnt={allow_empty_mnt})"
        )
    return errors


def validate_smoke_output(
    manifest: DriverClosureManifest,
    probe_json: dict[str, Any],
    *,
    allow_empty_mnt: bool = False,
) -> list[str]:
    """Validate live ARM64 OpenVR smoke probe JSON against manifest postconditions & isolation."""
    errors: list[str] = []
    facts = manifest.expected_smoke_facts

    if probe_json.get("ok") is not True:
        errors.append(
            f"Probe reported ok={probe_json.get('ok')!r} at stage={probe_json.get('stage')!r} "
            f"(error={probe_json.get('error')!r})"
        )
    if probe_json.get("init_called") is not False:
        errors.append("init_called must be False (driver Init() must never run)")
    if probe_json.get("machine") != facts.get("machine", "aarch64"):
        errors.append(f"Unexpected target machine: {probe_json.get('machine')!r}")
    if probe_json.get("page_size") != facts.get("page_size", 4096):
        errors.append(f"Unexpected target page_size: {probe_json.get('page_size')!r}")
    if probe_json.get("dlopen_flags") != "RTLD_NOW|RTLD_LOCAL":
        errors.append(f"Unexpected dlopen_flags: {probe_json.get('dlopen_flags')!r}")
    if probe_json.get("server_interface") != facts.get(
        "server_interface", "IServerTrackedDeviceProvider_004"
    ):
        errors.append(f"Unexpected server_interface: {probe_json.get('server_interface')!r}")
    if probe_json.get("watchdog_interface") != facts.get(
        "watchdog_interface", "IVRWatchdogProvider_001"
    ):
        errors.append(f"Unexpected watchdog_interface: {probe_json.get('watchdog_interface')!r}")
    if probe_json.get("unsupported_interface") != facts.get(
        "unsupported_interface", "IVRDriver_FricoUnsupported_999"
    ):
        errors.append(
            f"Unexpected unsupported_interface: {probe_json.get('unsupported_interface')!r}"
        )
    if probe_json.get("server_non_null") is not True or probe_json.get("server_rc") != 0:
        errors.append(
            f"Supported server interface failed: non_null={probe_json.get('server_non_null')!r}, "
            f"rc={probe_json.get('server_rc')!r}"
        )
    if probe_json.get("watchdog_non_null") is not True or probe_json.get("watchdog_rc") != 0:
        errors.append(
            f"Supported watchdog interface failed: non_null={probe_json.get('watchdog_non_null')!r}, "
            f"rc={probe_json.get('watchdog_rc')!r}"
        )
    exp_nf = facts.get("expected_interface_not_found_rc", 105)
    if probe_json.get("unsupported_null") is not True or probe_json.get("unsupported_rc") != exp_nf:
        errors.append(
            f"Unsupported interface rejection failed: null={probe_json.get('unsupported_null')!r}, "
            f"rc={probe_json.get('unsupported_rc')!r} (expected {exp_nf})"
        )

    errors.extend(_validate_isolation_block(probe_json.get("isolation"), allow_empty_mnt=allow_empty_mnt))

    reported_ifaces = set(probe_json.get("reported_interface_versions") or [])
    for req_iface in facts.get("expected_interface_versions", []):
        if req_iface not in reported_ifaces:
            errors.append(f"Missing expected OpenVR driver interface version: {req_iface}")

    loaded = list(probe_json.get("loaded_objects") or [])
    loaded_set = set(loaded)
    for obj in loaded:
        if obj != "linux-vdso.so.1" and not (obj.startswith("/usr/") or obj.startswith("/lib/")):
            errors.append(f"Unexpected non-sysroot loaded object in target linkmap: {obj!r}")
    for req_obj in facts.get("required_loaded_objects", []):
        if req_obj not in loaded_set:
            errors.append(f"Required ARM64 shared library not loaded: {req_obj}")

    return errors


def parse_ld_list_output(stdout: str, stderr: str = "") -> dict[str, Any]:
    """Parse ``LD_WARN=yes LD_BIND_NOW=yes ld-linux-aarch64.so.1 --list`` output."""
    resolved: dict[str, str] = {}
    not_found: list[str] = []
    undefined_symbols: list[str] = []
    non_sysroot_paths: list[str] = []

    for raw in stdout.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if "undefined symbol:" in ln:
            undefined_symbols.append(ln)
            continue
        m_nf = re.match(r"^(\S+)\s+=>\s+not found$", ln)
        if m_nf:
            not_found.append(m_nf.group(1))
            continue
        m_res = re.match(r"^(\S+)\s+=>\s+(/\S+)\s+\(0x[0-9a-fA-F]+\)$", ln)
        if m_res:
            soname, path = m_res.group(1), m_res.group(2)
            resolved[soname] = path
            if not (path.startswith("/usr/") or path.startswith("/lib/")):
                non_sysroot_paths.append(path)
            continue
        m_abs = re.match(r"^(/\S+)\s+\(0x[0-9a-fA-F]+\)$", ln)
        if m_abs:
            path = m_abs.group(1)
            resolved[Path(path).name] = path
            if not (path.startswith("/usr/") or path.startswith("/lib/")):
                non_sysroot_paths.append(path)

    for raw in stderr.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if "undefined symbol:" in ln or "cannot open shared object" in ln:
            undefined_symbols.append(ln)

    return {
        "resolved_count": len(resolved),
        "resolved": resolved,
        "not_found": not_found,
        "undefined_symbols": undefined_symbols,
        "non_sysroot_paths": non_sysroot_paths,
    }


def validate_vit_smoke_output(
    delta: ServiceBasaltDeltaManifest,
    vit_json: dict[str, Any],
    *,
    allow_empty_mnt: bool = False,
) -> list[str]:
    """Validate isolated ARM64 ``--vit`` Basalt RTLD_NOW + API version smoke JSON."""
    errors: list[str] = []
    bfacts = delta.expected_linkage_facts.get("basalt", {})

    if vit_json.get("ok") is not True:
        errors.append(
            f"Basalt VIT probe reported ok={vit_json.get('ok')!r} at stage={vit_json.get('stage')!r} "
            f"(error={vit_json.get('error')!r})"
        )
    if vit_json.get("mode") != "vit":
        errors.append(f"Expected mode='vit', got {vit_json.get('mode')!r}")
    if vit_json.get("tracking_api_called") is not False:
        errors.append("tracking_api_called must be False")
    if vit_json.get("machine") != "aarch64":
        errors.append(f"Unexpected machine: {vit_json.get('machine')!r}")
    if vit_json.get("page_size") != 4096:
        errors.append(f"Unexpected page_size: {vit_json.get('page_size')!r}")
    if vit_json.get("dlopen_flags") != "RTLD_NOW|RTLD_LOCAL":
        errors.append(f"Unexpected dlopen_flags: {vit_json.get('dlopen_flags')!r}")
    if vit_json.get("vit_version_rc") != 0:
        errors.append(f"vit_api_get_version returned nonzero: {vit_json.get('vit_version_rc')!r}")
    exp_ver = bfacts.get("expected_vit_version", [2, 0, 1])
    if vit_json.get("vit_version") != exp_ver:
        errors.append(f"Unexpected vit_version {vit_json.get('vit_version')!r} (expected {exp_ver!r})")

    found_exports = set(vit_json.get("found_vit_exports") or [])
    for req_sym in bfacts.get("required_vit_exports", []):
        if req_sym not in found_exports:
            errors.append(f"Missing required Basalt VIT export: {req_sym}")

    errors.extend(_validate_isolation_block(vit_json.get("isolation"), allow_empty_mnt=allow_empty_mnt))

    loaded = list(vit_json.get("loaded_objects") or [])
    loaded_set = set(loaded)
    for obj in loaded:
        if obj != "linux-vdso.so.1" and not (obj.startswith("/usr/") or obj.startswith("/lib/")):
            errors.append(f"Unexpected non-sysroot loaded object in Basalt linkmap: {obj!r}")
    for soname in bfacts.get("required_resolved_sonames", []):
        if f"/usr/lib/{soname}" not in loaded_set and f"/lib/{soname}" not in loaded_set:
            errors.append(f"Required Basalt dependency not loaded: {soname}")

    return errors


def run_driver_smoke(
    pkg_dir: Path,
    work_dir: Path,
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    timeout_seconds: int = 30,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify inputs, stage isolated ARM64 sysroot, compile probe, and run sandboxed smoke test."""
    if timeout_seconds < 1 or timeout_seconds > 120:
        raise DriverSmokeError(f"timeout_seconds must be between 1 and 120 (got {timeout_seconds})")

    manifest = load_manifest(manifest_path)
    protected = [pkg_dir, manifest_path, smoke_src]
    if openvr_include_dir.exists():
        protected.append(openvr_include_dir)
    resolved_work = _validate_work_dir(work_dir, protected)

    input_report = verify_package_inputs(manifest, pkg_dir)
    if not input_report["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - " + "\n  - ".join(input_report["errors"])
        )

    if dry_run:
        return {
            "dry_run": True,
            "manifest_name": manifest.name,
            "driver_path": manifest.driver_target["path"],
            "pkg_dir": str(pkg_dir.resolve()),
            "work_dir": str(resolved_work),
            "verified_packages": input_report["verified_count"],
            "integration_delta": compute_integration_delta(manifest),
        }

    resolved_work.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_work, 0o700)

    sysroot_dir = resolved_work / "sysroot"
    staging_report = stage_verified_sysroot(manifest, pkg_dir, sysroot_dir)
    probe_bin = compile_smoke_probe(
        sysroot_dir / "usr/bin/frico-driver-smoke",
        smoke_src=smoke_src,
        openvr_include_dir=openvr_include_dir,
        work_dir=resolved_work,
        arch="aarch64",
    )

    sandbox_cmd = build_isolated_qemu_cmd(
        sysroot_dir,
        ["/usr/bin/frico-driver-smoke", manifest.driver_target["path"]],
    )

    try:
        proc = subprocess.run(
            sandbox_cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError(
            f"Isolated ARM64 driver smoke timed out after {timeout_seconds}s"
        ) from exc

    probe_json: dict[str, Any] | None = None
    if proc.stdout.strip():
        try:
            probe_json = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise DriverSmokeError(
                f"Probe produced non-JSON stdout (rc={proc.returncode}): {proc.stdout[:400]!r}"
            ) from exc

    if proc.returncode != 0:
        detail = probe_json.get("error") if isinstance(probe_json, dict) else None
        raise DriverSmokeError(
            f"Isolated ARM64 driver smoke failed (rc={proc.returncode}): "
            f"{detail or proc.stderr.strip() or proc.stdout.strip()}"
        )

    if not isinstance(probe_json, dict):
        raise DriverSmokeError("Isolated ARM64 driver smoke exited 0 but emitted empty stdout")

    post_errors = validate_smoke_output(manifest, probe_json, allow_empty_mnt=False)
    if post_errors:
        raise DriverSmokeError(
            "Smoke postcondition validation failed:\n  - " + "\n  - ".join(post_errors)
        )

    return {
        "dry_run": False,
        "passed": True,
        "manifest_name": manifest.name,
        "work_dir": str(resolved_work),
        "probe_binary": str(probe_bin),
        "probe_binary_sha256": hashlib.sha256(probe_bin.read_bytes()).hexdigest(),
        "staging": {
            "staged_entries_count": staging_report["staged_entries_count"],
            "verified_elf_members_count": staging_report["verified_elf_members_count"],
        },
        "sandbox_isolation": {
            "unshare_all": True,
            "clearenv": True,
            "host_usr_exposed": False,
            "host_home_exposed": False,
            "emulator_prefix": "/_emu",
            "timeout_seconds": timeout_seconds,
        },
        "probe": probe_json,
    }


def run_service_basalt_linkage(
    pkg_dir: Path,
    work_dir: Path,
    *,
    base_manifest_path: Path = DEFAULT_MANIFEST_PATH,
    delta_manifest_path: Path = DEFAULT_SERVICE_BASALT_DELTA_PATH,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    timeout_seconds: int = 30,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify isolated ARM64 ld.so linkage for monado-service and libbasalt + Basalt RTLD_NOW VIT API."""
    if timeout_seconds < 1 or timeout_seconds > 120:
        raise DriverSmokeError(f"timeout_seconds must be between 1 and 120 (got {timeout_seconds})")

    base_manifest = load_manifest(base_manifest_path)
    delta = load_service_basalt_delta(delta_manifest_path)
    combined = compose_service_basalt_manifest(base_manifest, delta)

    protected = [pkg_dir, base_manifest_path, delta_manifest_path, smoke_src]
    if openvr_include_dir.exists():
        protected.append(openvr_include_dir)
    resolved_work = _validate_work_dir(work_dir, protected)

    input_report = verify_package_inputs(combined, pkg_dir)
    if not input_report["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - " + "\n  - ".join(input_report["errors"])
        )

    delta_summary = compute_service_basalt_delta(base_manifest, delta)
    if dry_run:
        return {
            "dry_run": True,
            "manifest_name": combined.name,
            "pkg_dir": str(pkg_dir.resolve()),
            "work_dir": str(resolved_work),
            "verified_packages": input_report["verified_count"],
            "service_basalt_delta": delta_summary,
        }

    resolved_work.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_work, 0o700)

    sysroot_dir = resolved_work / "sysroot"
    staging_report = stage_verified_sysroot(combined, pkg_dir, sysroot_dir)
    probe_bin = compile_smoke_probe(
        sysroot_dir / "usr/bin/frico-driver-smoke",
        smoke_src=smoke_src,
        openvr_include_dir=openvr_include_dir,
        work_dir=resolved_work,
        arch="aarch64",
    )

    ld_reports: dict[str, Any] = {}
    for key in ("monado_service", "basalt"):
        facts = delta.expected_linkage_facts[key]
        target_path = facts["path"]
        cmd = build_isolated_qemu_cmd(
            sysroot_dir,
            ["-E", "LD_WARN=yes", "-E", "LD_BIND_NOW=yes", "/usr/lib/ld-linux-aarch64.so.1", "--list", target_path],
        )
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise DriverSmokeError(f"ld.so --list timed out for {target_path}") from exc

        parsed = parse_ld_list_output(proc.stdout, proc.stderr)
        if proc.returncode != 0 or parsed["not_found"] or parsed["undefined_symbols"] or parsed["non_sysroot_paths"]:
            raise DriverSmokeError(
                f"Isolated ARM64 linkage check failed for {target_path} (rc={proc.returncode}): "
                f"not_found={parsed['not_found']}, undefined={parsed['undefined_symbols']}, "
                f"non_sysroot={parsed['non_sysroot_paths']}, stderr={proc.stderr.strip()!r}"
            )
        missing_req = [
            so for so in facts.get("required_resolved_sonames", []) if so not in parsed["resolved"]
        ]
        if missing_req:
            raise DriverSmokeError(
                f"Required SONAMEs absent from ld.so --list for {target_path}: {missing_req}"
            )
        ld_reports[key] = {
            "path": target_path,
            "returncode": proc.returncode,
            "resolved_count": parsed["resolved_count"],
            "not_found": parsed["not_found"],
            "undefined_symbols": parsed["undefined_symbols"],
            "resolved_sample": {
                k: parsed["resolved"][k] for k in facts.get("required_resolved_sonames", [])
            },
        }

    # Safe RTLD_NOW + vit_api_get_version check on libbasalt.so.2.0.1 (no tracking/camera APIs)
    basalt_path = delta.expected_linkage_facts["basalt"]["path"]
    vit_cmd = build_isolated_qemu_cmd(
        sysroot_dir,
        ["/usr/bin/frico-driver-smoke", "--vit", basalt_path],
    )
    try:
        vit_proc = subprocess.run(vit_cmd, capture_output=True, text=True, timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError("Basalt RTLD_NOW VIT probe timed out") from exc

    if not vit_proc.stdout.strip():
        raise DriverSmokeError(
            f"Basalt VIT probe produced empty stdout (rc={vit_proc.returncode}): {vit_proc.stderr.strip()}"
        )
    try:
        vit_json = json.loads(vit_proc.stdout)
    except json.JSONDecodeError as exc:
        raise DriverSmokeError(f"Basalt VIT probe produced invalid JSON: {vit_proc.stdout[:300]!r}") from exc

    if vit_proc.returncode != 0:
        raise DriverSmokeError(
            f"Basalt RTLD_NOW VIT probe failed (rc={vit_proc.returncode}): "
            f"{vit_json.get('error') or vit_proc.stderr.strip()}"
        )

    vit_errors = validate_vit_smoke_output(delta, vit_json, allow_empty_mnt=False)
    if vit_errors:
        raise DriverSmokeError(
            "Basalt VIT postcondition validation failed:\n  - " + "\n  - ".join(vit_errors)
        )

    return {
        "dry_run": False,
        "passed": True,
        "manifest_name": combined.name,
        "work_dir": str(resolved_work),
        "probe_binary": str(probe_bin),
        "staging": {
            "staged_entries_count": staging_report["staged_entries_count"],
            "verified_elf_members_count": staging_report["verified_elf_members_count"],
        },
        "service_launched": False,
        "tracking_api_called": False,
        "ld_list": ld_reports,
        "basalt_vit_probe": vit_json,
    }


def _render_text(command: str, payload: dict[str, Any]) -> str:
    if command == "verify-inputs":
        lines = [
            f"Manifest : {payload['manifest_name']}",
            f"Pkg Dir  : {payload['pkg_dir']}",
            f"Verified : {payload['verified_count']}/{payload['expected_count']} archives",
            f"Status   : {'PASS' if payload['passed'] else 'FAIL'}",
        ]
        for err in payload.get("errors", []):
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)

    if command == "integration-delta":
        lines = [
            f"Manifest             : {payload['manifest_name']}",
            f"Total Closure        : {payload['total_packages']} packages "
            f"({payload['total_compressed_bytes'] / 1e6:.2f} MB compressed), "
            f"{payload['total_verified_elf_members']} ELF64 AArch64 libs",
            f"Reused Sibling Pins  : {payload['reused_sibling_packages_count']} packages",
        ]
        for p in payload["reused_sibling_packages"]:
            extra = ", ".join(p["additional_extract_files"]) or "<none>"
            lines.append(f"  - {p['name']:16s} {p['version']} (extra members: {extra})")
        lines.append(
            f"Additional New Pins  : {payload['additional_packages_count']} packages "
            f"({payload['additional_compressed_bytes'] / 1e6:.2f} MB compressed)"
        )
        for p in payload["additional_packages"]:
            lines.append(
                f"  - {p['name']:16s} {p['version']:20s} {p['size']/1e6:5.2f} MB  "
                f"SPDX={p['verified_spdx_license']}  lock={p['overpressure_lock_match']}"
            )
        return "\n".join(lines)

    if command == "service-basalt-delta":
        lines = [
            f"Delta Manifest       : {payload['delta_name']}",
            f"Base Driver Closure  : {payload['base_driver_packages_count']} packages "
            f"({payload['base_driver_compressed_bytes'] / 1e6:.2f} MB)",
            f"Combined Closure     : {payload['combined_packages_count']} packages "
            f"({payload['combined_compressed_bytes'] / 1e6:.2f} MB), "
            f"+{payload['delta_verified_elf_members']} ELF64 AArch64 members",
            f"Reused Sibling Delta : {len(payload['reused_sibling_delta_packages'])} packages",
        ]
        for p in payload["reused_sibling_delta_packages"]:
            lines.append(f"  - {p['name']:18s} {p['version']:16s} {p['size']/1e6:5.2f} MB  from={p['already_pinned_in']}")
        lines.append(
            f"New Minimal Packages : {payload['new_packages_count']} packages "
            f"({payload['new_packages_compressed_bytes'] / 1e6:.2f} MB)"
        )
        for p in payload["new_packages"]:
            lines.append(
                f"  - {p['name']:18s} {p['version']:16s} {p['size']/1e6:5.2f} MB  "
                f"SPDX={p['verified_spdx_license']}  lock={p['overpressure_lock_match']}"
            )
        lines.append("Extra Base Members   :")
        for base_name, files in payload["extra_extract_from_base"].items():
            lines.append(f"  - {base_name}: {', '.join(files)}")
        return "\n".join(lines)

    if command == "check-service-basalt":
        if payload.get("dry_run"):
            return f"Dry-run OK : {payload['manifest_name']} ({payload['verified_packages']} verified archives)"
        ms = payload["ld_list"]["monado_service"]
        bs = payload["ld_list"]["basalt"]
        vp = payload["basalt_vit_probe"]
        return "\n".join(
            [
                "Frico Isolated ARM64 Monado Service + Basalt Linkage Verification",
                "=" * 66,
                f"Status           : PASS (service_launched={payload['service_launched']}, tracking_api_called={payload['tracking_api_called']})",
                f"monado-service   : ld.so --list rc={ms['returncode']}, {ms['resolved_count']} resolved, 0 missing, 0 undefined",
                f"libbasalt.so     : ld.so --list rc={bs['returncode']}, {bs['resolved_count']} resolved, 0 missing, 0 undefined",
                f"Basalt RTLD_NOW  : vit_api_get_version() = {'.'.join(str(x) for x in vp['vit_version'])} "
                f"(rc={vp['vit_version_rc']}, {len(vp['found_vit_exports'])} VIT exports verified, {vp['loaded_objects_count']} loaded objs)",
                f"Isolation        : home_entries={vp['isolation']['home_entry_count']}, "
                f"dri={vp['isolation']['has_dev_dri']}, usb={vp['isolation']['has_dev_usb']}, "
                f"mnt={vp['isolation']['has_host_mnt']}",
            ]
        )

    if command == "stereo-frame-contract":
        rc = payload["reused_closure"]
        return "\n".join(
            [
                f"Contract         : {payload['contract_name']} ({payload['graphics_extension']})",
                f"Reused Closure   : {rc['unique_package_count']} packages ({rc['total_compressed_bytes'] / 1e6:.2f} MB compressed)",
                f"Cases            : {', '.join(payload['cases'])}",
                "Boundaries       : simulated HMD + null compositor + Lavapipe emulation only (not physical PICO 4 GPU/display)",
            ]
        )

    if command == "check-stereo-frame":
        if payload.get("dry_run"):
            st = payload["staging_verified"]
            return f"Dry-run OK : {payload['contract']['contract_name']} ({st['verified_package_count']} verified archives)"
        lines = [
            "Frico Isolated ARM64 OpenXR XR_KHR_vulkan_enable2 Stereo Frame Verification",
            "=" * 74,
            f"Status           : {'PASS' if payload['passed'] else 'FAIL'} (emulation only; not physical PICO 4 GPU/display)",
        ]
        for cname, cdata in payload.get("cases", {}).items():
            lines.append(f"  - {cname:40s} : {'PASS' if cdata.get('passed') else 'FAIL'}")
        for err in payload.get("errors", []):
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)

    if payload.get("dry_run"):
        return "\n".join(
            [
                f"Dry-run OK : {payload['manifest_name']}",
                f"Driver     : {payload['driver_path']}",
                f"Verified   : {payload['verified_packages']} local package archives",
                f"Work Dir   : {payload['work_dir']}",
            ]
        )

    pr = payload["probe"]
    return "\n".join(
        [
            "Frico Isolated ARM64 driver_monado.so Load & ABI Smoke Test",
            "=" * 64,
            f"Status           : PASS (ok={pr['ok']}, init_called={pr['init_called']})",
            f"Target Runtime   : {pr['machine']} ({pr['page_size']} B pages)",
            f"Driver           : {pr['driver_path']} ({pr['dlopen_flags']})",
            f"Server Provider  : {pr['server_interface']} -> non-NULL (rc={pr['server_rc']})",
            f"Watchdog Provider: {pr['watchdog_interface']} -> non-NULL (rc={pr['watchdog_rc']})",
            f"Unsupported Check: {pr['unsupported_interface']} -> NULL (rc={pr['unsupported_rc']})",
            f"Reported Ifaces  : {len(pr['reported_interface_versions'])} OpenVR driver versions",
            f"Loaded Objects   : {pr['loaded_objects_count']} ELF objects (sysroot-only)",
            f"Isolation        : home_entries={pr['isolation']['home_entry_count']}, "
            f"dri={pr['isolation']['has_dev_dri']}, usb={pr['isolation']['has_dev_usb']}, "
            f"mnt={pr['isolation']['has_host_mnt']}",
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-xr-driver",
        description=(
            "Offline isolated ARM64 dlopen(RTLD_NOW) + HmdDriverFactory verifier for "
            "overpressure/packages PICO 4 driver_monado.so and Monado/Basalt linkage."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify-inputs", help="Verify local package archives against pinned SHA-256 manifest.")
    p_verify.add_argument("--pkg-dir", type=Path, required=True, help="Directory holding downloaded .pkg.tar.zst files")
    p_verify.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_verify.add_argument("--format", choices=("text", "json"), default="text")

    p_delta = sub.add_parser(
        "integration-delta",
        help="Show minimal additional packages and extra members for the 31-package driver closure.",
    )
    p_delta.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_delta.add_argument("--format", choices=("text", "json"), default="text")

    p_run = sub.add_parser(
        "run",
        help="Stage verified 31-package ARM64 sysroot, compile smoke probe, and run isolated driver_monado.so test.",
    )
    p_run.add_argument("--pkg-dir", type=Path, required=True, help="Directory holding verified .pkg.tar.zst archives")
    p_run.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_run.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_run.add_argument("--openvr-include-dir", type=Path, default=DEFAULT_OPENVR_INCLUDE_DIR)
    p_run.add_argument("--timeout", type=int, default=30, help="Sandbox execution timeout in seconds (1-120)")
    p_run.add_argument("--dry-run", action="store_true", help="Verify inputs & plan without staging/executing")
    p_run.add_argument("--format", choices=("text", "json"), default="text")

    p_sb_delta = sub.add_parser(
        "service-basalt-delta",
        help="Show minimal additional packages and base members for monado-service + pico4-basalt over the 31-package driver closure.",
    )
    p_sb_delta.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_sb_delta.add_argument("--delta-manifest", type=Path, default=DEFAULT_SERVICE_BASALT_DELTA_PATH)
    p_sb_delta.add_argument("--format", choices=("text", "json"), default="text")

    p_sb_check = sub.add_parser(
        "check-service-basalt",
        help="Verify isolated ARM64 ld.so --list linkage for monado-service + libbasalt and safe Basalt RTLD_NOW VIT API version.",
    )
    p_sb_check.add_argument("--pkg-dir", type=Path, required=True, help="Directory holding all 39 verified .pkg.tar.zst archives")
    p_sb_check.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_sb_check.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_sb_check.add_argument("--delta-manifest", type=Path, default=DEFAULT_SERVICE_BASALT_DELTA_PATH)
    p_sb_check.add_argument("--openvr-include-dir", type=Path, default=DEFAULT_OPENVR_INCLUDE_DIR)
    p_sb_check.add_argument("--timeout", type=int, default=30, help="Sandbox execution timeout in seconds (1-120)")
    p_sb_check.add_argument("--dry-run", action="store_true", help="Verify all 39 inputs & plan without executing")
    p_sb_check.add_argument("--format", choices=("text", "json"), default="text")

    p_sf_contract = sub.add_parser(
        "stereo-frame-contract",
        help="Show isolated ARM64 XR_KHR_vulkan_enable2 stereo frame verification contract and reused closure.",
    )
    p_sf_contract.add_argument("--format", choices=("text", "json"), default="text")

    p_sf_check = sub.add_parser(
        "check-stereo-frame",
        help="Run isolated ARM64 monado-service + Lavapipe XR_KHR_vulkan_enable2 stereo render, readback & submission checks.",
    )
    p_sf_check.add_argument("--pkg-dir", type=Path, required=True, help="Directory holding all 51 verified .pkg.tar.zst archives")
    p_sf_check.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_sf_check.add_argument("--frames", type=int, default=2, help="Number of rendered stereo frames to submit (1-10)")
    p_sf_check.add_argument("--timeout", type=int, default=60, help="Per-case client timeout in seconds (5-300)")
    p_sf_check.add_argument("--socket-timeout", type=int, default=20, help="Service socket wait timeout in seconds (5-120)")
    p_sf_check.add_argument("--qemu-cpu", default="cortex-a76", help="QEMU ARM64 CPU model (default: cortex-a76)")
    p_sf_check.add_argument("--openxr-include-dir", type=Path, default=Path("/usr/include/openxr"))
    p_sf_check.add_argument("--vulkan-include-dir", type=Path, default=Path("/usr/include/vulkan"))
    p_sf_check.add_argument(
        "--skip-headless-control",
        action="store_true",
        help="Skip preserved XR_MND_headless control case",
    )
    p_sf_check.add_argument("--dry-run", action="store_true", help="Verify all 51 inputs & plan without executing")
    p_sf_check.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "verify-inputs":
            manifest = load_manifest(args.manifest)
            payload = verify_package_inputs(manifest, args.pkg_dir)
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0 if payload["passed"] else 1

        if args.command == "integration-delta":
            manifest = load_manifest(args.manifest)
            payload = compute_integration_delta(manifest)
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "run":
            payload = run_driver_smoke(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                manifest_path=args.manifest,
                openvr_include_dir=args.openvr_include_dir,
                timeout_seconds=args.timeout,
                dry_run=args.dry_run,
            )
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "service-basalt-delta":
            base_m = load_manifest(args.manifest)
            delta_m = load_service_basalt_delta(args.delta_manifest)
            payload = compute_service_basalt_delta(base_m, delta_m)
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "check-service-basalt":
            payload = run_service_basalt_linkage(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                base_manifest_path=args.manifest,
                delta_manifest_path=args.delta_manifest,
                openvr_include_dir=args.openvr_include_dir,
                timeout_seconds=args.timeout,
                dry_run=args.dry_run,
            )
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "stereo-frame-contract":
            from .stereo_frame import stereo_frame_contract

            payload = stereo_frame_contract()
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "check-stereo-frame":
            from .stereo_frame import run_stereo_frame_diagnostic

            payload = run_stereo_frame_diagnostic(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                frames=args.frames,
                timeout_seconds=args.timeout,
                socket_timeout_s=args.socket_timeout,
                qemu_cpu=args.qemu_cpu,
                openxr_include_dir=args.openxr_include_dir,
                vulkan_include_dir=args.vulkan_include_dir,
                include_headless_control=not args.skip_headless_control,
                dry_run=args.dry_run,
            )
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0 if payload.get("dry_run") or payload.get("passed") else 1

    except (DriverSmokeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1
