# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned XR driver and service/Basalt manifests, validation, and closure composition."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

DRIVER_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = DRIVER_DIR.parent.parent
SIBLING_VM_DIR = REPO_ROOT / "vm"

DEFAULT_MANIFEST_PATH = DRIVER_DIR / "manifests" / "pico4_driver_monado_closure.json"
DEFAULT_SERVICE_BASALT_DELTA_PATH = (
    DRIVER_DIR / "manifests" / "pico4_monado_basalt_delta.json"
)
DEFAULT_SMOKE_SRC_PATH = DRIVER_DIR / "src" / "frico_driver_smoke.cpp"
SMOKE_PROBE_MANIFEST = DRIVER_DIR / "driver-smoke" / "Cargo.toml"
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


class DriverSmokeError(RuntimeError):
    """Raised on manifest, hash, license, staging, sandbox, linkage, or ABI smoke failures."""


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


def _validate_sha256(val: object, label: str) -> str:
    if not isinstance(val, str) or not HEX64_RE.match(val):
        raise DriverSmokeError(
            f"{label} must be a 64-char lowercase hex SHA-256 digest"
        )
    return val


def _validate_safe_relpath(val: object, label: str) -> str:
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
            raise DriverSmokeError(
                f"Disallowed proprietary/firmware package name: {name!r}"
            )

    if not isinstance(verified_spdx_license, str) or not verified_spdx_license.strip():
        raise DriverSmokeError(f"Package {name!r} missing verified_spdx_license")

    low_expr = verified_spdx_license.strip().lower()
    for bad in DISALLOWED_LICENSE_TOKENS:
        if bad in low_expr:
            raise DriverSmokeError(
                f"Package {name!r} has disallowed license token {bad!r} in {verified_spdx_license!r}"
            )

    tokens = [
        tok.strip(" ()") for tok in SPDX_SPLIT_RE.split(low_expr) if tok.strip(" ()")
    ]
    if not tokens:
        raise DriverSmokeError(
            f"Package {name!r} has empty verified_spdx_license expression"
        )
    unknown = [tok for tok in tokens if tok not in ALLOWED_FOSS_SPDX_TOKENS]
    if unknown:
        raise DriverSmokeError(
            f"Package {name!r} contains unapproved license token(s): {unknown!r} "
            f"(from {verified_spdx_license!r})"
        )


def _parse_package_specs(raw_pkgs: object) -> tuple[DriverPackageSpec, ...]:
    if not isinstance(raw_pkgs, list) or not raw_pkgs:
        raise DriverSmokeError("Manifest must declare a non-empty packages list")

    pkgs: list[DriverPackageSpec] = []
    seen_names: set[str] = set()
    for idx, p in enumerate(raw_pkgs):
        if not isinstance(p, dict):
            raise DriverSmokeError(f"packages[{idx}] must be an object")
        name = str(p.get("name", "")).strip()
        if not name or name in seen_names:
            raise DriverSmokeError(
                f"Invalid or duplicate package name at packages[{idx}]: {name!r}"
            )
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
            raise DriverSmokeError(
                f"Package {name!r} must have non-empty extract_files"
            )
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
            _validate_safe_relpath(
                item, f"packages[{name}].additional_extract_files[{i}]"
            )
            for i, item in enumerate(add_raw)
        )

        lic_raw = p.get("license", [])
        if not isinstance(lic_raw, list) or not all(
            isinstance(x, str) for x in lic_raw
        ):
            raise DriverSmokeError(
                f"Package {name!r} license must be a list of strings"
            )

        pinned_raw = p.get("already_pinned_in", [])
        if not isinstance(pinned_raw, list) or not all(
            isinstance(x, str) for x in pinned_raw
        ):
            raise DriverSmokeError(
                f"Package {name!r} already_pinned_in must be a list of strings"
            )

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


def _parse_member_digests(raw_digests: object) -> dict[str, DriverMemberSpec]:
    if not isinstance(raw_digests, dict):
        raise DriverSmokeError("expected_member_digests must be an object")
    members: dict[str, DriverMemberSpec] = {}
    for rel, spec in raw_digests.items():
        safe_rel = _validate_safe_relpath(rel, f"expected_member_digests[{rel!r}]")
        if not isinstance(spec, dict):
            raise DriverSmokeError(
                f"expected_member_digests[{rel!r}] must be an object"
            )
        m_sha = _validate_sha256(
            spec.get("sha256"), f"expected_member_digests[{rel!r}].sha256"
        )
        m_size = spec.get("size", 0)
        if isinstance(m_size, bool) or not isinstance(m_size, int) or m_size < 0:
            raise DriverSmokeError(f"expected_member_digests[{rel!r}].size invalid")
        bid = spec.get("elf_build_id")
        if bid is not None and not isinstance(bid, str):
            raise DriverSmokeError(
                f"expected_member_digests[{rel!r}].elf_build_id invalid"
            )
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
        raise DriverSmokeError(
            f"Unsupported schema_version: {raw.get('schema_version')!r}"
        )

    pkgs = _parse_package_specs(raw.get("packages"))
    members = _parse_member_digests(raw.get("expected_member_digests", {}))

    driver_target = raw.get("driver_target")
    if not isinstance(driver_target, dict) or not isinstance(
        driver_target.get("path"), str
    ):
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
        raise DriverSmokeError(
            f"Unsupported schema_version: {raw.get('schema_version')!r}"
        )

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
            raise DriverSmokeError(
                f"extra_extract_from_base[{base_name!r}] must be non-empty list"
            )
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
        reused_sibling_pin_refs=tuple(
            str(x) for x in raw.get("reused_sibling_pin_refs", [])
        ),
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
            raise DriverSmokeError(
                f"Delta package {dp.name!r} duplicates base manifest package"
            )
        merged_pkgs.append(dp)

    merged_digests = dict(base_manifest.expected_member_digests)
    for rel, spec in delta.expected_member_digests.items():
        if rel in merged_digests:
            raise DriverSmokeError(
                f"Delta member digest collides with base manifest: {rel}"
            )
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
                    "additional_extract_files": list(
                        pkg.additional_extract_files_over_siblings
                    ),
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
        "extra_extract_from_base": {
            k: list(v) for k, v in delta.extra_extract_from_base.items()
        },
        "combined_packages_count": len(base_manifest.packages) + len(delta.packages),
        "combined_compressed_bytes": base_bytes + delta_bytes,
        "delta_verified_elf_members": len(delta.expected_member_digests),
    }
