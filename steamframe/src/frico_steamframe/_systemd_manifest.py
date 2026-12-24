# SPDX-License-Identifier: MIT
"""Pinned systemd VM manifest schema and validation."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from .catalog import (
    DECKARD_HARDWARE_EXACT,
    LICENSE_STATUS_PROPRIETARY,
    PROPRIETARY_LICENSE_TOKENS,
    PROPRIETARY_VALVE_EXACT,
    PROPRIETARY_VALVE_PREFIXES,
    SM8650_KERNEL_BOOT_EXACT,
    SM8650_KERNEL_BOOT_PREFIXES,
    UNAMBIGUOUS_FOSS_LICENSES,
)
from .repo_audit import evaluate_license_status

DEFAULT_SYSTEMD_MANIFEST_PATH = (
    Path(__file__).resolve().parents[2]
    / "manifests"
    / "steamframe_systemd_257_foss.json"
)

ALLOWED_PACKAGE_ARCHES = ("aarch64", "any")

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SPDX_COMPOUND_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)

# Narrow additional SPDX FOSS identifiers present in the pinned systemd/coreutils/gcc-libs/
# ncurses/util-linux-libs/audit closure beyond catalog.UNAMBIGUOUS_FOSS_LICENSES.
# Ambiguous strings such as "Various", "custom", "unknown", or null are never accepted.
SYSTEMD_PROFILE_EXTRA_FOSS_LICENSES: frozenset[str] = frozenset(
    {
        "bsd-4-clause-uc",
        "gfdl-1.3-or-later",
        "gpl-2.0-or-later with linux-syscall-note",
        "gpl-3.0-with-gcc-exception",
        "lgpl-2.0-or-later",
        "licenseref-publicdomain",
        "mit-0",
        "mit-open-group",
    }
)
RECOGNIZED_PROFILE_FOSS_LICENSES: frozenset[str] = (
    UNAMBIGUOUS_FOSS_LICENSES | SYSTEMD_PROFILE_EXTRA_FOSS_LICENSES
)

DISALLOWED_LICENSE_EXTRA_TOKENS = (
    "custom",
    "valve",
    "steam",
    "nonfree",
    "non-free",
    "unfree",
)

DISALLOWED_PACKAGE_PREFIXES = (
    "steam",
    "jupiter-",
    "steamos-firmware",
    "linux-firmware",
    "holo-firmware",
    "qcom-firmware",
)

REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS: tuple[tuple[str, str], ...] = (
    ("FRICO_SF_SYSTEMD_SHA256", "usr/lib/systemd/systemd"),
    ("FRICO_SF_LIBSYSTEMD_SHA256", "usr/lib/libsystemd.so.0.40.0"),
    ("FRICO_SF_LIBC_SHA256", "usr/lib/libc.so.6"),
)
REQUIRED_CRITICAL_MEMBER_PATHS: tuple[str, ...] = tuple(
    member_path for _, member_path in REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS
)

INTEGRITY_VS_TRUST_NOTE = (
    "SHA-256 verification confirms local file integrity against the loaded manifest only. "
    "Upstream origin and overpressure/packages lockfile provenance claims apply exclusively "
    "to the shipped default manifest (steamframe/manifests/steamframe_systemd_257_foss.json), "
    "not to user-created or modified manifests."
)

NON_DEPLOYMENT_TEST_NOTICE = (
    "NON-DEPLOYMENT VERIFICATION ARTIFACT: includes auto-poweroff QEMU smoke units and/or "
    "a fixed synthetic test machine-id; not valid device deployment configuration."
)


class SystemdVmError(RuntimeError):
    """Raised on manifest, verification, initramfs assembly, or QEMU execution errors."""


@dataclass(frozen=True)
class SystemdKernelSpec:
    id: str
    filename: str
    description: str
    url: str
    license: str
    size: int
    sha256: str
    upstream_index_entry: str
    expected_uname_r_prefix: str
    provenance: str


@dataclass(frozen=True)
class SystemdPackageSpec:
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    license: tuple[str, ...]
    packager: str
    size: int
    sha256: str
    overpressure_lock_match: bool
    extract_files: tuple[str, ...]


@dataclass(frozen=True)
class SystemdMemberDigestSpec:
    path: str
    sha256: str
    require_aarch64_elf: bool


@dataclass(frozen=True)
class SystemdManifest:
    schema_version: int
    name: str
    description: str
    scope_boundaries: dict[str, Any]
    primary_sources: dict[str, Any]
    kernel: SystemdKernelSpec
    packages: tuple[SystemdPackageSpec, ...]
    expected_member_digests: dict[str, SystemdMemberDigestSpec]
    expected_guest_facts: dict[str, Any]
    source_path: Path | None = None
    is_shipped_default: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "is_shipped_default_manifest": self.is_shipped_default,
            "integrity_vs_trust_note": INTEGRITY_VS_TRUST_NOTE,
            "scope_boundaries": dict(self.scope_boundaries),
            "primary_sources": dict(self.primary_sources),
            "kernel": {
                "id": self.kernel.id,
                "filename": self.kernel.filename,
                "description": self.kernel.description,
                "url": self.kernel.url,
                "license": self.kernel.license,
                "size": self.kernel.size,
                "sha256": self.kernel.sha256,
                "upstream_index_entry": self.kernel.upstream_index_entry,
                "expected_uname_r_prefix": self.kernel.expected_uname_r_prefix,
                "provenance": self.kernel.provenance,
            },
            "packages": [
                {
                    "name": p.name,
                    "repo": p.repo,
                    "version": p.version,
                    "arch": p.arch,
                    "filename": p.filename,
                    "url": p.url,
                    "license": list(p.license),
                    "packager": p.packager,
                    "size": p.size,
                    "sha256": p.sha256,
                    "overpressure_lock_match": p.overpressure_lock_match,
                    "extract_files": list(p.extract_files),
                }
                for p in self.packages
            ],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
            "expected_guest_facts": dict(self.expected_guest_facts),
            "boot_ready": False,
        }


def _require_nonempty_str(mapping: Mapping[str, object], key: str, context: str) -> str:
    if key not in mapping:
        raise SystemdVmError(f"{context} missing required field {key!r}")
    val = mapping[key]
    if not isinstance(val, str) or not val.strip():
        raise SystemdVmError(
            f"{context} field {key!r} must be a non-empty string, got {val!r}"
        )
    return val.strip()


def _optional_str(
    mapping: Mapping[str, object], key: str, context: str, default: str = ""
) -> str:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, str):
        raise SystemdVmError(f"{context} field {key!r} must be a string, got {val!r}")
    return val


def _require_positive_int(mapping: Mapping[str, object], key: str, context: str) -> int:
    if key not in mapping:
        raise SystemdVmError(f"{context} missing required field {key!r}")
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise SystemdVmError(
            f"{context} field {key!r} must be a positive integer, got {val!r}"
        )
    return val


def _optional_bool(
    mapping: Mapping[str, object], key: str, context: str, default: bool = False
) -> bool:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, bool):
        raise SystemdVmError(f"{context} field {key!r} must be a boolean, got {val!r}")
    return val


def _validate_sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise SystemdVmError(f"Invalid SHA-256 hex digest for {label}: {value!r}")
    return value


def _validate_safe_filename(filename: str, context: str) -> str:
    if (
        not filename
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
    ):
        raise SystemdVmError(f"{context} has unsafe filename {filename!r}")
    return filename


def _validate_safe_relpath(relpath: str, context: str) -> str:
    if not relpath or "\x00" in relpath or relpath.startswith("/") or "\\" in relpath:
        raise SystemdVmError(f"{context} has unsafe relative path {relpath!r}")
    parts = relpath.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SystemdVmError(f"{context} has invalid path segment in {relpath!r}")
    return relpath


def _validate_foss_license_expr(context: str, raw_expr: object) -> str:
    """Require a non-empty string whose SPDX clauses are all recognized FOSS licenses.

    Reuses ``repo_audit.evaluate_license_status`` and ``catalog.UNAMBIGUOUS_FOSS_LICENSES``
    plus the narrow recognized SPDX set for this profile. Rejects null, non-strings,
    "Various", "custom", proprietary markers, and any unrecognized license string.
    """
    if not isinstance(raw_expr, str) or not raw_expr.strip():
        raise SystemdVmError(
            f"{context} contains empty or non-string license entry: {raw_expr!r}"
        )
    expr = re.sub(r"\s+", " ", raw_expr.strip())
    low_full = expr.lower()
    if any(tok in low_full for tok in PROPRIETARY_LICENSE_TOKENS) or any(
        tok in low_full for tok in DISALLOWED_LICENSE_EXTRA_TOKENS
    ):
        raise SystemdVmError(
            f"{context} carries disallowed non-FOSS/custom license {expr!r}"
        )

    # Direct match via existing repo_audit classifier or narrow profile allowlist
    status, is_unambiguous = evaluate_license_status([expr])
    if is_unambiguous:
        return expr
    if status == LICENSE_STATUS_PROPRIETARY:
        raise SystemdVmError(f"{context} carries proprietary license {expr!r}")
    if low_full in RECOGNIZED_PROFILE_FOSS_LICENSES:
        return expr

    # Compound SPDX AND/OR expressions: every clause must be recognized FOSS
    clauses = SPDX_COMPOUND_SPLIT_RE.split(expr)
    if len(clauses) > 1:
        for clause in clauses:
            c = clause.strip()
            if not c:
                raise SystemdVmError(
                    f"{context} has malformed compound license {expr!r}"
                )
            c_status, c_unambiguous = evaluate_license_status([c])
            if c_status == LICENSE_STATUS_PROPRIETARY:
                raise SystemdVmError(
                    f"{context} carries proprietary license clause {c!r}"
                )
            if not c_unambiguous and c.lower() not in RECOGNIZED_PROFILE_FOSS_LICENSES:
                raise SystemdVmError(
                    f"{context} carries unrecognized or ambiguous license clause {c!r} in {expr!r}"
                )
        return expr

    raise SystemdVmError(
        f"{context} carries unrecognized or ambiguous license {expr!r}"
    )


def _validate_foss_package_policy(name: str, raw_licenses: object) -> tuple[str, ...]:
    lowered_name = name.strip().lower()
    if (
        lowered_name in PROPRIETARY_VALVE_EXACT
        or lowered_name in DECKARD_HARDWARE_EXACT
        or lowered_name in SM8650_KERNEL_BOOT_EXACT
        or any(
            lowered_name == prefix or lowered_name.startswith(prefix)
            for prefix in (
                DISALLOWED_PACKAGE_PREFIXES
                + PROPRIETARY_VALVE_PREFIXES
                + SM8650_KERNEL_BOOT_PREFIXES
            )
        )
    ):
        raise SystemdVmError(
            f"Disallowed proprietary, firmware, or incompatible hardware package in FOSS manifest: {name!r}"
        )
    if not isinstance(raw_licenses, list) or not raw_licenses:
        raise SystemdVmError(
            f"Package {name!r} 'license' must be a non-empty list of recognized FOSS license strings"
        )
    validated: list[str] = []
    for lic in raw_licenses:
        validated.append(_validate_foss_license_expr(f"Package {name!r}", lic))
    return tuple(validated)


def load_systemd_manifest(path: Path | None = None) -> SystemdManifest:
    """Load and strictly validate a pinned FOSS Steam Frame systemd manifest.

    Raises ``SystemdVmError`` (never raw ``KeyError``/``TypeError``) on missing keys,
    wrong types, unsupported architectures, non-FOSS/ambiguous licenses, or missing
    critical member digest pins.
    """
    manifest_path = path if path is not None else DEFAULT_SYSTEMD_MANIFEST_PATH
    try:
        is_shipped_default = (
            manifest_path.resolve() == DEFAULT_SYSTEMD_MANIFEST_PATH.resolve()
        )
    except OSError:
        is_shipped_default = False

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SystemdVmError(
            f"Failed to read systemd manifest {manifest_path}: {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise SystemdVmError("Manifest root must be a JSON object")

    schema_version = raw.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise SystemdVmError(f"Unsupported manifest schema_version: {schema_version!r}")

    manifest_name = _require_nonempty_str(raw, "name", "Manifest")
    description = _optional_str(raw, "description", "Manifest", default="")

    scope_boundaries = raw.get("scope_boundaries", {})
    if not isinstance(scope_boundaries, dict):
        raise SystemdVmError("Manifest 'scope_boundaries' must be an object")
    primary_sources = raw.get("primary_sources", {})
    if not isinstance(primary_sources, dict):
        raise SystemdVmError("Manifest 'primary_sources' must be an object")

    kernel_raw = raw.get("kernel")
    if not isinstance(kernel_raw, dict):
        raise SystemdVmError("Manifest missing 'kernel' object")
    kernel_id = _require_nonempty_str(kernel_raw, "id", "Kernel")
    kernel_filename = _validate_safe_filename(
        _require_nonempty_str(kernel_raw, "filename", "Kernel"), "Kernel"
    )
    kernel_url = _require_nonempty_str(kernel_raw, "url", "Kernel")
    kernel_size = _require_positive_int(kernel_raw, "size", "Kernel")
    kernel_lic = _validate_foss_license_expr("Kernel", kernel_raw.get("license"))

    kernel = SystemdKernelSpec(
        id=kernel_id,
        filename=kernel_filename,
        description=_optional_str(kernel_raw, "description", "Kernel", default=""),
        url=kernel_url,
        license=kernel_lic,
        size=kernel_size,
        sha256=_validate_sha256(kernel_raw.get("sha256"), "kernel"),
        upstream_index_entry=_optional_str(
            kernel_raw, "upstream_index_entry", "Kernel", default=""
        ),
        expected_uname_r_prefix=_optional_str(
            kernel_raw, "expected_uname_r_prefix", "Kernel", default=""
        ),
        provenance=_optional_str(
            kernel_raw, "provenance", "Kernel", default="unspecified"
        ),
    )

    pkgs_raw = raw.get("packages")
    if not isinstance(pkgs_raw, list) or not pkgs_raw:
        raise SystemdVmError("Manifest 'packages' must be a non-empty list")

    packages: list[SystemdPackageSpec] = []
    seen_pkg_names: set[str] = set()
    seen_pkg_filenames: set[str] = set()
    all_extracted_paths: set[str] = set()

    for idx, entry in enumerate(pkgs_raw):
        ctx = f"Package[{idx}]"
        if not isinstance(entry, dict):
            raise SystemdVmError(f"{ctx} must be a JSON object")
        name = _require_nonempty_str(entry, "name", ctx)
        ctx = f"Package {name!r}"
        if name in seen_pkg_names:
            raise SystemdVmError(f"Duplicate package name in manifest: {name!r}")
        seen_pkg_names.add(name)

        licenses = _validate_foss_package_policy(name, entry.get("license"))
        repo = _require_nonempty_str(entry, "repo", ctx)
        version = _require_nonempty_str(entry, "version", ctx)
        arch = _require_nonempty_str(entry, "arch", ctx)
        if arch not in ALLOWED_PACKAGE_ARCHES:
            raise SystemdVmError(
                f"{ctx} has unsupported architecture {arch!r}; allowed: {', '.join(ALLOWED_PACKAGE_ARCHES)}"
            )
        filename = _validate_safe_filename(
            _require_nonempty_str(entry, "filename", ctx), ctx
        )
        if filename in seen_pkg_filenames:
            raise SystemdVmError(
                f"Duplicate package filename in manifest: {filename!r}"
            )
        seen_pkg_filenames.add(filename)
        url = _require_nonempty_str(entry, "url", ctx)
        size = _require_positive_int(entry, "size", ctx)
        packager = _optional_str(entry, "packager", ctx, default="")
        overpressure_lock_match = _optional_bool(
            entry, "overpressure_lock_match", ctx, default=False
        )

        raw_extract = entry.get("extract_files")
        if not isinstance(raw_extract, list) or not raw_extract:
            raise SystemdVmError(
                f"{ctx} 'extract_files' must be a non-empty string list"
            )
        extract_files: list[str] = []
        seen_pkg_extract: set[str] = set()
        for rel in raw_extract:
            if not isinstance(rel, str):
                raise SystemdVmError(
                    f"{ctx} 'extract_files' contains non-string entry: {rel!r}"
                )
            safe_rel = _validate_safe_relpath(rel, ctx)
            if safe_rel in seen_pkg_extract:
                raise SystemdVmError(
                    f"{ctx} lists duplicate extract_files entry {safe_rel!r}"
                )
            seen_pkg_extract.add(safe_rel)
            all_extracted_paths.add(safe_rel)
            extract_files.append(safe_rel)

        packages.append(
            SystemdPackageSpec(
                name=name,
                repo=repo,
                version=version,
                arch=arch,
                filename=filename,
                url=url,
                license=licenses,
                packager=packager,
                size=size,
                sha256=_validate_sha256(entry.get("sha256"), f"package {name}"),
                overpressure_lock_match=overpressure_lock_match,
                extract_files=tuple(extract_files),
            )
        )

    if "expected_member_digests" not in raw:
        raise SystemdVmError(
            "Manifest missing required 'expected_member_digests' object"
        )
    digests_raw = raw["expected_member_digests"]
    if not isinstance(digests_raw, dict) or not digests_raw:
        raise SystemdVmError(
            "Manifest 'expected_member_digests' must be a non-empty object"
        )

    member_digests: dict[str, SystemdMemberDigestSpec] = {}
    for member_path, spec in digests_raw.items():
        if not isinstance(member_path, str):
            raise SystemdVmError(
                f"Invalid non-string member digest key: {member_path!r}"
            )
        safe_member = _validate_safe_relpath(member_path, "expected_member_digests")
        if not isinstance(spec, dict):
            raise SystemdVmError(f"Invalid member digest entry for {safe_member!r}")
        if safe_member not in all_extracted_paths:
            raise SystemdVmError(
                f"expected_member_digests references path not in any package extract_files: {safe_member!r}"
            )
        require_elf = _optional_bool(
            spec, "require_aarch64_elf", f"member {safe_member!r}", default=True
        )
        member_digests[safe_member] = SystemdMemberDigestSpec(
            path=safe_member,
            sha256=_validate_sha256(spec.get("sha256"), f"member {safe_member}"),
            require_aarch64_elf=require_elf,
        )

    missing_critical = [
        p for p in REQUIRED_CRITICAL_MEMBER_PATHS if p not in member_digests
    ]
    if missing_critical:
        raise SystemdVmError(
            "Manifest 'expected_member_digests' missing required critical member pin(s): "
            + ", ".join(missing_critical)
        )
    for crit_path in REQUIRED_CRITICAL_MEMBER_PATHS:
        if not member_digests[crit_path].require_aarch64_elf:
            raise SystemdVmError(
                f"Critical member {crit_path!r} must enforce require_aarch64_elf=True"
            )

    guest_facts = raw.get("expected_guest_facts", {})
    if not isinstance(guest_facts, dict):
        raise SystemdVmError("Manifest 'expected_guest_facts' must be an object")

    return SystemdManifest(
        schema_version=schema_version,
        name=manifest_name,
        description=description,
        scope_boundaries=dict(scope_boundaries),
        primary_sources=dict(primary_sources),
        kernel=kernel,
        packages=tuple(packages),
        expected_member_digests=member_digests,
        expected_guest_facts=dict(guest_facts),
        source_path=manifest_path,
        is_shipped_default=is_shipped_default,
    )
