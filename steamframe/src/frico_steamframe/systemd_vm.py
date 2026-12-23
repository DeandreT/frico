# SPDX-License-Identifier: MIT
"""Isolated ARM64 QEMU boot harness exercising real FOSS Steam Frame systemd PID 1.

Reuses the generic Debian ARM64 virt kernel metadata and pure-Python CPIO/verification
helpers in sibling ``vm/`` read-only without modifying ``vm/`` or duplicating its probe.
Offline at runtime: callers supply verified local package archives (and kernel image
when building/running the standalone initramfs QEMU probe).

Integrity vs. trust:
    SHA-256 verification proves that local files match the digests declared in the
    loaded manifest. Upstream provenance and ``overpressure/packages`` lockfile origin
    claims apply ONLY to the shipped default manifest
    (``steamframe/manifests/steamframe_systemd_257_foss.json``), not to custom or
    user-created manifests.

Non-deployment notice:
    The Frico smoke target/services (``frico-steamframe-smoke.target`` linked as
    ``default.target`` with ``SuccessAction=poweroff``) and the deterministic synthetic
    ``etc/machine-id`` are verification-only test artifacts and MUST NOT be treated as
    device deployment configuration.
"""

from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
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
    Path(__file__).resolve().parents[2] / "manifests" / "steamframe_systemd_257_foss.json"
)
REPO_ROOT = Path(__file__).resolve().parents[3]
SIBLING_VM_DIR = REPO_ROOT / "vm"

ALLOWED_CPUS = ("cortex-a76", "cortex-a72", "cortex-a57", "neoverse-n1", "max")
ALLOWED_PACKAGE_ARCHES = ("aarch64", "any")
MAX_CONSOLE_BYTES = 1024 * 1024
POWEROFF_PATTERN = re.compile(r"reboot:\s+Power down")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SPDX_COMPOUND_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)

# Narrow additional SPDX FOSS identifiers present in the pinned systemd/coreutils/gcc-libs/
# ncurses/util-linux-libs/audit closure beyond catalog.UNAMBIGUOUS_FOSS_LICENSES.
# Ambiguous strings such as "Various", "custom", "unknown", or null are never accepted.
SYSTEMD_PROFILE_EXTRA_FOSS_LICENSES: frozenset[str] = frozenset({
    "bsd-4-clause-uc",
    "gfdl-1.3-or-later",
    "gpl-2.0-or-later with linux-syscall-note",
    "gpl-3.0-with-gcc-exception",
    "lgpl-2.0-or-later",
    "licenseref-publicdomain",
    "mit-0",
    "mit-open-group",
})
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

# Deterministic synthetic test-only machine-id for isolated QEMU runs.
# Never valid as a deployed device identity.
DETERMINISTIC_TEST_MACHINE_ID = "f1c057ea3f4a3e000000000000000001\n"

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


def _import_vm_helpers() -> tuple[Any, Any]:
    """Import read-only CPIO and verification helpers from sibling ``vm/``."""
    try:
        from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
        from frico_vm import manifest as vm_manifest  # type: ignore[import-not-found]
        return vm_manifest, vm_initramfs
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if SIBLING_VM_DIR.is_dir() and vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        try:
            from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
            from frico_vm import manifest as vm_manifest  # type: ignore[import-not-found]
            return vm_manifest, vm_initramfs
        except ImportError as exc:
            raise SystemdVmError(
                f"Unable to import read-only helpers from sibling vm/ ({SIBLING_VM_DIR}): {exc}"
            ) from exc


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


@dataclass(frozen=True)
class SystemdInputVerificationReport:
    manifest_name: str
    passed: bool
    kernel_path: str | None
    kernel_header: dict[str, Any] | None
    verified_inputs: tuple[dict[str, Any], ...]
    errors: tuple[str, ...]
    is_shipped_default_manifest: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "is_shipped_default_manifest": self.is_shipped_default_manifest,
            "integrity_vs_trust_note": INTEGRITY_VS_TRUST_NOTE,
            "passed": self.passed,
            "kernel_path": self.kernel_path,
            "kernel_header": dict(self.kernel_header) if self.kernel_header else None,
            "verified_inputs": [dict(v) for v in self.verified_inputs],
            "errors": list(self.errors),
            "boot_ready": False,
        }


@dataclass(frozen=True)
class SystemdInitramfsReport:
    manifest_name: str
    output_path: str
    size: int
    sha256: str
    entry_count: int
    extracted_files: tuple[str, ...]
    verified_member_digests: dict[str, str]
    frico_unit_files: tuple[str, ...]
    is_shipped_default_manifest: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "is_shipped_default_manifest": self.is_shipped_default_manifest,
            "integrity_vs_trust_note": INTEGRITY_VS_TRUST_NOTE,
            "output_path": self.output_path,
            "size": self.size,
            "sha256": self.sha256,
            "entry_count": self.entry_count,
            "extracted_files": list(self.extracted_files),
            "verified_member_digests": dict(self.verified_member_digests),
            "frico_unit_files": list(self.frico_unit_files),
            "contains_test_only_smoke_units": True,
            "contains_static_test_machine_id": True,
            "suitable_for_device_deployment": False,
            "deployment_warning": NON_DEPLOYMENT_TEST_NOTICE,
            "boot_ready": False,
        }


@dataclass(frozen=True)
class ParsedSystemdConsole:
    fields: dict[str, str]
    systemd_banner_seen: bool
    kernel_poweroff_seen: bool
    truncated: bool


@dataclass(frozen=True)
class SystemdBootReport:
    manifest_name: str
    execution_mode: str
    qemu_binary: str
    qemu_command: tuple[str, ...]
    cpu_model: str
    memory_mb: int
    smp: int
    qemu_exit_code: int | None
    timed_out: bool
    elapsed_seconds: float
    checks: dict[str, bool]
    failures: tuple[str, ...]
    overall_passed: bool
    guest_fields: dict[str, str]
    verified_member_digests: dict[str, str]
    console_output: str
    console_truncated: bool
    scope_boundaries: dict[str, Any]
    is_shipped_default_manifest: bool = False

    def to_dict(self, *, include_console: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest_name": self.manifest_name,
            "is_shipped_default_manifest": self.is_shipped_default_manifest,
            "integrity_vs_trust_note": INTEGRITY_VS_TRUST_NOTE,
            "execution_mode": self.execution_mode,
            "qemu_binary": self.qemu_binary,
            "qemu_command": list(self.qemu_command),
            "cpu_model": self.cpu_model,
            "memory_mb": self.memory_mb,
            "smp": self.smp,
            "qemu_exit_code": self.qemu_exit_code,
            "timed_out": self.timed_out,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "checks": dict(self.checks),
            "failures": list(self.failures),
            "overall_passed": self.overall_passed,
            "guest_fields": dict(self.guest_fields),
            "verified_member_digests": dict(self.verified_member_digests),
            "console_truncated": self.console_truncated,
            "scope_boundaries": dict(self.scope_boundaries),
            "contains_test_only_smoke_units": True,
            "contains_static_test_machine_id": True,
            "suitable_for_device_deployment": False,
            "deployment_warning": NON_DEPLOYMENT_TEST_NOTICE,
            "boot_ready": False,
        }
        if include_console:
            payload["console_output"] = self.console_output
        return payload


@dataclass(frozen=True)
class _VerifiedGuestBundle:
    entries: tuple[Any, ...]
    extracted_files: tuple[str, ...]
    verified_member_digests: dict[str, str]
    frico_unit_files: tuple[str, ...]


def _require_nonempty_str(mapping: dict[str, Any], key: str, context: str) -> str:
    if key not in mapping:
        raise SystemdVmError(f"{context} missing required field {key!r}")
    val = mapping[key]
    if not isinstance(val, str) or not val.strip():
        raise SystemdVmError(f"{context} field {key!r} must be a non-empty string, got {val!r}")
    return val.strip()


def _optional_str(mapping: dict[str, Any], key: str, context: str, default: str = "") -> str:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, str):
        raise SystemdVmError(f"{context} field {key!r} must be a string, got {val!r}")
    return val


def _require_positive_int(mapping: dict[str, Any], key: str, context: str) -> int:
    if key not in mapping:
        raise SystemdVmError(f"{context} missing required field {key!r}")
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise SystemdVmError(f"{context} field {key!r} must be a positive integer, got {val!r}")
    return val


def _optional_bool(mapping: dict[str, Any], key: str, context: str, default: bool = False) -> bool:
    if key not in mapping:
        return default
    val = mapping[key]
    if not isinstance(val, bool):
        raise SystemdVmError(f"{context} field {key!r} must be a boolean, got {val!r}")
    return val


def _validate_sha256(value: Any, label: str) -> str:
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


def _validate_foss_license_expr(context: str, raw_expr: Any) -> str:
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
        raise SystemdVmError(f"{context} carries disallowed non-FOSS/custom license {expr!r}")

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
                raise SystemdVmError(f"{context} has malformed compound license {expr!r}")
            c_status, c_unambiguous = evaluate_license_status([c])
            if c_status == LICENSE_STATUS_PROPRIETARY:
                raise SystemdVmError(f"{context} carries proprietary license clause {c!r}")
            if not c_unambiguous and c.lower() not in RECOGNIZED_PROFILE_FOSS_LICENSES:
                raise SystemdVmError(
                    f"{context} carries unrecognized or ambiguous license clause {c!r} in {expr!r}"
                )
        return expr

    raise SystemdVmError(f"{context} carries unrecognized or ambiguous license {expr!r}")


def _validate_foss_package_policy(name: str, raw_licenses: Any) -> tuple[str, ...]:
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
        is_shipped_default = manifest_path.resolve() == DEFAULT_SYSTEMD_MANIFEST_PATH.resolve()
    except OSError:
        is_shipped_default = False

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SystemdVmError(f"Failed to read systemd manifest {manifest_path}: {exc}") from exc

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
        provenance=_optional_str(kernel_raw, "provenance", "Kernel", default="unspecified"),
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
        filename = _validate_safe_filename(_require_nonempty_str(entry, "filename", ctx), ctx)
        if filename in seen_pkg_filenames:
            raise SystemdVmError(f"Duplicate package filename in manifest: {filename!r}")
        seen_pkg_filenames.add(filename)
        url = _require_nonempty_str(entry, "url", ctx)
        size = _require_positive_int(entry, "size", ctx)
        packager = _optional_str(entry, "packager", ctx, default="")
        overpressure_lock_match = _optional_bool(
            entry, "overpressure_lock_match", ctx, default=False
        )

        raw_extract = entry.get("extract_files")
        if not isinstance(raw_extract, list) or not raw_extract:
            raise SystemdVmError(f"{ctx} 'extract_files' must be a non-empty string list")
        extract_files: list[str] = []
        seen_pkg_extract: set[str] = set()
        for rel in raw_extract:
            if not isinstance(rel, str):
                raise SystemdVmError(f"{ctx} 'extract_files' contains non-string entry: {rel!r}")
            safe_rel = _validate_safe_relpath(rel, ctx)
            if safe_rel in seen_pkg_extract:
                raise SystemdVmError(f"{ctx} lists duplicate extract_files entry {safe_rel!r}")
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
        raise SystemdVmError("Manifest missing required 'expected_member_digests' object")
    digests_raw = raw["expected_member_digests"]
    if not isinstance(digests_raw, dict) or not digests_raw:
        raise SystemdVmError("Manifest 'expected_member_digests' must be a non-empty object")

    member_digests: dict[str, SystemdMemberDigestSpec] = {}
    for member_path, spec in digests_raw.items():
        if not isinstance(member_path, str):
            raise SystemdVmError(f"Invalid non-string member digest key: {member_path!r}")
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

    missing_critical = [p for p in REQUIRED_CRITICAL_MEMBER_PATHS if p not in member_digests]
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


def _verify_systemd_packages(
    manifest: SystemdManifest,
    inputs_dir: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Verify exact sizes and SHA-256 digests of all pinned FOSS packages offline."""
    vm_manifest, _ = _import_vm_helpers()
    errors: list[str] = []
    verified: list[dict[str, Any]] = []

    for pkg in manifest.packages:
        pkg_path = vm_manifest.resolve_input_file(
            inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
        )
        if pkg_path is None:
            errors.append(f"Missing FOSS package {pkg.filename!r} under {inputs_dir}")
            continue
        size, digest = vm_manifest.sha256_file(pkg_path)
        pkg_ok = True
        if size != pkg.size:
            errors.append(
                f"Package size mismatch for {pkg.filename}: got {size}, expected {pkg.size}"
            )
            pkg_ok = False
        if digest != pkg.sha256:
            errors.append(
                f"Package SHA-256 mismatch for {pkg.filename}: got {digest}, expected {pkg.sha256}"
            )
            pkg_ok = False
        if pkg_ok:
            verified.append(
                {
                    "role": "foss_package",
                    "name": f"{pkg.name}-{pkg.version}",
                    "repo": pkg.repo,
                    "path": str(pkg_path),
                    "size": size,
                    "sha256": digest,
                    "pinned": True,
                    "overpressure_lock_match": (
                        pkg.overpressure_lock_match if manifest.is_shipped_default else False
                    ),
                }
            )
    return verified, errors


def verify_systemd_inputs(
    manifest: SystemdManifest,
    inputs_dir: Path,
    *,
    kernel_override: Path | None = None,
    allow_unpinned_kernel: bool = False,
) -> SystemdInputVerificationReport:
    """Verify kernel Image header and all pinned FOSS package SHA-256 digests offline."""
    vm_manifest, _ = _import_vm_helpers()

    errors: list[str] = []
    verified: list[dict[str, Any]] = []
    kernel_header_dict: dict[str, Any] | None = None

    if kernel_override is not None:
        kernel_path: Path | None = kernel_override
    else:
        kernel_path = vm_manifest.resolve_input_file(
            inputs_dir, manifest.kernel.filename, ("kernel",)
        )

    if kernel_path is None or not kernel_path.is_file():
        errors.append(
            f"Missing kernel input {manifest.kernel.filename!r} under {inputs_dir} (or --kernel path)"
        )
    else:
        try:
            kinfo = vm_manifest.inspect_arm64_kernel_image(kernel_path)
        except vm_manifest.ManifestError as exc:
            errors.append(str(exc))
        else:
            kernel_header_dict = {
                "path": kinfo.path,
                "size": kinfo.size,
                "little_endian": kinfo.little_endian,
                "page_size_hint": kinfo.page_size_hint,
                "image_size": kinfo.image_size,
                "sha256": kinfo.sha256,
            }
            kernel_ok = True
            pinned = (
                kinfo.size == manifest.kernel.size and kinfo.sha256 == manifest.kernel.sha256
            )
            if not allow_unpinned_kernel:
                if kinfo.size != manifest.kernel.size:
                    errors.append(
                        f"Kernel size mismatch for {kernel_path.name}: got {kinfo.size}, "
                        f"expected {manifest.kernel.size}"
                    )
                    kernel_ok = False
                if kinfo.sha256 != manifest.kernel.sha256:
                    errors.append(
                        f"Kernel SHA-256 mismatch for {kernel_path.name}: got {kinfo.sha256}, "
                        f"expected {manifest.kernel.sha256}"
                    )
                    kernel_ok = False
            if kernel_ok:
                verified.append(
                    {
                        "role": "kernel",
                        "name": manifest.kernel.id,
                        "path": str(kernel_path),
                        "size": kinfo.size,
                        "sha256": kinfo.sha256,
                        "pinned": pinned,
                        "provenance": manifest.kernel.provenance,
                    }
                )

    pkg_verified, pkg_errors = _verify_systemd_packages(manifest, inputs_dir)
    verified.extend(pkg_verified)
    errors.extend(pkg_errors)

    return SystemdInputVerificationReport(
        manifest_name=manifest.name,
        passed=len(errors) == 0,
        kernel_path=str(kernel_path) if kernel_path is not None else None,
        kernel_header=kernel_header_dict,
        verified_inputs=tuple(verified),
        errors=tuple(errors),
        is_shipped_default_manifest=manifest.is_shipped_default,
    )


# Original MIT-licensed Frico systemd verification units and scripts.
# NON-DEPLOYMENT VERIFICATION ARTIFACTS: auto-poweroff isolated QEMU test target only.
FRICO_SMOKE_TARGET = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU smoke target only (auto-powers off).
[Unit]
Description=Frico Steam Frame FOSS systemd PID 1 Verification Target
Requires=basic.target
After=basic.target
Wants=frico-steamframe-ok.service frico-steamframe-deliberate-fail.service frico-steamframe-report.service
AllowIsolate=yes
"""

FRICO_OK_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU smoke probe service.
[Unit]
Description=Frico Steam Frame Probe Service (Expected Success)
After=basic.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/libexec/frico/frico-steamframe-ok.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_FAIL_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: deliberate failure service (exit 42) for PID 1 testing.
[Unit]
Description=Frico Steam Frame Probe Service (Deliberate Failure rc=42)
After=basic.target frico-steamframe-ok.service

[Service]
Type=oneshot
ExecStart=/usr/libexec/frico/frico-steamframe-fail.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_REPORT_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: reports unit states and triggers QEMU poweroff.
[Unit]
Description=Frico Steam Frame Status Reporter and Clean Poweroff
After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service
SuccessAction=poweroff
FailureAction=poweroff

[Service]
Type=oneshot
ExecStart=/usr/libexec/frico/frico-steamframe-report.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_OK_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: verifies AArch64 Steam Frame systemd PID 1 runtime.
set -u
export PATH=/usr/bin:/bin

echo "FRICO_SF_OK_SERVICE_START=1"
echo "FRICO_SF_UNAME_S=$(/usr/bin/uname -s)"
echo "FRICO_SF_UNAME_M=$(/usr/bin/uname -m)"
echo "FRICO_SF_UNAME_R=$(/usr/bin/uname -r)"
echo "FRICO_SF_PAGESIZE=$(/usr/bin/getconf PAGESIZE)"
echo "FRICO_SF_LONG_BIT=$(/usr/bin/getconf LONG_BIT)"
echo "FRICO_SF_GLIBC_CONF=$(/usr/bin/getconf GNU_LIBC_VERSION)"
echo "FRICO_SF_BASH_VERSION=$BASH_VERSION"

pid1_comm=""
if [ -r /proc/1/comm ]; then
    IFS= read -r pid1_comm < /proc/1/comm || pid1_comm=""
fi
echo "FRICO_SF_PID1_COMM=$pid1_comm"
pid1_exe=$(/usr/bin/readlink /proc/1/exe 2>/dev/null || true)
echo "FRICO_SF_PID1_EXE=$pid1_exe"

os_id=""
os_codename=""
if [ -r /etc/os-release ]; then
    while IFS= read -r line; do
        case "$line" in
            ID=*) os_id="${line#ID=}" ;;
            VERSION_CODENAME=*) os_codename="${line#VERSION_CODENAME=}" ;;
        esac
    done < /etc/os-release
fi
echo "FRICO_SF_OS_ID=$os_id"
echo "FRICO_SF_OS_CODENAME=$os_codename"

sc_ver=$(/usr/bin/systemctl --version 2>/dev/null | /usr/bin/head -n 1 || true)
echo "FRICO_SF_SYSTEMCTL_VERSION=$sc_ver"

systemd_sha=$(/usr/bin/sha256sum /usr/lib/systemd/systemd)
libsystemd_sha=$(/usr/bin/sha256sum /usr/lib/libsystemd.so.0.40.0)
libc_sha=$(/usr/bin/sha256sum /usr/lib/libc.so.6)
echo "FRICO_SF_SYSTEMD_SHA256=${systemd_sha%% *}"
echo "FRICO_SF_LIBSYSTEMD_SHA256=${libsystemd_sha%% *}"
echo "FRICO_SF_LIBC_SHA256=${libc_sha%% *}"

echo "FRICO_SF_OK_SERVICE_RAN=1"
exit 0
"""

FRICO_FAIL_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: deliberately exits 42 to verify PID 1 failure handling.
set -u
export PATH=/usr/bin:/bin

echo "FRICO_SF_FAIL_SERVICE_RAN=1"
echo "FRICO_SF_FAIL_SERVICE_INTENDED_RC=42"
exit 42
"""

FRICO_REPORT_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: queries live PID 1 unit states before SuccessAction=poweroff.
set -u
export PATH=/usr/bin:/bin

ok_is_active=$(/usr/bin/systemctl is-active frico-steamframe-ok.service 2>/dev/null || true)
ok_active=$(/usr/bin/systemctl show -p ActiveState --value frico-steamframe-ok.service 2>/dev/null || true)
ok_sub=$(/usr/bin/systemctl show -p SubState --value frico-steamframe-ok.service 2>/dev/null || true)
ok_result=$(/usr/bin/systemctl show -p Result --value frico-steamframe-ok.service 2>/dev/null || true)
ok_status=$(/usr/bin/systemctl show -p ExecMainStatus --value frico-steamframe-ok.service 2>/dev/null || true)

fail_is_failed=$(/usr/bin/systemctl is-failed frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_active=$(/usr/bin/systemctl show -p ActiveState --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_sub=$(/usr/bin/systemctl show -p SubState --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_result=$(/usr/bin/systemctl show -p Result --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_status=$(/usr/bin/systemctl show -p ExecMainStatus --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)

sys_state=$(/usr/bin/systemctl is-system-running 2>/dev/null || true)

echo "FRICO_SF_OK_IS_ACTIVE=$ok_is_active"
echo "FRICO_SF_OK_ACTIVE_STATE=$ok_active"
echo "FRICO_SF_OK_SUB_STATE=$ok_sub"
echo "FRICO_SF_OK_RESULT=$ok_result"
echo "FRICO_SF_OK_EXIT_STATUS=$ok_status"

echo "FRICO_SF_FAIL_IS_FAILED=$fail_is_failed"
echo "FRICO_SF_FAIL_ACTIVE_STATE=$fail_active"
echo "FRICO_SF_FAIL_SUB_STATE=$fail_sub"
echo "FRICO_SF_FAIL_RESULT=$fail_result"
echo "FRICO_SF_FAIL_EXIT_STATUS=$fail_status"

echo "FRICO_SF_SYSTEM_STATE=$sys_state"
echo "FRICO_SF_REPORT_COMPLETE=1"
echo "FRICO_SF_SHUTDOWN_REQUEST=1"
exit 0
"""

MINIMAL_NSSWITCH_CONF = """# SPDX-License-Identifier: MIT
# Minimal files-only NSS configuration for isolated QEMU verification guests.
passwd: files
group: files
shadow: files
hosts: files
"""

BASE_GUEST_DIRS: tuple[str, ...] = (
    "usr",
    "usr/bin",
    "usr/lib",
    "usr/lib/systemd",
    "usr/lib/systemd/system",
    "usr/libexec",
    "usr/libexec/frico",
    "etc",
    "etc/systemd",
    "etc/systemd/system",
    "dev",
    "proc",
    "sys",
    "tmp",
    "run",
    "var",
    "var/tmp",
    "root",
)


def build_frico_systemd_unit_entries() -> list[Any]:
    """Return modular CpioEntry objects for the non-deployment Frico smoke target, services, and scripts.

    NON-DEPLOYMENT ARTIFACTS: these units link ``default.target`` to an auto-poweroff
    verification target and include a deliberate failure service (``exit 42``). Do not
    mistake them for device deployment configuration.
    """
    _, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry
    return [
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-smoke.target",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_SMOKE_TARGET.encode("utf-8"),
        ),
        CpioEntry(
            path="etc/systemd/system/default.target",
            mode=stat.S_IFLNK | 0o777,
            data=b"frico-steamframe-smoke.target",
        ),
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-ok.service",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_OK_SERVICE.encode("utf-8"),
        ),
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-deliberate-fail.service",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_FAIL_SERVICE.encode("utf-8"),
        ),
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-report.service",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_REPORT_SERVICE.encode("utf-8"),
        ),
        CpioEntry(
            path="usr/libexec/frico/frico-steamframe-ok.sh",
            mode=stat.S_IFREG | 0o755,
            data=FRICO_OK_SCRIPT.encode("utf-8"),
        ),
        CpioEntry(
            path="usr/libexec/frico/frico-steamframe-fail.sh",
            mode=stat.S_IFREG | 0o755,
            data=FRICO_FAIL_SCRIPT.encode("utf-8"),
        ),
        CpioEntry(
            path="usr/libexec/frico/frico-steamframe-report.sh",
            mode=stat.S_IFREG | 0o755,
            data=FRICO_REPORT_SCRIPT.encode("utf-8"),
        ),
    ]


def collect_systemd_userspace_entries(
    manifest: SystemdManifest,
    inputs_dir: Path,
) -> tuple[list[Any], dict[str, str]]:
    """Extract allowlisted FOSS files from verified packages and check member digests + AArch64 ELF."""
    vm_manifest, vm_initramfs = _import_vm_helpers()

    extracted: list[Any] = []
    seen_paths: set[str] = set()
    verified_members: dict[str, str] = {}

    for pkg in manifest.packages:
        pkg_path = vm_manifest.resolve_input_file(
            inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
        )
        if pkg_path is None:
            raise SystemdVmError(f"Package {pkg.filename} missing during extraction")
        try:
            pkg_entries = vm_initramfs.extract_allowlisted_entries(pkg_path, pkg.extract_files)
        except vm_initramfs.InitramfsError as exc:
            raise SystemdVmError(str(exc)) from exc

        for entry in pkg_entries:
            if entry.path in seen_paths:
                raise SystemdVmError(f"Duplicate extracted guest path: {entry.path}")
            seen_paths.add(entry.path)
            digest_spec = manifest.expected_member_digests.get(entry.path)
            if digest_spec is not None:
                if not stat.S_ISREG(entry.mode):
                    raise SystemdVmError(f"Expected regular file for verified member {entry.path}")
                actual_sha = hashlib.sha256(entry.data).hexdigest()
                if actual_sha != digest_spec.sha256:
                    raise SystemdVmError(
                        f"Extracted member SHA-256 mismatch for {entry.path}: "
                        f"got {actual_sha}, expected {digest_spec.sha256}"
                    )
                if digest_spec.require_aarch64_elf:
                    try:
                        vm_manifest.validate_aarch64_elf_bytes(entry.data, entry.path)
                    except vm_manifest.ManifestError as exc:
                        raise SystemdVmError(str(exc)) from exc
                verified_members[entry.path] = actual_sha
            extracted.append(entry)

    missing_checks = set(manifest.expected_member_digests.keys()) - set(verified_members.keys())
    if missing_checks:
        raise SystemdVmError(
            "Manifest expected_member_digests were not present in extracted files: "
            + ", ".join(sorted(missing_checks))
        )
    return extracted, verified_members


def _merge_entries_deterministically(entries: list[Any]) -> list[Any]:
    """Deduplicate directory entries and reject duplicate non-directory or type-conflicting paths."""
    _, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry

    dirs: set[str] = set(BASE_GUEST_DIRS)
    non_dirs: dict[str, Any] = {}

    for entry in entries:
        if stat.S_ISDIR(entry.mode):
            if entry.path in non_dirs:
                raise SystemdVmError(f"Path conflict between directory and non-directory: {entry.path}")
            dirs.add(entry.path)
        else:
            if entry.path in non_dirs:
                raise SystemdVmError(f"Duplicate guest path across layers: {entry.path}")
            if entry.path in dirs:
                raise SystemdVmError(f"Path conflict between directory and non-directory: {entry.path}")
            non_dirs[entry.path] = entry

    for path in list(non_dirs.keys()) + list(dirs):
        parts = path.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent in non_dirs and not stat.S_ISLNK(non_dirs[parent].mode):
                raise SystemdVmError(f"Parent path conflicts with non-directory entry: {parent}")
            if parent not in non_dirs:
                dirs.add(parent)

    merged: list[Any] = [CpioEntry(path=d, mode=stat.S_IFDIR | 0o755) for d in sorted(dirs)]
    merged.extend(non_dirs[p] for p in sorted(non_dirs))
    return merged


def _build_verified_guest_bundle(
    manifest: SystemdManifest,
    inputs_dir: Path,
    *,
    include_smoke_units: bool = True,
    include_test_machine_id: bool = True,
    verify_packages: bool = True,
) -> _VerifiedGuestBundle:
    """Verify packages and build devtmpfs-ready guest CpioEntry items (no kernel, no char devices)."""
    _, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry

    if verify_packages:
        _, pkg_errors = _verify_systemd_packages(manifest, inputs_dir)
        if pkg_errors:
            raise SystemdVmError(
                "FOSS package integrity verification failed: " + "; ".join(pkg_errors)
            )

    extracted, verified_members = collect_systemd_userspace_entries(manifest, inputs_dir)
    unit_entries = build_frico_systemd_unit_entries() if include_smoke_units else []

    base_settings: list[Any] = [
        CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
        CpioEntry(path="sbin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
        CpioEntry(path="usr/sbin", mode=stat.S_IFLNK | 0o777, data=b"bin"),
        CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        CpioEntry(path="lib64", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        CpioEntry(path="var/run", mode=stat.S_IFLNK | 0o777, data=b"../run"),
        CpioEntry(path="etc/os-release", mode=stat.S_IFLNK | 0o777, data=b"../usr/lib/os-release"),
        CpioEntry(
            path="etc/hostname",
            mode=stat.S_IFREG | 0o644,
            data=b"frico-steamframe-vm\n",
        ),
        CpioEntry(
            path="etc/nsswitch.conf",
            mode=stat.S_IFREG | 0o644,
            data=MINIMAL_NSSWITCH_CONF.encode("utf-8"),
        ),
    ]
    if include_test_machine_id:
        # Synthetic static test-only machine-id; never valid for deployed hardware.
        base_settings.append(
            CpioEntry(
                path="etc/machine-id",
                mode=stat.S_IFREG | 0o444,
                data=DETERMINISTIC_TEST_MACHINE_ID.encode("ascii"),
            )
        )

    merged = _merge_entries_deterministically(base_settings + extracted + unit_entries)
    return _VerifiedGuestBundle(
        entries=tuple(merged),
        extracted_files=tuple(sorted(e.path for e in extracted)),
        verified_member_digests=verified_members,
        frico_unit_files=tuple(sorted(e.path for e in unit_entries)),
    )


def verified_systemd_guest_entries(
    manifest: SystemdManifest,
    inputs_dir: Path,
    *,
    include_smoke_units: bool = True,
    include_test_machine_id: bool = True,
) -> list[Any]:
    """Verify all package hashes and return devtmpfs-ready ``CpioEntry`` objects for the systemd guest.

    Designed for integration into ext4 rootfs or composite QEMU runs (e.g., booting with the
    PICO 4 kernel where ``devtmpfs`` populates ``/dev``):
    - Verifies exact size + SHA-256 of every package in ``manifest.packages``, plus all
      ``expected_member_digests`` and AArch64 ELF headers.
    - Does NOT require the Debian virt kernel file.
    - Emits NO character-device nodes (no ``dev/console`` or ``dev/null``).

    Non-deployment warning: ``include_smoke_units=True`` installs auto-poweroff test units as
    ``etc/systemd/system/default.target`` and ``include_test_machine_id=True`` writes a static
    synthetic test ``etc/machine-id``. Neither is valid device deployment configuration.
    """
    bundle = _build_verified_guest_bundle(
        manifest,
        inputs_dir,
        include_smoke_units=include_smoke_units,
        include_test_machine_id=include_test_machine_id,
        verify_packages=True,
    )
    return list(bundle.entries)


def build_systemd_initramfs(
    manifest: SystemdManifest,
    inputs_dir: Path,
    output_path: Path,
    *,
    kernel_override: Path | None = None,
    allow_unpinned_kernel: bool = False,
    extra_entries: tuple[Any, ...] = (),
) -> SystemdInitramfsReport:
    """Verify kernel + package inputs offline and assemble a deterministic newc cpio.gz initramfs."""
    vm_manifest, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry

    verification = verify_systemd_inputs(
        manifest,
        inputs_dir,
        kernel_override=kernel_override,
        allow_unpinned_kernel=allow_unpinned_kernel,
    )
    if not verification.passed:
        raise SystemdVmError(
            "Input integrity verification failed before initramfs build: "
            + "; ".join(verification.errors)
        )

    bundle = _build_verified_guest_bundle(
        manifest,
        inputs_dir,
        include_smoke_units=True,
        include_test_machine_id=True,
        verify_packages=False,
    )

    initramfs_dev_nodes = [
        CpioEntry(path="dev/console", mode=stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
        CpioEntry(path="dev/null", mode=stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3),
    ]
    all_entries = _merge_entries_deterministically(
        list(bundle.entries) + initramfs_dev_nodes + list(extra_entries)
    )

    cpio_bytes = vm_initramfs.encode_cpio_newc(all_entries)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists() or output_path.is_symlink():
        raise SystemdVmError(f"Output path already exists (refusing to overwrite): {output_path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(output_path, flags, 0o600)
    except OSError as exc:
        raise SystemdVmError(f"Cannot create initramfs output {output_path}: {exc}") from exc
    with os.fdopen(fd, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=0) as gz:
            gz.write(cpio_bytes)

    size, digest = vm_manifest.sha256_file(output_path)
    return SystemdInitramfsReport(
        manifest_name=manifest.name,
        output_path=str(output_path),
        size=size,
        sha256=digest,
        entry_count=len(all_entries),
        extracted_files=bundle.extracted_files,
        verified_member_digests=bundle.verified_member_digests,
        frico_unit_files=bundle.frico_unit_files,
        is_shipped_default_manifest=manifest.is_shipped_default,
    )


def build_systemd_qemu_command(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initramfs_path: Path,
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
) -> list[str]:
    """Build a strictly isolated, network-free, headless qemu-system-aarch64 command."""
    if cpu not in ALLOWED_CPUS:
        raise SystemdVmError(f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}")
    if not (256 <= memory_mb <= 1024):
        raise SystemdVmError(f"memory_mb must be between 256 and 1024, got {memory_mb}")
    if not (1 <= smp <= 4):
        raise SystemdVmError(f"smp must be between 1 and 4, got {smp}")

    append_cmdline = (
        "console=ttyAMA0,115200 panic=-1 "
        "rdinit=/usr/lib/systemd/systemd "
        "systemd.unit=frico-steamframe-smoke.target "
        "systemd.log_target=console systemd.log_level=info "
        "systemd.show_status=true systemd.crash_reboot=no"
    )
    return [
        qemu_bin,
        "-machine",
        "virt",
        "-cpu",
        cpu,
        "-smp",
        str(smp),
        "-m",
        f"{memory_mb}M",
        "-nodefaults",
        "-nographic",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel_path),
        "-initrd",
        str(initramfs_path),
        "-append",
        append_cmdline,
    ]


def parse_systemd_console(
    console_text: str,
    *,
    systemd_banner_substring: str = "systemd 257.7-2.2-arch running in system mode",
    truncated: bool = False,
) -> ParsedSystemdConsole:
    """Parse structured FRICO_SF_* markers, systemd PID 1 banner, and kernel poweroff."""
    fields: dict[str, str] = {}
    systemd_banner_seen = False
    kernel_poweroff_seen = False

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        if systemd_banner_substring and systemd_banner_substring in line:
            systemd_banner_seen = True
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        marker_idx = line.find("FRICO_SF_")
        if marker_idx != -1:
            candidate = line[marker_idx:]
            if "=" in candidate:
                key, value = candidate.split("=", 1)
                if re.fullmatch(r"FRICO_SF_[A-Z0-9_]+", key):
                    fields[key] = value.strip()

    return ParsedSystemdConsole(
        fields=fields,
        systemd_banner_seen=systemd_banner_seen,
        kernel_poweroff_seen=kernel_poweroff_seen,
        truncated=truncated,
    )


def evaluate_systemd_console(
    manifest: SystemdManifest,
    parsed: ParsedSystemdConsole,
    *,
    qemu_exit_code: int | None,
    timed_out: bool,
    check_kernel_prefix: bool = True,
) -> tuple[dict[str, bool], tuple[str, ...]]:
    """Evaluate all required PID 1, AArch64, service-success, deliberate-fail, and shutdown checks.

    Callers running under a separately verified kernel (such as the PICO 4 kernel on
    ``qemu-system-aarch64 -machine virt,gic-version=3``) pass ``check_kernel_prefix=False``
    so only ``kernel_version_prefix`` is delegated to the caller while all 18 userspace,
    PID 1, critical member digest, service, and clean poweroff checks remain enforced.
    """
    facts = manifest.expected_guest_facts
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []

    def _record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    _record("not_timed_out", not timed_out, "QEMU guest boot exceeded wall-clock timeout")
    _record(
        "clean_qemu_exit",
        qemu_exit_code == 0,
        f"Expected QEMU exit code 0, got {qemu_exit_code!r}",
    )
    _record(
        "kernel_poweroff_observed",
        parsed.kernel_poweroff_seen,
        "Did not observe Linux kernel 'reboot: Power down' during clean systemd poweroff",
    )
    _record(
        "systemd_pid1_banner_observed",
        parsed.systemd_banner_seen,
        f"Missing systemd PID 1 banner containing {facts.get('systemd_banner_substring')!r}",
    )

    _record(
        "uname_linux_aarch64",
        f.get("FRICO_SF_UNAME_S") == facts.get("uname_s", "Linux")
        and f.get("FRICO_SF_UNAME_M") == facts.get("uname_m", "aarch64"),
        f"Expected Linux/aarch64, got {f.get('FRICO_SF_UNAME_S')!r}/{f.get('FRICO_SF_UNAME_M')!r}",
    )
    if check_kernel_prefix and manifest.kernel.expected_uname_r_prefix:
        _record(
            "kernel_version_prefix",
            f.get("FRICO_SF_UNAME_R", "").startswith(manifest.kernel.expected_uname_r_prefix),
            f"Expected uname -r prefix {manifest.kernel.expected_uname_r_prefix!r}, "
            f"got {f.get('FRICO_SF_UNAME_R')!r}",
        )
    _record(
        "pagesize_4096",
        f.get("FRICO_SF_PAGESIZE") == str(facts.get("pagesize", 4096)),
        f"Expected PAGESIZE={facts.get('pagesize', 4096)}, got {f.get('FRICO_SF_PAGESIZE')!r}",
    )
    _record(
        "long_bit_64",
        f.get("FRICO_SF_LONG_BIT") == str(facts.get("long_bit", 64)),
        f"Expected LONG_BIT={facts.get('long_bit', 64)}, got {f.get('FRICO_SF_LONG_BIT')!r}",
    )
    _record(
        "glibc_matches",
        f.get("FRICO_SF_GLIBC_CONF") == str(facts.get("glibc_conf", "glibc 2.42")),
        f"Expected GNU_LIBC_VERSION={facts.get('glibc_conf')!r}, got {f.get('FRICO_SF_GLIBC_CONF')!r}",
    )
    _record(
        "os_release_steamos_holo",
        f.get("FRICO_SF_OS_ID") == str(facts.get("os_release_id", "steamos"))
        and f.get("FRICO_SF_OS_CODENAME") == str(facts.get("os_release_codename", "holo")),
        f"Expected os-release steamos/holo, got {f.get('FRICO_SF_OS_ID')!r}/{f.get('FRICO_SF_OS_CODENAME')!r}",
    )
    _record(
        "pid1_comm_systemd",
        f.get("FRICO_SF_PID1_COMM") == str(facts.get("pid1_comm", "systemd")),
        f"Expected /proc/1/comm == 'systemd', got {f.get('FRICO_SF_PID1_COMM')!r}",
    )
    _record(
        "pid1_exe_usr_lib_systemd",
        f.get("FRICO_SF_PID1_EXE") == str(facts.get("pid1_exe", "/usr/lib/systemd/systemd")),
        f"Expected /proc/1/exe == '/usr/lib/systemd/systemd', got {f.get('FRICO_SF_PID1_EXE')!r}",
    )
    expected_sc_sub = str(facts.get("systemctl_version_substring", "257.7-2.2-arch"))
    _record(
        "systemctl_version_matches",
        expected_sc_sub in f.get("FRICO_SF_SYSTEMCTL_VERSION", ""),
        f"Expected systemctl --version containing {expected_sc_sub!r}, "
        f"got {f.get('FRICO_SF_SYSTEMCTL_VERSION')!r}",
    )

    digest_mismatches: list[str] = []
    verified_critical = 0
    for field_key, member_path in REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS:
        spec = manifest.expected_member_digests.get(member_path)
        if spec is None:
            digest_mismatches.append(
                f"{member_path}: missing required expected_member_digests pin in manifest"
            )
            continue
        actual = f.get(field_key, "")
        if actual != spec.sha256:
            digest_mismatches.append(f"{member_path}: got {actual!r}, expected {spec.sha256}")
        else:
            verified_critical += 1
    _record(
        "guest_member_digests_match",
        len(digest_mismatches) == 0
        and verified_critical == len(REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS),
        "; ".join(digest_mismatches) or "ok",
    )

    _record(
        "ok_service_ran",
        f.get("FRICO_SF_OK_SERVICE_RAN") == "1",
        f"Expected FRICO_SF_OK_SERVICE_RAN=1, got {f.get('FRICO_SF_OK_SERVICE_RAN')!r}",
    )
    _record(
        "ok_service_verified_success",
        f.get("FRICO_SF_OK_IS_ACTIVE") == "active"
        and f.get("FRICO_SF_OK_ACTIVE_STATE") == "active"
        and f.get("FRICO_SF_OK_SUB_STATE") == "exited"
        and f.get("FRICO_SF_OK_RESULT") == "success"
        and f.get("FRICO_SF_OK_EXIT_STATUS") == "0",
        "Expected ok service active/exited/success/rc=0, got "
        f"is-active={f.get('FRICO_SF_OK_IS_ACTIVE')!r} "
        f"ActiveState={f.get('FRICO_SF_OK_ACTIVE_STATE')!r} "
        f"SubState={f.get('FRICO_SF_OK_SUB_STATE')!r} "
        f"Result={f.get('FRICO_SF_OK_RESULT')!r} "
        f"ExecMainStatus={f.get('FRICO_SF_OK_EXIT_STATUS')!r}",
    )

    expected_fail_rc = str(facts.get("deliberate_fail_exit_code", 42))
    _record(
        "deliberate_fail_service_ran",
        f.get("FRICO_SF_FAIL_SERVICE_RAN") == "1",
        f"Expected FRICO_SF_FAIL_SERVICE_RAN=1, got {f.get('FRICO_SF_FAIL_SERVICE_RAN')!r}",
    )
    _record(
        "deliberate_fail_service_verified_failed",
        f.get("FRICO_SF_FAIL_IS_FAILED") == "failed"
        and f.get("FRICO_SF_FAIL_ACTIVE_STATE") == "failed"
        and f.get("FRICO_SF_FAIL_SUB_STATE") == "failed"
        and f.get("FRICO_SF_FAIL_RESULT") == "exit-code"
        and f.get("FRICO_SF_FAIL_EXIT_STATUS") == expected_fail_rc,
        f"Expected deliberate-fail service failed/failed/exit-code/rc={expected_fail_rc}, got "
        f"is-failed={f.get('FRICO_SF_FAIL_IS_FAILED')!r} "
        f"ActiveState={f.get('FRICO_SF_FAIL_ACTIVE_STATE')!r} "
        f"SubState={f.get('FRICO_SF_FAIL_SUB_STATE')!r} "
        f"Result={f.get('FRICO_SF_FAIL_RESULT')!r} "
        f"ExecMainStatus={f.get('FRICO_SF_FAIL_EXIT_STATUS')!r}",
    )
    _record(
        "shutdown_requested",
        f.get("FRICO_SF_REPORT_COMPLETE") == "1" and f.get("FRICO_SF_SHUTDOWN_REQUEST") == "1",
        "Did not observe FRICO_SF_REPORT_COMPLETE=1 and FRICO_SF_SHUTDOWN_REQUEST=1",
    )

    return checks, tuple(failures)


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            return
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def run_systemd_boot_probe(
    manifest: SystemdManifest,
    *,
    inputs_dir: Path,
    kernel_override: Path | None = None,
    allow_unpinned_kernel: bool = False,
    qemu_bin: str = "qemu-system-aarch64",
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
    timeout_sec: float = 120.0,
    extra_entries: tuple[Any, ...] = (),
) -> SystemdBootReport:
    """Verify inputs offline, build temporary initramfs, boot isolated QEMU systemd PID 1, and clean up."""
    if not (10.0 <= timeout_sec <= 300.0):
        raise SystemdVmError(f"timeout_sec must be between 10 and 300, got {timeout_sec}")

    resolved_qemu = shutil.which(qemu_bin)
    if resolved_qemu is None:
        raise SystemdVmError(f"QEMU binary {qemu_bin!r} not found in PATH")

    verification = verify_systemd_inputs(
        manifest,
        inputs_dir,
        kernel_override=kernel_override,
        allow_unpinned_kernel=allow_unpinned_kernel,
    )
    if not verification.passed or verification.kernel_path is None:
        raise SystemdVmError(
            "Offline input verification failed: " + "; ".join(verification.errors)
        )

    kernel_path = Path(verification.kernel_path)
    check_kernel_prefix = not allow_unpinned_kernel

    with tempfile.TemporaryDirectory(prefix="frico-sf-systemd-") as tmp_dir:
        initramfs_path = Path(tmp_dir) / "frico-steamframe-systemd.cpio.gz"
        build_report = build_systemd_initramfs(
            manifest,
            inputs_dir,
            initramfs_path,
            kernel_override=kernel_override,
            allow_unpinned_kernel=allow_unpinned_kernel,
            extra_entries=extra_entries,
        )

        cmd = build_systemd_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=kernel_path,
            initramfs_path=initramfs_path,
            cpu=cpu,
            memory_mb=memory_mb,
            smp=smp,
        )

        t0 = time.monotonic()
        deadline = t0 + timeout_sec
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
        )
        assert proc.stdout is not None

        output = bytearray()
        truncated = False
        timed_out = False
        exit_code: int | None = None

        try:
            stdout_fd = proc.stdout.fileno()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select([stdout_fd], [], [], min(0.2, remaining))
                if ready:
                    chunk = os.read(stdout_fd, 4096)
                    if not chunk:
                        break
                    if len(output) < MAX_CONSOLE_BYTES:
                        room = MAX_CONSOLE_BYTES - len(output)
                        output.extend(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                elif proc.poll() is not None:
                    while True:
                        r_drain, _, _ = select.select([stdout_fd], [], [], 0.05)
                        if not r_drain:
                            break
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        if len(output) < MAX_CONSOLE_BYTES:
                            room = MAX_CONSOLE_BYTES - len(output)
                            output.extend(chunk[:room])
                            if len(chunk) > room:
                                truncated = True
                        else:
                            truncated = True
                    break

            if timed_out:
                _terminate_process_group(proc)
                exit_code = proc.poll()
            else:
                exit_code = proc.wait(timeout=5.0)
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass
            _terminate_process_group(proc)

        elapsed = time.monotonic() - t0
        console_text = output.decode("utf-8", errors="replace")

    banner_sub = str(
        manifest.expected_guest_facts.get(
            "systemd_banner_substring", "systemd 257.7-2.2-arch running in system mode"
        )
    )
    parsed = parse_systemd_console(
        console_text,
        systemd_banner_substring=banner_sub,
        truncated=truncated,
    )
    checks, failures = evaluate_systemd_console(
        manifest,
        parsed,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        check_kernel_prefix=check_kernel_prefix,
    )

    boundaries = dict(manifest.scope_boundaries)
    boundaries.update(
        {
            "execution_target": "host_qemu_system_aarch64_virt",
            "network_isolated": True,
            "host_folder_shares": False,
            "physical_devices": False,
            "pico4_hardware_booted": False,
            "steamvr_executed": False,
            "proprietary_or_eula_artifacts": False,
            "suitable_for_device_deployment": False,
        }
    )

    return SystemdBootReport(
        manifest_name=manifest.name,
        execution_mode="qemu_system_aarch64_virt_systemd_pid1",
        qemu_binary=resolved_qemu,
        qemu_command=tuple(cmd),
        cpu_model=cpu,
        memory_mb=memory_mb,
        smp=smp,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        elapsed_seconds=elapsed,
        checks=checks,
        failures=failures,
        overall_passed=len(failures) == 0,
        guest_fields=parsed.fields,
        verified_member_digests=build_report.verified_member_digests,
        console_output=console_text,
        console_truncated=truncated,
        scope_boundaries=boundaries,
        is_shipped_default_manifest=manifest.is_shipped_default,
    )
