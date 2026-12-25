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

from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
import gzip
import hashlib
from importlib import import_module
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Protocol, cast

from . import (
    _systemd_console,
    _systemd_guest_helper,
    _systemd_guest_units,
    _systemd_manifest,
)
from ._systemd_guest_helper import _KernelHeaderInfoLike, _VmManifestAPI

# Preserve the original module access paths for these definitions.
ANSI_ESCAPE_RE = _systemd_console.ANSI_ESCAPE_RE
POWEROFF_PATTERN = _systemd_console.POWEROFF_PATTERN
ParsedSystemdConsole = _systemd_console.ParsedSystemdConsole
evaluate_systemd_console = _systemd_console.evaluate_systemd_console
parse_systemd_console = _systemd_console.parse_systemd_console
BASE_GUEST_DIRS = _systemd_guest_units.BASE_GUEST_DIRS
FRICO_FAIL_SERVICE = _systemd_guest_units.FRICO_FAIL_SERVICE
FRICO_OK_SERVICE = _systemd_guest_units.FRICO_OK_SERVICE
FRICO_REPORT_SERVICE = _systemd_guest_units.FRICO_REPORT_SERVICE
FRICO_SMOKE_HELPER_RELPATH = _systemd_guest_units.FRICO_SMOKE_HELPER_RELPATH
FRICO_SMOKE_TARGET = _systemd_guest_units.FRICO_SMOKE_TARGET
MINIMAL_NSSWITCH_CONF = _systemd_guest_units.MINIMAL_NSSWITCH_CONF
ALLOWED_PACKAGE_ARCHES = _systemd_manifest.ALLOWED_PACKAGE_ARCHES
DEFAULT_SYSTEMD_MANIFEST_PATH = _systemd_manifest.DEFAULT_SYSTEMD_MANIFEST_PATH
DISALLOWED_LICENSE_EXTRA_TOKENS = _systemd_manifest.DISALLOWED_LICENSE_EXTRA_TOKENS
DISALLOWED_PACKAGE_PREFIXES = _systemd_manifest.DISALLOWED_PACKAGE_PREFIXES
HEX64_RE = _systemd_manifest.HEX64_RE
INTEGRITY_VS_TRUST_NOTE = _systemd_manifest.INTEGRITY_VS_TRUST_NOTE
NON_DEPLOYMENT_TEST_NOTICE = _systemd_manifest.NON_DEPLOYMENT_TEST_NOTICE
RECOGNIZED_PROFILE_FOSS_LICENSES = _systemd_manifest.RECOGNIZED_PROFILE_FOSS_LICENSES
REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS = (
    _systemd_manifest.REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS
)
REQUIRED_CRITICAL_MEMBER_PATHS = _systemd_manifest.REQUIRED_CRITICAL_MEMBER_PATHS
SPDX_COMPOUND_SPLIT_RE = _systemd_manifest.SPDX_COMPOUND_SPLIT_RE
SYSTEMD_PROFILE_EXTRA_FOSS_LICENSES = (
    _systemd_manifest.SYSTEMD_PROFILE_EXTRA_FOSS_LICENSES
)
SystemdKernelSpec = _systemd_manifest.SystemdKernelSpec
SystemdManifest = _systemd_manifest.SystemdManifest
SystemdMemberDigestSpec = _systemd_manifest.SystemdMemberDigestSpec
SystemdPackageSpec = _systemd_manifest.SystemdPackageSpec
SystemdVmError = _systemd_manifest.SystemdVmError
_optional_bool = _systemd_manifest._optional_bool
_optional_str = _systemd_manifest._optional_str
_require_nonempty_str = _systemd_manifest._require_nonempty_str
_require_positive_int = _systemd_manifest._require_positive_int
_validate_foss_license_expr = _systemd_manifest._validate_foss_license_expr
_validate_foss_package_policy = _systemd_manifest._validate_foss_package_policy
_validate_safe_filename = _systemd_manifest._validate_safe_filename
_validate_safe_relpath = _systemd_manifest._validate_safe_relpath
_validate_sha256 = _systemd_manifest._validate_sha256
load_systemd_manifest = _systemd_manifest.load_systemd_manifest

REPO_ROOT = Path(__file__).resolve().parents[3]
SIBLING_VM_DIR = REPO_ROOT / "vm"
SIBLING_SYSTEM_SRC = REPO_ROOT / "system" / "src"

ALLOWED_CPUS = ("cortex-a76", "cortex-a72", "cortex-a57", "neoverse-n1", "max")
MAX_CONSOLE_BYTES = 1024 * 1024

# Deterministic synthetic test-only machine-id for isolated QEMU runs.
# Never valid as a deployed device identity.
DETERMINISTIC_TEST_MACHINE_ID = "f1c057ea3f4a3e000000000000000001\n"


class _CpioEntryLike(Protocol):
    @property
    def path(self) -> str: ...
    @property
    def mode(self) -> int: ...
    @property
    def data(self) -> bytes: ...


class _CpioEntryFactory(Protocol):
    def __call__(
        self,
        *,
        path: str,
        mode: int,
        data: bytes = ...,
        rdev_major: int = ...,
        rdev_minor: int = ...,
    ) -> _CpioEntryLike: ...


class _VmInitramfsAPI(Protocol):
    CpioEntry: _CpioEntryFactory

    def encode_cpio_newc(self, entries: Sequence[_CpioEntryLike]) -> bytes: ...
    def extract_allowlisted_entries(
        self, pkg_path: Path, allowlist: tuple[str, ...]
    ) -> list[_CpioEntryLike]: ...


def _import_vm_helpers() -> tuple[_VmManifestAPI, _VmInitramfsAPI]:
    """Import read-only CPIO and verification helpers from sibling ``vm/``."""
    try:
        return (
            cast("_VmManifestAPI", import_module("frico_vm.manifest")),
            cast("_VmInitramfsAPI", import_module("frico_vm.initramfs")),
        )
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if SIBLING_VM_DIR.is_dir() and vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        try:
            return (
                cast("_VmManifestAPI", import_module("frico_vm.manifest")),
                cast("_VmInitramfsAPI", import_module("frico_vm.initramfs")),
            )
        except ImportError as exc:
            raise SystemdVmError(
                f"Unable to import read-only helpers from sibling vm/ ({SIBLING_VM_DIR}): {exc}"
            ) from exc


class _PackageEntryLike(Protocol):
    @property
    def path(self) -> str: ...
    @property
    def mode(self) -> int: ...
    @property
    def data(self) -> bytes: ...


class _PackageProjectionAPI(Protocol):
    ArchiveError: type[Exception]

    def PackagePin(
        self,
        *,
        path: Path,
        filename: str,
        size: int,
        sha256: str,
    ) -> object: ...

    def extract_exact_package(
        self,
        pin: object,
        allowlist: Sequence[str],
        *,
        scratch: Path | None = None,
    ) -> Sequence[_PackageEntryLike]: ...


def _import_package_projection() -> _PackageProjectionAPI:
    """Import the shared verified selective package adapter from sibling ``system/src``."""
    try:
        from frico_system import package_projection

        return cast("_PackageProjectionAPI", package_projection)
    except ImportError:
        system_str = str(SIBLING_SYSTEM_SRC)
        if (
            SIBLING_SYSTEM_SRC / "frico_system"
        ).is_dir() and system_str not in sys.path:
            sys.path.insert(0, system_str)
        try:
            from frico_system import package_projection

            return cast("_PackageProjectionAPI", package_projection)
        except ImportError as exc:
            raise SystemdVmError(
                f"Unable to import shared package adapter from sibling system/src ({SIBLING_SYSTEM_SRC}): {exc}"
            ) from exc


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


def _verify_systemd_packages(
    manifest: SystemdManifest,
    inputs_dir: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Verify exact sizes and SHA-256 digests of all pinned FOSS packages offline."""
    vm_manifest, _ = _import_vm_helpers()
    errors: list[str] = []
    verified: list[dict[str, Any]] = []

    packages = [
        (
            pkg,
            vm_manifest.resolve_input_file(
                inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
            ),
        )
        for pkg in manifest.packages
    ]
    digests = vm_manifest.archive_file_digests(
        (path for _, path in packages if path is not None), follow_symlinks=True
    )
    for pkg, pkg_path in packages:
        if pkg_path is None:
            errors.append(f"Missing FOSS package {pkg.filename!r} under {inputs_dir}")
            continue
        result = next(digests)
        if isinstance(result, vm_manifest.ManifestError):
            errors.append(str(result))
            continue
        if isinstance(result, Exception):
            raise result
        size, digest = result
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
                        pkg.overpressure_lock_match
                        if manifest.is_shipped_default
                        else False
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
    return _verify_systemd_inputs(
        manifest, inputs_dir, kernel_override, allow_unpinned_kernel
    )


def _verify_systemd_inputs(
    manifest: SystemdManifest,
    inputs_dir: Path,
    kernel_override: Path | None,
    allow_unpinned_kernel: bool,
    inspect_kernel: Callable[[Path], _KernelHeaderInfoLike] | None = None,
) -> SystemdInputVerificationReport:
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
            inspect = (
                vm_manifest.inspect_arm64_kernel_image
                if inspect_kernel is None
                else inspect_kernel
            )
            kinfo = inspect(kernel_path)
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
                kinfo.size == manifest.kernel.size
                and kinfo.sha256 == manifest.kernel.sha256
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


# Original MIT-licensed Frico systemd verification units and static guest helper.
# NON-DEPLOYMENT VERIFICATION ARTIFACTS: auto-poweroff isolated QEMU test target only.


def build_frico_systemd_unit_entries(*, scratch: Path | None = None) -> list[Any]:
    """Return modular CpioEntry objects for the non-deployment Frico smoke target, services, and static helper.

    NON-DEPLOYMENT ARTIFACTS: these units link ``default.target`` to an auto-poweroff
    verification target and include a deliberate failure service (``exit 42``). Do not
    mistake them for device deployment configuration.
    """
    _, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry
    helper_bytes = _systemd_guest_helper._build_steamframe_smoke_helper(scratch)
    _systemd_guest_helper._validate_smoke_elf(helper_bytes)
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
            path=FRICO_SMOKE_HELPER_RELPATH,
            mode=stat.S_IFREG | 0o755,
            data=helper_bytes,
        ),
    ]


def _extract_verified_package_entries(
    pkg: SystemdPackageSpec,
    pkg_path: Path,
    *,
    scratch: Path,
    projection: _PackageProjectionAPI,
) -> Sequence[_PackageEntryLike]:
    """Bind one pinned package to its Rust snapshot and extract its exact allowlist."""
    try:
        source = pkg_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SystemdVmError(f"Cannot resolve package {pkg.filename}: {exc}") from exc

    pin = projection.PackagePin(
        path=source,
        filename=pkg.filename,
        size=pkg.size,
        sha256=pkg.sha256,
    )
    try:
        return projection.extract_exact_package(
            pin,
            pkg.extract_files,
            scratch=scratch,
        )
    except projection.ArchiveError as exc:
        message = str(exc)
        if (
            "exceeds size limit" in message
            or "exceeded size limit" in message
            or "exceeds compressed limit" in message
            or "size does not match" in message
        ):
            raise SystemdVmError(
                f"Package size mismatch for {pkg.filename}: {message}"
            ) from exc
        raise SystemdVmError(message) from exc


def collect_systemd_userspace_entries(
    manifest: SystemdManifest,
    inputs_dir: Path,
) -> tuple[list[Any], dict[str, str]]:
    """Extract allowlisted FOSS files from Rust-verified package snapshots and check member digests + AArch64 ELF."""
    vm_manifest, vm_initramfs = _import_vm_helpers()
    projection = _import_package_projection()
    CpioEntry = vm_initramfs.CpioEntry

    extracted: list[Any] = []
    seen_paths: set[str] = set()
    verified_members: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="frico-sf-pkg-") as scratch_dir:
        scratch = Path(scratch_dir)
        for pkg in manifest.packages:
            pkg_path = vm_manifest.resolve_input_file(
                inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
            )
            if pkg_path is None:
                raise SystemdVmError(
                    f"Package {pkg.filename} missing during extraction"
                )
            selected = _extract_verified_package_entries(
                pkg,
                pkg_path,
                scratch=scratch,
                projection=projection,
            )
            pkg_entries = [
                CpioEntry(path=entry.path, mode=entry.mode, data=entry.data)
                for entry in selected
            ]

            for entry in pkg_entries:
                if entry.path in seen_paths:
                    raise SystemdVmError(
                        f"Duplicate extracted guest path: {entry.path}"
                    )
                seen_paths.add(entry.path)
                digest_spec = manifest.expected_member_digests.get(entry.path)
                if digest_spec is not None:
                    if not stat.S_ISREG(entry.mode):
                        raise SystemdVmError(
                            f"Expected regular file for verified member {entry.path}"
                        )
                    actual_sha = hashlib.sha256(entry.data).hexdigest()
                    if actual_sha != digest_spec.sha256:
                        raise SystemdVmError(
                            f"Extracted member SHA-256 mismatch for {entry.path}: "
                            f"got {actual_sha}, expected {digest_spec.sha256}"
                        )
                    if digest_spec.require_aarch64_elf:
                        try:
                            vm_manifest.validate_aarch64_elf_bytes(
                                entry.data, entry.path
                            )
                        except vm_manifest.ManifestError as exc:
                            raise SystemdVmError(str(exc)) from exc
                    verified_members[entry.path] = actual_sha
                extracted.append(entry)

    missing_checks = set(manifest.expected_member_digests.keys()) - set(
        verified_members.keys()
    )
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
                raise SystemdVmError(
                    f"Path conflict between directory and non-directory: {entry.path}"
                )
            dirs.add(entry.path)
        else:
            if entry.path in non_dirs:
                raise SystemdVmError(
                    f"Duplicate guest path across layers: {entry.path}"
                )
            if entry.path in dirs:
                raise SystemdVmError(
                    f"Path conflict between directory and non-directory: {entry.path}"
                )
            non_dirs[entry.path] = entry

    for path in list(non_dirs.keys()) + list(dirs):
        parts = path.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent in non_dirs and not stat.S_ISLNK(non_dirs[parent].mode):
                raise SystemdVmError(
                    f"Parent path conflicts with non-directory entry: {parent}"
                )
            if parent not in non_dirs:
                dirs.add(parent)

    merged: list[Any] = [
        CpioEntry(path=d, mode=stat.S_IFDIR | 0o755) for d in sorted(dirs)
    ]
    merged.extend(non_dirs[p] for p in sorted(non_dirs))
    return merged


def _build_verified_guest_bundle(
    manifest: SystemdManifest,
    inputs_dir: Path,
    *,
    include_smoke_units: bool = True,
    include_test_machine_id: bool = True,
    smoke_scratch: Path | None = None,
) -> _VerifiedGuestBundle:
    """Verify packages at extraction and build devtmpfs-ready guest CpioEntry items (no kernel, no char devices)."""
    _, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry

    extracted, verified_members = collect_systemd_userspace_entries(
        manifest, inputs_dir
    )
    unit_entries = (
        build_frico_systemd_unit_entries(scratch=smoke_scratch)
        if include_smoke_units
        else []
    )

    base_settings: list[Any] = [
        CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
        CpioEntry(path="sbin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
        CpioEntry(path="usr/sbin", mode=stat.S_IFLNK | 0o777, data=b"bin"),
        CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        CpioEntry(path="lib64", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        CpioEntry(path="var/run", mode=stat.S_IFLNK | 0o777, data=b"../run"),
        CpioEntry(
            path="etc/os-release",
            mode=stat.S_IFLNK | 0o777,
            data=b"../usr/lib/os-release",
        ),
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

    return _write_systemd_initramfs(manifest, inputs_dir, output_path, extra_entries)


def _write_systemd_initramfs(
    manifest: SystemdManifest,
    inputs_dir: Path,
    output_path: Path,
    extra_entries: tuple[Any, ...],
) -> SystemdInitramfsReport:
    vm_manifest, vm_initramfs = _import_vm_helpers()
    CpioEntry = vm_initramfs.CpioEntry
    candidate_scratch = output_path.parent
    smoke_scratch = (
        candidate_scratch
        if candidate_scratch.is_dir()
        and not _systemd_guest_helper._is_inside_repo(candidate_scratch)
        else None
    )
    bundle = _build_verified_guest_bundle(
        manifest,
        inputs_dir,
        include_smoke_units=True,
        include_test_machine_id=True,
        smoke_scratch=smoke_scratch,
    )

    initramfs_dev_nodes = [
        CpioEntry(
            path="dev/console", mode=stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1
        ),
        CpioEntry(
            path="dev/null", mode=stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3
        ),
    ]
    all_entries = _merge_entries_deterministically(
        list(bundle.entries) + initramfs_dev_nodes + list(extra_entries)
    )

    cpio_bytes = vm_initramfs.encode_cpio_newc(all_entries)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists() or output_path.is_symlink():
        raise SystemdVmError(
            f"Output path already exists (refusing to overwrite): {output_path}"
        )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(output_path, flags, 0o600)
    except OSError as exc:
        raise SystemdVmError(
            f"Cannot create initramfs output {output_path}: {exc}"
        ) from exc
    with (
        os.fdopen(fd, "wb") as raw_out,
        gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=0
        ) as gz,
    ):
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
        raise SystemdVmError(
            f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}"
        )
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
        raise SystemdVmError(
            f"timeout_sec must be between 10 and 300, got {timeout_sec}"
        )

    resolved_qemu = shutil.which(qemu_bin)
    if resolved_qemu is None:
        raise SystemdVmError(f"QEMU binary {qemu_bin!r} not found in PATH")

    check_kernel_prefix = not allow_unpinned_kernel

    with (
        tempfile.TemporaryDirectory(prefix="frico-sf-systemd-") as tmp_dir,
        ExitStack() as kernel_files,
    ):
        scratch = Path(tmp_dir)
        vm_manifest, _ = _import_vm_helpers()
        boot_kernel: Path | None = None

        def inspect_snapshot(source: Path) -> _KernelHeaderInfoLike:
            nonlocal boot_kernel
            pins = (
                None
                if allow_unpinned_kernel
                else ((manifest.kernel.size, manifest.kernel.sha256),)
            )
            snapshot = kernel_files.enter_context(
                vm_manifest._kernel_snapshot(source, pins, directory=scratch)
            )
            boot_kernel = snapshot.path
            return vm_manifest.inspect_arm64_kernel_image(source, _snapshot=snapshot)

        verification = _verify_systemd_inputs(
            manifest,
            inputs_dir,
            kernel_override,
            allow_unpinned_kernel,
            inspect_snapshot,
        )
        if not verification.passed or boot_kernel is None:
            raise SystemdVmError(
                "Offline input verification failed: " + "; ".join(verification.errors)
            )

        # Packages are bound to verified Rust snapshots at extraction; kernel stays in boot_kernel.
        initramfs_path = scratch / "frico-steamframe-systemd.cpio.gz"
        build_report = _write_systemd_initramfs(
            manifest,
            inputs_dir,
            initramfs_path,
            extra_entries,
        )

        cmd = build_systemd_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=boot_kernel,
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
