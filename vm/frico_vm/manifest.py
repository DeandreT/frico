# SPDX-License-Identifier: MIT
"""Pinned provenance manifest loading, SHA-256 verification, and ARM64 kernel header checks."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import errno
import gzip
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import stat
import struct
import sys
from tempfile import TemporaryDirectory
from typing import Any

from ._package_snapshot import PackageSnapshotError, verified_package_path

DEFAULT_MANIFEST_PATH = (
    Path(__file__).resolve().parent.parent / "manifests" / "holo_core_aarch64_preview.json"
)

ARM64_IMAGE_MAGIC = b"ARM\x64"
ARM64_IMAGE_HEADER_SIZE = 64
GZIP_MAGIC = b"\x1f\x8b"
MAX_DECOMPRESSED_KERNEL_BYTES = 256 * 1024 * 1024
ELF_MAGIC = b"\x7fELF"
ELF_CLASS_64 = 2
ELF_DATA_LSB = 1
ELF_MACHINE_AARCH64 = 183


class ManifestError(ValueError):
    """Raised when a manifest is malformed or an input artifact fails integrity checks."""


@dataclass(frozen=True)
class KernelSpec:
    id: str
    filename: str
    description: str
    url: str
    license: str
    size: int
    sha256: str
    upstream_index_entry: str
    expected_uname_r_prefix: str
    compressed: str | None = None
    decompressed_size: int | None = None
    decompressed_sha256: str | None = None
    recommended_memory_mb: int = 512

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "filename": self.filename,
            "description": self.description,
            "url": self.url,
            "license": self.license,
            "size": self.size,
            "sha256": self.sha256,
            "upstream_index_entry": self.upstream_index_entry,
            "expected_uname_r_prefix": self.expected_uname_r_prefix,
            "compressed": self.compressed,
            "decompressed_size": self.decompressed_size,
            "decompressed_sha256": self.decompressed_sha256,
            "recommended_memory_mb": self.recommended_memory_mb,
        }


@dataclass(frozen=True)
class PackageSpec:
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
    extract_files: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "license": list(self.license),
            "packager": self.packager,
            "size": self.size,
            "sha256": self.sha256,
            "extract_files": list(self.extract_files),
        }


@dataclass(frozen=True)
class MemberDigestSpec:
    path: str
    sha256: str
    elf_build_id: str | None
    require_aarch64_elf: bool


@dataclass(frozen=True)
class XrProfileSpec:
    description: str
    extra_extract_from_base: dict[str, tuple[str, ...]]
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]
    expected_guest_xr_facts: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "extra_extract_from_base": {k: list(v) for k, v in self.extra_extract_from_base.items()},
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
            "expected_guest_xr_facts": dict(self.expected_guest_xr_facts),
        }


@dataclass(frozen=True)
class Ext4ProfileSpec:
    description: str
    default_kernel_profile: str
    volume_label: str
    block_device: str
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "default_kernel_profile": self.default_kernel_profile,
            "volume_label": self.volume_label,
            "block_device": self.block_device,
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
        }


@dataclass(frozen=True)
class RuntimeManifest:
    schema_version: int
    name: str
    description: str
    scope_boundaries: dict[str, Any]
    primary_sources: dict[str, Any]
    kernel: KernelSpec
    alternate_kernels: dict[str, KernelSpec]
    packages: tuple[PackageSpec, ...]
    expected_member_digests: dict[str, MemberDigestSpec]
    expected_guest_facts: dict[str, Any]
    xr_profile: XrProfileSpec | None = None
    ext4_profile: Ext4ProfileSpec | None = None
    source_path: Path | None = None

    def select_kernel(self, profile: str | None = None) -> KernelSpec:
        if profile is None or profile in ("default", self.kernel.id):
            return self.kernel
        if profile in self.alternate_kernels:
            return self.alternate_kernels[profile]
        valid = ["default", self.kernel.id, *sorted(self.alternate_kernels.keys())]
        raise ManifestError(
            f"Unknown kernel profile {profile!r}; available: {', '.join(valid)}"
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "scope_boundaries": dict(self.scope_boundaries),
            "primary_sources": dict(self.primary_sources),
            "kernel": self.kernel.to_dict(),
            "alternate_kernels": {k: v.to_dict() for k, v in self.alternate_kernels.items()},
            "packages": [p.to_dict() for p in self.packages],
            "expected_member_digests": {
                k: {
                    "sha256": v.sha256,
                    "elf_build_id": v.elf_build_id,
                    "require_aarch64_elf": v.require_aarch64_elf,
                }
                for k, v in self.expected_member_digests.items()
            },
            "expected_guest_facts": dict(self.expected_guest_facts),
        }
        if self.xr_profile is not None:
            payload["xr_profile"] = self.xr_profile.to_dict()
        if self.ext4_profile is not None:
            payload["ext4_profile"] = self.ext4_profile.to_dict()
        return payload


@dataclass(frozen=True)
class KernelHeaderInfo:
    path: str
    size: int
    little_endian: bool
    page_size_hint: str
    image_size: int
    sha256: str
    compressed: str | None = None
    decompressed_size: int | None = None
    decompressed_sha256: str | None = None


@dataclass(frozen=True)
class VerifiedInput:
    role: str
    name: str
    path: str
    size: int
    sha256: str
    pinned: bool


@dataclass(frozen=True)
class InputVerificationReport:
    manifest_name: str
    kernel_profile: str
    enable_xr: bool
    passed: bool
    kernel_path: str | None
    kernel_header: KernelHeaderInfo | None
    verified_inputs: tuple[VerifiedInput, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "enable_xr": self.enable_xr,
            "passed": self.passed,
            "kernel_path": self.kernel_path,
            "kernel_header": (
                {
                    "path": self.kernel_header.path,
                    "size": self.kernel_header.size,
                    "little_endian": self.kernel_header.little_endian,
                    "page_size_hint": self.kernel_header.page_size_hint,
                    "image_size": self.kernel_header.image_size,
                    "sha256": self.kernel_header.sha256,
                    "compressed": self.kernel_header.compressed,
                    "decompressed_size": self.kernel_header.decompressed_size,
                    "decompressed_sha256": self.kernel_header.decompressed_sha256,
                }
                if self.kernel_header
                else None
            ),
            "verified_inputs": [
                {
                    "role": v.role,
                    "name": v.name,
                    "path": v.path,
                    "size": v.size,
                    "sha256": v.sha256,
                    "pinned": v.pinned,
                }
                for v in self.verified_inputs
            ],
            "errors": list(self.errors),
        }


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{label} must be a JSON object")
    return value


def _require_str(mapping: dict[str, Any], key: str, label: str) -> str:
    if key not in mapping:
        raise ManifestError(f"{label} missing required field {key!r}")
    val = mapping[key]
    if not isinstance(val, str) or not val:
        raise ManifestError(f"{label}.{key} must be a non-empty string")
    return val


def _require_nonneg_int(mapping: dict[str, Any], key: str, label: str) -> int:
    if key not in mapping:
        raise ManifestError(f"{label} missing required field {key!r}")
    val = mapping[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ManifestError(f"{label}.{key} must be a non-negative integer")
    return val


def _validate_sha256_hex(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ManifestError(f"{label} must be a 64-character lowercase hex SHA-256 digest")
    try:
        int(value, 16)
    except ValueError as exc:
        raise ManifestError(f"{label} is not valid hexadecimal") from exc
    if value != value.lower():
        raise ManifestError(f"{label} must be lowercase hex")
    return value


def _validate_safe_relpath(path_str: Any, label: str) -> str:
    if not isinstance(path_str, str) or not path_str:
        raise ManifestError(f"{label} must be a non-empty relative path")
    if "\x00" in path_str or path_str.startswith("/") or "\\" in path_str:
        raise ManifestError(f"{label} contains unsafe path characters: {path_str!r}")
    parts = path_str.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ManifestError(f"{label} contains invalid path segment: {path_str!r}")
    return path_str


def sha256_file(path: Path) -> tuple[int, str]:
    """Compute file byte size and lowercase SHA-256 digest streaming in 1 MiB chunks."""
    digest = hashlib.sha256()
    total = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise ManifestError(f"Failed to read {path}: {exc}") from exc
    return total, digest.hexdigest()


def _import_file_integrity() -> tuple[Any, Any, Any, Any]:
    # As with the other VM sibling imports, support the fixed checkout layout
    # as well as explicitly supplied adapter packages in a standalone export.
    system_src = Path(__file__).resolve().parents[2] / "system" / "src"
    if (
        (system_src / "frico_system" / "_file_integrity.py").is_file()
        and str(system_src) not in sys.path
    ):
        sys.path.insert(0, str(system_src))
    from frico_system._file_integrity import (
        FileCheck,
        IntegrityError,
        check_files,
        file_batches,
    )

    return FileCheck, IntegrityError, check_files, file_batches


def _import_elf_session() -> tuple[Any, Any]:
    checkout_src = Path(__file__).resolve().parents[2] / "src"
    if (
        (checkout_src / "frico" / "_elf_session.py").is_file()
        and str(checkout_src) not in sys.path
    ):
        sys.path.insert(0, str(checkout_src))
    try:
        from frico._elf_session import ElfSessionError, inspect_steamframe
    except ImportError:
        raise ManifestError(
            "The paired Rust ELF inspector is unavailable or refused the exchange."
        ) from None
    return ElfSessionError, inspect_steamframe


def archive_file_digests(
    paths: Iterable[Path], *, follow_symlinks: bool
) -> Iterator[tuple[int, str] | ManifestError]:
    """Hash local inputs with the paired adapter; leave pin diagnostics to each caller."""
    remaining = iter(paths)
    first = next(remaining, None)
    if first is None:
        return
    ordered = chain((first,), remaining)
    unavailable = "The offline Rust artifact adapter is unavailable."
    try:
        file_check_cls, integrity_error_cls, check_files, file_batches = _import_file_integrity()
    except ImportError:
        yield from (ManifestError(unavailable) for _ in ordered)
        return

    for batch in file_batches(ordered):
        # Keep the streamed length even when a digest is wrong: some callers
        # report both mismatches and others report only the first.
        checks = [file_check_cls(path, follow_symlinks=follow_symlinks) for path in batch]
        try:
            results = list(check_files(checks))
        except ImportError:
            yield from (ManifestError(unavailable) for _ in batch)
            continue
        for result in results:
            if isinstance(result, integrity_error_cls):
                yield ManifestError(str(result))
            else:
                digest, size = result
                yield size, digest


def _paired_kernel_digest(path: Path) -> tuple[int, str]:
    result = next(archive_file_digests((path,), follow_symlinks=True))
    if isinstance(result, ManifestError):
        raise result
    return result


class _KernelPinError(ManifestError):
    """A kernel cannot be admitted under the selected manifest pins."""


@dataclass(frozen=True)
class _KernelSnapshot:
    source: Path
    path: Path
    size: int
    sha256: str


@contextmanager
def _kernel_snapshot(
    path: Path,
    pins: tuple[tuple[int, str], ...] | None,
    *,
    directory: Path | None = None,
) -> Iterator[_KernelSnapshot]:
    """Keep the exact bytes inspected and booted private, following legacy input aliases."""
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        raise ManifestError(f"Kernel file does not exist or is not a regular file: {path}") from None
    except OSError as exc:
        raise ManifestError(f"Failed to read {path}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise ManifestError(f"Kernel file does not exist or is not a regular file: {path}")

    with ExitStack() as files:
        if pins is None:
            # Explicit opt-out still uses one private copy, with its own reporting digest.
            try:
                scratch = Path(files.enter_context(
                    TemporaryDirectory(prefix="frico-vm-kernel-", dir=directory)
                ))
                staged = scratch / path.name
                digest = hashlib.sha256()
                size = 0
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as source, staged.open("xb") as output:
                    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                        raise ManifestError(f"Kernel file does not exist or is not a regular file: {path}")
                    while chunk := source.read(1 << 20):
                        output.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)
                staged.chmod(0o400)
            except OSError as exc:
                raise ManifestError(f"Failed to snapshot kernel {path}: {exc.strerror}") from exc
            yield _KernelSnapshot(path, staged, size, digest.hexdigest())
            return

        candidates = [pin for pin in dict.fromkeys(pins) if pin[0] == info.st_size]
        if not candidates:
            raise _KernelPinError(
                f"Kernel size mismatch for {path.name}: got {info.st_size}, expected {pins[0][0]}"
            )
        for size, digest in candidates:
            _validate_sha256_hex(digest, "kernel SHA-256 pin")
            try:
                staged = files.enter_context(verified_package_path(
                    path, size, digest, follow_symlinks=True, directory=directory,
                ))
            except PackageSnapshotError as exc:
                # Equal-sized compressed and raw pins are both legal. Retry only a proven digest mismatch.
                message = str(exc)
                if not message.startswith("SHA-256 mismatch for package "):
                    raise ManifestError(message) from None
                actual = message.rsplit(", got ", 1)[-1]
            else:
                yield _KernelSnapshot(path, staged, size, digest)
                return
        raise _KernelPinError(
            f"Kernel SHA-256 mismatch for {path.name}: got {actual}, expected {pins[0][1]}"
        )


def _parse_arm64_header_bytes(header: bytes, label: str) -> tuple[bool, str, int]:
    if len(header) < ARM64_IMAGE_HEADER_SIZE:
        raise ManifestError(f"Kernel image too small ({len(header)} bytes) for ARM64 Image header: {label}")
    magic = header[56:60]
    if magic != ARM64_IMAGE_MAGIC:
        raise ManifestError(
            f"Kernel file is not an ARM64 Linux Image (expected magic ARM\\x64 at 0x38, got {magic!r}): {label}"
        )
    image_size = struct.unpack_from("<Q", header, 16)[0]
    flags = struct.unpack_from("<Q", header, 24)[0]
    little_endian = (flags & 0x1) == 0
    page_code = (flags >> 1) & 0x3
    page_map = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}
    page_hint = page_map[page_code]
    if not little_endian:
        raise ManifestError(f"ARM64 kernel Image is big-endian, expected little-endian: {label}")
    return little_endian, page_hint, image_size


def inspect_arm64_kernel_image(
    path: Path,
    *,
    allow_gzip: bool = True,
    _file_digest: Callable[[Path], tuple[int, str]] | None = None,
    _snapshot: _KernelSnapshot | None = None,
    _decompressed_output: Callable[[], Path] | None = None,
) -> KernelHeaderInfo:
    """Validate an ARM64 Image header, optionally writing the checked gzip output."""
    if _snapshot is None:
        if not path.is_file():
            raise ManifestError(f"Kernel file does not exist or is not a regular file: {path}")
        source = path
        size, digest = (sha256_file if _file_digest is None else _file_digest)(path)
    else:
        if _snapshot.source != path:
            raise ManifestError("Kernel snapshot does not match the selected input")
        source = _snapshot.path
        size, digest = _snapshot.size, _snapshot.sha256
    try:
        with source.open("rb") as handle:
            prefix = handle.read(ARM64_IMAGE_HEADER_SIZE)
    except OSError as exc:
        raise ManifestError(f"Failed to read kernel header from {path}: {exc}") from exc

    if allow_gzip and prefix[:2] == GZIP_MAGIC:
        dec_hash = hashlib.sha256()
        dec_size = 0
        header_buf = bytearray()
        try:
            with (
                gzip.open(source, "rb") as gz,
                (_decompressed_output().open("xb") if _decompressed_output else nullcontext()) as out,
            ):
                while True:
                    chunk = gz.read(1 << 20)
                    if not chunk:
                        break
                    dec_size += len(chunk)
                    if dec_size > MAX_DECOMPRESSED_KERNEL_BYTES:
                        raise ManifestError(
                            f"Decompressed gzip kernel exceeds limit ({MAX_DECOMPRESSED_KERNEL_BYTES} bytes): {path}"
                        )
                    if len(header_buf) < ARM64_IMAGE_HEADER_SIZE:
                        need = ARM64_IMAGE_HEADER_SIZE - len(header_buf)
                        header_buf.extend(chunk[:need])
                    dec_hash.update(chunk)
                    if out is not None:
                        out.write(chunk)
        except (OSError, EOFError, gzip.BadGzipFile) as exc:
            raise ManifestError(f"Failed to decompress gzip kernel {path}: {exc}") from exc
        little_endian, page_hint, image_size = _parse_arm64_header_bytes(bytes(header_buf), str(path))
        return KernelHeaderInfo(
            path=str(path),
            size=size,
            little_endian=little_endian,
            page_size_hint=page_hint,
            image_size=image_size,
            sha256=digest,
            compressed="gzip",
            decompressed_size=dec_size,
            decompressed_sha256=dec_hash.hexdigest(),
        )

    little_endian, page_hint, image_size = _parse_arm64_header_bytes(prefix, str(path))
    return KernelHeaderInfo(
        path=str(path),
        size=size,
        little_endian=little_endian,
        page_size_hint=page_hint,
        image_size=image_size,
        sha256=digest,
        compressed=None,
        decompressed_size=size,
        decompressed_sha256=digest,
    )


def verify_kernel_file(
    kernel_spec: KernelSpec,
    kernel_path: Path,
    *,
    allow_unpinned_kernel: bool = False,
    _file_digest: Callable[[Path], tuple[int, str]] | None = None,
    _snapshot: _KernelSnapshot | None = None,
    _decompressed_output: Callable[[], Path] | None = None,
) -> tuple[KernelHeaderInfo, bool, list[str]]:
    """Validate an ARM64 kernel file against header invariants and (unless overridden) pinned SHA-256."""
    errors: list[str] = []
    header = inspect_arm64_kernel_image(
        kernel_path, allow_gzip=True, _file_digest=_file_digest,
        _snapshot=_snapshot, _decompressed_output=_decompressed_output,
    )

    # Support matching either the pinned compressed Image.gz OR its pinned decompressed Image
    matches_primary = header.size == kernel_spec.size and header.sha256 == kernel_spec.sha256
    matches_decompressed = (
        kernel_spec.compressed == "gzip"
        and header.compressed is None
        and kernel_spec.decompressed_size is not None
        and kernel_spec.decompressed_sha256 is not None
        and header.size == kernel_spec.decompressed_size
        and header.sha256 == kernel_spec.decompressed_sha256
    )
    pinned_match = matches_primary or matches_decompressed

    if kernel_spec.compressed == "gzip" and header.compressed == "gzip":
        if kernel_spec.decompressed_sha256 and header.decompressed_sha256 != kernel_spec.decompressed_sha256:
            pinned_match = False
            if not allow_unpinned_kernel:
                errors.append(
                    f"Decompressed kernel SHA-256 mismatch for {kernel_path.name}: "
                    f"got {header.decompressed_sha256}, expected {kernel_spec.decompressed_sha256}"
                )
        if kernel_spec.decompressed_size is not None and header.decompressed_size != kernel_spec.decompressed_size:
            pinned_match = False
            if not allow_unpinned_kernel:
                errors.append(
                    f"Decompressed kernel size mismatch for {kernel_path.name}: "
                    f"got {header.decompressed_size}, expected {kernel_spec.decompressed_size}"
                )

    if not allow_unpinned_kernel and not pinned_match:
        if header.size != kernel_spec.size:
            errors.append(
                f"Kernel size mismatch for {kernel_path.name}: got {header.size}, expected {kernel_spec.size}"
            )
        if header.sha256 != kernel_spec.sha256:
            errors.append(
                f"Kernel SHA-256 mismatch for {kernel_path.name}: got {header.sha256}, expected {kernel_spec.sha256}"
            )

    return header, pinned_match, errors


def validate_aarch64_elf_bytes(data: bytes, label: str) -> None:
    """Check ELF64 little-endian AArch64 header on extracted runtime bytes (never executes)."""
    if len(data) < 20 or data[:4] != ELF_MAGIC:
        raise ManifestError(f"{label} is not a valid ELF binary")
    if data[4] != ELF_CLASS_64 or data[5] != ELF_DATA_LSB:
        raise ManifestError(f"{label} is not ELF64 little-endian")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != ELF_MACHINE_AARCH64:
        raise ManifestError(f"{label} ELF machine is {machine}, expected AArch64 ({ELF_MACHINE_AARCH64})")


def _file_stamp(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _validate_steamframe_elf_facts(facts: dict[str, object], label: str, path: Path) -> None:
    if isinstance(error := facts.get("error"), str):
        if error == "expected little-endian AArch64 ELF64":
            raise ManifestError(
                f"{label} ({path}) is not a valid little-endian ELF64 binary "
                f"(expected AArch64 ({ELF_MACHINE_AARCH64}))"
            )
        raise ManifestError(f"{label} ({path}) is not a valid ELF binary: {error}")
    if not (
        type(facts.get("elf_type")) is int
        and type(facts.get("entry_point")) is int
        and "interp" in facts
        and (facts["interp"] is None or isinstance(facts["interp"], str))
        and isinstance(facts.get("has_pt_load"), bool)
        and isinstance(facts.get("is_pie"), bool)
        and isinstance(facts.get("has_dynamic_deps"), bool)
    ):
        raise ManifestError(
            "The paired Rust ELF inspector is unavailable or refused the exchange."
        )


def _inspect_aarch64_elf_file(
    path: Path,
    label: str,
    *,
    follow_symlinks: bool = True,
    max_bytes: int | None = None,
    read_bytes: bool = False,
) -> tuple[int, str, bytes | None]:
    """Pin one regular inode and validate its ELF64 AArch64 header and SHA-256 via paired Rust."""
    flags = os.O_PATH | (0 if follow_symlinks else os.O_NOFOLLOW)
    try:
        path_fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        raise ManifestError(f"{label} does not exist or is not a regular file: {path}") from None
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and not follow_symlinks and exc.errno == errno.ELOOP:
            raise ManifestError(f"Refusing symlink {label}: {path}") from None
        raise ManifestError(f"Failed to read ELF header from {path}: {exc}") from exc

    try:
        initial = os.fstat(path_fd)
        if not follow_symlinks and stat.S_ISLNK(initial.st_mode):
            raise ManifestError(f"Refusing symlink {label}: {path}")
        if not stat.S_ISREG(initial.st_mode):
            raise ManifestError(f"{label} does not exist or is not a regular file: {path}")
        if max_bytes is not None and initial.st_size > max_bytes:
            raise ManifestError(f"{label} exceeds size limit ({initial.st_size} bytes)")

        def _check_unchanged(read_fd: int | None = None) -> None:
            try:
                path_info = path.stat() if follow_symlinks else path.lstat()
                stable = (
                    _file_stamp(initial)
                    == _file_stamp(os.fstat(path_fd))
                    == _file_stamp(path_info)
                )
                if read_fd is not None:
                    stable = stable and _file_stamp(initial) == _file_stamp(os.fstat(read_fd))
            except OSError:
                stable = False
            if not stable:
                raise ManifestError(f"{label} changed while being verified: {path}")

        _check_unchanged()
        proc_fd = Path(f"/proc/{os.getpid()}/fd/{path_fd}")
        try:
            read_fd = os.open(proc_fd, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as exc:
            raise ManifestError(f"Failed to read ELF header from {path}: {exc}") from exc

        with os.fdopen(read_fd, "rb") as handle:
            _check_unchanged(handle.fileno())
            elf_session_err, inspect_steamframe = _import_elf_session()
            try:
                facts = inspect_steamframe(handle)
            except elf_session_err as exc:
                raise ManifestError(str(exc)) from None
            _validate_steamframe_elf_facts(facts, label, path)

            payload: bytes | None = None
            if read_bytes:
                limit = initial.st_size if max_bytes is None else max_bytes
                try:
                    handle.seek(0)
                    data = handle.read(limit + 1)
                except OSError as exc:
                    raise ManifestError(f"Failed reading {label} {path}: {exc}") from exc
                if max_bytes is not None and len(data) > max_bytes:
                    raise ManifestError(f"{label} exceeds size limit ({len(data)} bytes)")
                payload = data
                _check_unchanged(handle.fileno())

            try:
                file_check_cls, integrity_error_cls, check_files, _ = _import_file_integrity()
            except ImportError:
                raise ManifestError("The offline Rust artifact adapter is unavailable.") from None
            try:
                result = next(
                    check_files(
                        [file_check_cls(proc_fd, max_bytes=max_bytes, follow_symlinks=True)]
                    )
                )
            except ImportError:
                raise ManifestError("The offline Rust artifact adapter is unavailable.") from None
            if isinstance(result, integrity_error_cls):
                raise ManifestError(str(result).replace(str(proc_fd), str(path)))
            digest, size = result
            if type(size) is not int or not isinstance(digest, str):
                raise ManifestError("The offline Rust artifact adapter is unavailable.")
            _check_unchanged(handle.fileno())
            if size != initial.st_size or (payload is not None and len(payload) != size):
                raise ManifestError(f"{label} changed while being verified: {path}")
            return size, digest, payload
    finally:
        os.close(path_fd)


def _read_aarch64_elf_file(
    path: Path,
    label: str,
    *,
    max_bytes: int,
    follow_symlinks: bool = True,
) -> tuple[int, str, bytes]:
    """Validate and read a bounded AArch64 ELF file from one pinned regular inode."""
    size, digest, payload = _inspect_aarch64_elf_file(
        path, label, follow_symlinks=follow_symlinks, max_bytes=max_bytes, read_bytes=True
    )
    assert payload is not None
    return size, digest, payload


def validate_aarch64_elf_file(
    path: Path,
    label: str,
    *,
    follow_symlinks: bool = True,
    max_bytes: int | None = None,
) -> tuple[int, str]:
    """Validate an AArch64 ELF file on disk (read-only, never executes) and return (size, sha256)."""
    size, digest, _ = _inspect_aarch64_elf_file(
        path, label, follow_symlinks=follow_symlinks, max_bytes=max_bytes, read_bytes=False
    )
    return size, digest


def _parse_kernel_spec(kraw: Any, label: str) -> KernelSpec:
    km = _require_mapping(kraw, label)
    compressed_raw = km.get("compressed")
    if compressed_raw is not None and compressed_raw not in ("gzip",):
        raise ManifestError(f"{label}.compressed must be null or 'gzip', got {compressed_raw!r}")
    dec_size_raw = km.get("decompressed_size")
    dec_size: int | None = None
    if dec_size_raw is not None:
        if isinstance(dec_size_raw, bool) or not isinstance(dec_size_raw, int) or dec_size_raw <= 0:
            raise ManifestError(f"{label}.decompressed_size must be a positive integer or null")
        dec_size = dec_size_raw
    dec_sha_raw = km.get("decompressed_sha256")
    dec_sha = (
        _validate_sha256_hex(dec_sha_raw, f"{label}.decompressed_sha256")
        if dec_sha_raw is not None
        else None
    )
    rec_mem_raw = km.get("recommended_memory_mb", 512)
    if isinstance(rec_mem_raw, bool) or not isinstance(rec_mem_raw, int) or not (128 <= rec_mem_raw <= 1024):
        raise ManifestError(f"{label}.recommended_memory_mb must be an integer between 128 and 1024")
    return KernelSpec(
        id=_require_str(km, "id", label),
        filename=_validate_safe_relpath(_require_str(km, "filename", label), f"{label}.filename"),
        description=_require_str(km, "description", label),
        url=_require_str(km, "url", label),
        license=_require_str(km, "license", label),
        size=_require_nonneg_int(km, "size", label),
        sha256=_validate_sha256_hex(km.get("sha256"), f"{label}.sha256"),
        upstream_index_entry=str(km.get("upstream_index_entry", "")),
        expected_uname_r_prefix=str(km.get("expected_uname_r_prefix", "")),
        compressed=compressed_raw,
        decompressed_size=dec_size,
        decompressed_sha256=dec_sha,
        recommended_memory_mb=rec_mem_raw,
    )


def _parse_package_list(praws: Any, label: str) -> tuple[PackageSpec, ...]:
    if not isinstance(praws, list) or not praws:
        raise ManifestError(f"{label} must be a non-empty list")
    packages: list[PackageSpec] = []
    seen_filenames: set[str] = set()
    for idx, praw in enumerate(praws):
        item_label = f"{label}[{idx}]"
        pm = _require_mapping(praw, item_label)
        fname = _validate_safe_relpath(_require_str(pm, "filename", item_label), f"{item_label}.filename")
        if "/" in fname:
            raise ManifestError(f"{item_label}.filename must be a basename: {fname!r}")
        if fname in seen_filenames:
            raise ManifestError(f"Duplicate package filename in {label}: {fname}")
        seen_filenames.add(fname)
        extract_files_raw = pm.get("extract_files")
        if not isinstance(extract_files_raw, list) or not extract_files_raw:
            raise ManifestError(f"{item_label}.extract_files must be a non-empty list")
        extract_files = tuple(
            _validate_safe_relpath(item, f"{item_label}.extract_files")
            for item in extract_files_raw
        )
        lic_raw = pm.get("license", [])
        if isinstance(lic_raw, str):
            lic = (lic_raw,)
        elif isinstance(lic_raw, list) and all(isinstance(x, str) for x in lic_raw):
            lic = tuple(lic_raw)
        else:
            raise ManifestError(f"{item_label}.license must be a string or list of strings")
        packages.append(
            PackageSpec(
                name=_require_str(pm, "name", item_label),
                repo=_require_str(pm, "repo", item_label),
                version=_require_str(pm, "version", item_label),
                arch=_require_str(pm, "arch", item_label),
                filename=fname,
                url=_require_str(pm, "url", item_label),
                license=lic,
                packager=_require_str(pm, "packager", item_label),
                size=_require_nonneg_int(pm, "size", item_label),
                sha256=_validate_sha256_hex(pm.get("sha256"), f"{item_label}.sha256"),
                extract_files=extract_files,
            )
        )
    return tuple(packages)


def _parse_member_digests(md_raw: Any, label: str) -> dict[str, MemberDigestSpec]:
    md = _require_mapping(md_raw, label)
    result: dict[str, MemberDigestSpec] = {}
    for mpath, mspec in md.items():
        safe_mpath = _validate_safe_relpath(mpath, f"{label} key")
        sm = _require_mapping(mspec, f"{label}[{safe_mpath}]")
        build_id_raw = sm.get("elf_build_id")
        if build_id_raw is not None and not isinstance(build_id_raw, str):
            raise ManifestError(f"{label}[{safe_mpath}].elf_build_id must be a string or null")
        req_elf = sm.get("require_aarch64_elf", False)
        if not isinstance(req_elf, bool):
            raise ManifestError(f"{label}[{safe_mpath}].require_aarch64_elf must be a boolean")
        result[safe_mpath] = MemberDigestSpec(
            path=safe_mpath,
            sha256=_validate_sha256_hex(sm.get("sha256"), f"{label}[{safe_mpath}].sha256"),
            elf_build_id=build_id_raw,
            require_aarch64_elf=req_elf,
        )
    return result


def load_manifest(path: Path | None = None) -> RuntimeManifest:
    manifest_path = path or DEFAULT_MANIFEST_PATH
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Failed to read manifest {manifest_path}: {exc}") from exc

    try:
        root = _require_mapping(raw, "manifest")
        schema_version = root.get("schema_version")
        if isinstance(schema_version, bool) or schema_version != 1:
            raise ManifestError(f"Unsupported manifest schema_version: {schema_version!r}")

        name = _require_str(root, "name", "manifest")
        desc = root.get("description", "")
        if not isinstance(desc, str):
            raise ManifestError("manifest.description must be a string")
        scope_boundaries = _require_mapping(root.get("scope_boundaries", {}), "manifest.scope_boundaries")
        primary_sources = _require_mapping(root.get("primary_sources", {}), "manifest.primary_sources")

        kernel = _parse_kernel_spec(root.get("kernel"), "manifest.kernel")

        alt_kernels_raw = _require_mapping(root.get("alternate_kernels", {}), "manifest.alternate_kernels")
        alternate_kernels: dict[str, KernelSpec] = {}
        for kname, kspec_raw in alt_kernels_raw.items():
            if not isinstance(kname, str) or not kname:
                raise ManifestError("manifest.alternate_kernels keys must be non-empty strings")
            alternate_kernels[kname] = _parse_kernel_spec(kspec_raw, f"manifest.alternate_kernels.{kname}")

        packages = _parse_package_list(root.get("packages"), "manifest.packages")
        member_digests = _parse_member_digests(
            root.get("expected_member_digests", {}), "manifest.expected_member_digests"
        )
        guest_facts = _require_mapping(root.get("expected_guest_facts", {}), "manifest.expected_guest_facts")

        xr_profile: XrProfileSpec | None = None
        if "xr_profile" in root and root["xr_profile"] is not None:
            xm = _require_mapping(root["xr_profile"], "manifest.xr_profile")
            xr_desc = xm.get("description", "")
            if not isinstance(xr_desc, str):
                raise ManifestError("manifest.xr_profile.description must be a string")
            extra_base_raw = _require_mapping(
                xm.get("extra_extract_from_base", {}), "manifest.xr_profile.extra_extract_from_base"
            )
            extra_base: dict[str, tuple[str, ...]] = {}
            for pkg_name, paths_raw in extra_base_raw.items():
                if not isinstance(pkg_name, str) or not pkg_name:
                    raise ManifestError("xr_profile.extra_extract_from_base keys must be package names")
                if not isinstance(paths_raw, list) or not paths_raw:
                    raise ManifestError(f"xr_profile.extra_extract_from_base[{pkg_name}] must be a non-empty list")
                extra_base[pkg_name] = tuple(
                    _validate_safe_relpath(p, f"xr_profile.extra_extract_from_base[{pkg_name}]")
                    for p in paths_raw
                )
            xr_packages = _parse_package_list(xm.get("packages"), "manifest.xr_profile.packages")
            xr_member_digests = _parse_member_digests(
                xm.get("expected_member_digests", {}), "manifest.xr_profile.expected_member_digests"
            )
            xr_guest_facts = _require_mapping(
                xm.get("expected_guest_xr_facts", {}), "manifest.xr_profile.expected_guest_xr_facts"
            )
            xr_profile = XrProfileSpec(
                description=xr_desc,
                extra_extract_from_base=extra_base,
                packages=xr_packages,
                expected_member_digests=xr_member_digests,
                expected_guest_xr_facts=dict(xr_guest_facts),
            )

        ext4_profile: Ext4ProfileSpec | None = None
        if "ext4_profile" in root and root["ext4_profile"] is not None:
            em = _require_mapping(root["ext4_profile"], "manifest.ext4_profile")
            e_desc = em.get("description", "")
            if not isinstance(e_desc, str):
                raise ManifestError("manifest.ext4_profile.description must be a string")
            e_default_kp = _require_str(em, "default_kernel_profile", "manifest.ext4_profile")
            e_vol = _require_str(em, "volume_label", "manifest.ext4_profile")
            e_blk = _require_str(em, "block_device", "manifest.ext4_profile")
            e_pkgs = _parse_package_list(em.get("packages"), "manifest.ext4_profile.packages")
            e_digests = _parse_member_digests(
                em.get("expected_member_digests", {}), "manifest.ext4_profile.expected_member_digests"
            )
            ext4_profile = Ext4ProfileSpec(
                description=e_desc,
                default_kernel_profile=e_default_kp,
                volume_label=e_vol,
                block_device=e_blk,
                packages=e_pkgs,
                expected_member_digests=e_digests,
            )
    except ManifestError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise ManifestError(f"Malformed manifest {manifest_path}: {exc}") from exc

    return RuntimeManifest(
        schema_version=schema_version,
        name=name,
        description=desc,
        scope_boundaries=dict(scope_boundaries),
        primary_sources=dict(primary_sources),
        kernel=kernel,
        alternate_kernels=alternate_kernels,
        packages=packages,
        expected_member_digests=member_digests,
        expected_guest_facts=dict(guest_facts),
        xr_profile=xr_profile,
        ext4_profile=ext4_profile,
        source_path=manifest_path,
    )


def resolve_input_file(inputs_dir: Path, filename: str, subdirs: tuple[str, ...]) -> Path | None:
    """Resolve an input file either directly under inputs_dir or inside a known subdir."""
    candidates = [inputs_dir / filename] + [inputs_dir / sub / filename for sub in subdirs]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def verify_inputs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    enable_ext4: bool = False,
    steamframe: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
) -> InputVerificationReport:
    """Verify kernel, pinned Holo Core base packages, and optional XR/ext4/steamframe inputs offline."""
    errors: list[str] = []
    verified: list[VerifiedInput] = []
    kernel_header: KernelHeaderInfo | None = None
    effective_kp = kernel_profile
    if effective_kp is None and (enable_ext4 or steamframe) and manifest.ext4_profile is not None:
        effective_kp = manifest.ext4_profile.default_kernel_profile
    kernel_spec = manifest.select_kernel(effective_kp)

    if steamframe:
        if allow_unpinned_kernel:
            errors.append("Verified --steamframe mode does not allow --allow-unpinned-kernel")
        if manifest.ext4_profile is None:
            errors.append("Manifest does not define an optional 'ext4_profile' section")
        elif kernel_spec.id != manifest.ext4_profile.default_kernel_profile:
            errors.append(
                f"Verified --steamframe mode requires pinned PICO 4 kernel profile "
                f"{manifest.ext4_profile.default_kernel_profile!r}, got {kernel_spec.id!r}"
            )

    if kernel_override is not None:
        kernel_path: Path | None = kernel_override
    else:
        kernel_path = resolve_input_file(inputs_dir, kernel_spec.filename, ("kernel",))

    if kernel_path is None or not kernel_path.is_file():
        errors.append(
            f"Missing kernel input {kernel_spec.filename!r} under {inputs_dir} (or --kernel path)"
        )
    else:
        try:
            kernel_header, pinned_match, kern_errors = verify_kernel_file(
                kernel_spec,
                kernel_path,
                allow_unpinned_kernel=allow_unpinned_kernel and not steamframe,
                _file_digest=_paired_kernel_digest,
            )
        except ManifestError as exc:
            errors.append(str(exc))
        else:
            errors.extend(kern_errors)
            if not kern_errors:
                verified.append(
                    VerifiedInput(
                        role="kernel",
                        name=kernel_spec.id,
                        path=str(kernel_path),
                        size=kernel_header.size,
                        sha256=kernel_header.sha256,
                        pinned=pinned_match,
                    )
                )

    if steamframe:
        # In --steamframe mode, Frame bash-5.3.3-3 and filesystem-2021.12.07-1.26 come from
        # steamframe/ manifests; vm/ supplies BusyBox, glibc (libm/libdl), and optional XR libs.
        needed_base = {"busybox", "glibc"}
        packages_to_verify: list[tuple[str, PackageSpec]] = [
            ("holo_package", pkg) for pkg in manifest.packages if pkg.name in needed_base
        ]
        found_names = {pkg.name for _, pkg in packages_to_verify}
        for missing_name in sorted(needed_base - found_names):
            errors.append(f"Manifest missing required supplemental package {missing_name!r}")
    else:
        packages_to_verify = [("holo_package", pkg) for pkg in manifest.packages]

    if enable_xr:
        if manifest.xr_profile is None:
            errors.append("Manifest does not define an optional 'xr_profile' section")
        else:
            for pkg in manifest.xr_profile.packages:
                packages_to_verify.append(("holo_xr_package", pkg))
    if enable_ext4 and not steamframe:
        if manifest.ext4_profile is None:
            errors.append("Manifest does not define an optional 'ext4_profile' section")
        else:
            for pkg in manifest.ext4_profile.packages:
                packages_to_verify.append(("pico4_open_package", pkg))

    packages = [
        (
            role,
            pkg,
            resolve_input_file(
                inputs_dir, pkg.filename, ("holo", "packages", "overpressure", "p4", pkg.repo)
            ),
        )
        for role, pkg in packages_to_verify
    ]
    digests = archive_file_digests(
        (path for _, _, path in packages if path is not None), follow_symlinks=True
    )
    for role, pkg, pkg_path in packages:
        if pkg_path is None:
            errors.append(f"Missing package {pkg.filename!r} under {inputs_dir}")
            continue
        result = next(digests)
        if isinstance(result, ManifestError):
            errors.append(str(result))
            continue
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
                VerifiedInput(
                    role=role,
                    name=f"{pkg.name}-{pkg.version}",
                    path=str(pkg_path),
                    size=size,
                    sha256=digest,
                    pinned=True,
                )
            )

    if enable_xr:
        for role, label, fpath in (
            ("xr_probe_bin", "Frico ARM64 OpenXR probe CLI", xr_probe_bin),
            ("xr_mock_runtime", "Frico ARM64 mock OpenXR runtime fixture", xr_mock_runtime),
        ):
            if fpath is None:
                continue
            try:
                size, digest = validate_aarch64_elf_file(fpath, label)
            except ManifestError as exc:
                errors.append(str(exc))
            else:
                verified.append(
                    VerifiedInput(
                        role=role,
                        name=fpath.name,
                        path=str(fpath),
                        size=size,
                        sha256=digest,
                        pinned=False,
                    )
                )

    return InputVerificationReport(
        manifest_name=manifest.name,
        kernel_profile=kernel_spec.id,
        enable_xr=enable_xr,
        passed=len(errors) == 0,
        kernel_path=str(kernel_path) if kernel_path is not None else None,
        kernel_header=kernel_header,
        verified_inputs=tuple(verified),
        errors=tuple(errors),
    )
