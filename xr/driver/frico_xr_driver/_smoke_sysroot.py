# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Safe work directories and the verified driver guest archive closure."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import TYPE_CHECKING, Any, Protocol

from frico_xr_driver._smoke_manifest import (
    REPO_ROOT,
    DriverClosureManifest,
    DriverPackageSpec,
    DriverSmokeError,
    _validate_safe_relpath,
)

if TYPE_CHECKING:
    from frico_vm.initramfs import CpioEntry


class VmManifestApi(Protocol):
    def validate_aarch64_elf_bytes(self, data: bytes, label: str) -> None: ...


class VmArchiveApi(Protocol):
    def extract_allowlisted_entries(
        self, pkg_path: Path, allowlist: tuple[str, ...]
    ) -> list[CpioEntry]: ...

    def _validate_symlink_target(self, member_path: str, target: str) -> str: ...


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


def _validate_fresh_output_dir(
    out_dir: Path, protected_paths: list[Path], label: str = "work_dir"
) -> Path:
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
            p_type, _p_flags, p_offset, _v, _p, p_filesz = struct.unpack_from(
                "<IIQQQQ", data, off
            )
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


def _file_integrity() -> ModuleType:
    """Load the checkout's existing paired verifier only for package operations."""
    system_src = str(REPO_ROOT / "system" / "src")
    if system_src not in sys.path:
        sys.path.insert(0, system_src)
    from frico_system import _file_integrity as integrity

    return integrity


def _package_directory(pkg_dir: Path) -> Path:
    resolved = pkg_dir.resolve()
    if not resolved.is_dir():
        raise DriverSmokeError(f"Package directory does not exist: {pkg_dir}")
    return resolved


def _size_mismatch(pkg: DriverPackageSpec, actual: int) -> str:
    return f"Size mismatch for {pkg.filename}: expected {pkg.size} B, got {actual} B"


def _sha_mismatch(pkg: DriverPackageSpec, actual: str) -> str:
    return f"SHA-256 mismatch for {pkg.filename}: expected {pkg.sha256}, got {actual}"


def _package_problem(pkg: DriverPackageSpec, path: Path) -> str | None:
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        info = None
    if info is None or not stat.S_ISREG(info.st_mode):
        return f"Missing or non-regular package archive: {pkg.filename}"
    if info.st_size != pkg.size:
        return _size_mismatch(pkg, info.st_size)
    return None


def verify_package_inputs(
    manifest: DriverClosureManifest, pkg_dir: Path
) -> dict[str, Any]:
    """Report the complete offline closure using bounded Rust digests."""
    resolved = _package_directory(pkg_dir)
    integrity = _file_integrity()
    inputs = [
        (pkg, resolved / pkg.filename, _package_problem(pkg, resolved / pkg.filename))
        for pkg in manifest.packages
    ]
    digests = integrity.check_files(
        [
            integrity.FileCheck(path, max_bytes=pkg.size, follow_symlinks=False)
            for pkg, path, problem in inputs
            if problem is None
        ]
    )
    verified: list[dict[str, Any]] = []
    errors: list[str] = []
    for pkg, path, problem in inputs:
        if problem is not None:
            errors.append(problem)
            continue
        result = next(digests)
        if isinstance(result, integrity.IntegrityError):
            errors.append(str(result))
            continue
        actual_sha, actual_size = result
        if actual_size != pkg.size:
            errors.append(_size_mismatch(pkg, actual_size))
            continue
        if actual_sha != pkg.sha256:
            errors.append(_sha_mismatch(pkg, actual_sha))
            continue
        verified.append(
            {
                "name": pkg.name,
                "filename": pkg.filename,
                "path": str(path),
                "size": actual_size,
                "sha256": actual_sha,
            }
        )
    return {
        "manifest_name": manifest.name,
        "pkg_dir": str(resolved),
        "passed": not errors,
        "verified_count": len(verified),
        "expected_count": len(manifest.packages),
        "verified_packages": verified,
        "errors": errors,
    }


def _snapshot_packages(
    manifest: DriverClosureManifest, pkg_dir: Path, scratch: Path
) -> list[tuple[DriverPackageSpec, Path]]:
    integrity = _file_integrity()
    staged: list[tuple[DriverPackageSpec, Path]] = []
    errors: list[str] = []
    for index, pkg in enumerate(manifest.packages):
        source = pkg_dir / pkg.filename
        problem = _package_problem(pkg, source)
        if problem is not None:
            errors.append(problem)
            continue
        try:
            with integrity.verified_package_snapshot(
                source, pkg.sha256, max_bytes=pkg.size, directory=scratch
            ) as (snapshot, (actual_sha, actual_size)):
                if actual_size != pkg.size:
                    errors.append(_size_mismatch(pkg, actual_size))
                    continue
                if actual_sha != pkg.sha256:
                    errors.append(_sha_mismatch(pkg, actual_sha))
                    continue
                # The shared path-only extractor selects its codec by basename.
                package_dir = scratch / str(index)
                package_dir.mkdir(mode=0o700)
                path = package_dir / source.name
                with path.open("xb") as output:
                    shutil.copyfileobj(snapshot, output)
        except integrity.IntegrityError as exc:
            errors.append(str(exc))
            continue
        staged.append((pkg, path))
    if errors:
        raise DriverSmokeError(
            "Input package verification failed:\n  - " + "\n  - ".join(errors)
        )
    return staged


def collect_verified_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
    *,
    vm_helpers: tuple[VmManifestApi, VmArchiveApi],
) -> tuple[list[CpioEntry], dict[str, dict[str, Any]]]:
    """Snapshot the full closure before decoding any package or writing a sysroot."""
    resolved = _package_directory(pkg_dir)
    with TemporaryDirectory(prefix="frico-driver-packages-") as scratch:
        packages = _snapshot_packages(manifest, resolved, Path(scratch))
        return _collect_members(manifest, packages, vm_helpers)


def _collect_members(
    manifest: DriverClosureManifest,
    packages: list[tuple[DriverPackageSpec, Path]],
    vm_helpers: tuple[VmManifestApi, VmArchiveApi],
) -> tuple[list[CpioEntry], dict[str, dict[str, Any]]]:
    vm_manifest, vm_initramfs = vm_helpers
    collected: list[CpioEntry] = []
    seen_paths: dict[str, int] = {}
    required_parent_dirs: set[str] = set()
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg, pkg_path in packages:
        entries = vm_initramfs.extract_allowlisted_entries(pkg_path, pkg.extract_files)
        for entry in entries:
            norm = _validate_safe_relpath(
                entry.path, f"extracted entry from {pkg.filename}"
            )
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
                    if (
                        expected_spec.elf_build_id
                        and actual_bid != expected_spec.elf_build_id
                    ):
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

    missing_members = sorted(
        set(manifest.expected_member_digests) - set(verified_members)
    )
    if missing_members:
        raise DriverSmokeError(
            f"Expected ELF members missing after extraction: {', '.join(missing_members)}"
        )

    return collected, verified_members


def _safe_mkdir_under_root(root: Path, rel_parent: Path) -> Path:
    """Create nested directories under ``root`` component-by-component, refusing symlink ancestors."""
    cur = root
    for part in rel_parent.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise DriverSmokeError(
                f"Refusing to traverse symlink parent directory: {cur}"
            )
        if cur.exists():
            if not cur.is_dir():
                raise DriverSmokeError(
                    f"Expected directory but found non-directory: {cur}"
                )
        else:
            os.mkdir(cur, 0o755)
    return cur
