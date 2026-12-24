# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Safe work directories and the verified driver guest archive closure."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import os
from pathlib import Path
import stat
import struct
from typing import TYPE_CHECKING, Any, Protocol

from frico_xr_driver._smoke_manifest import (
    DriverClosureManifest,
    DriverSmokeError,
    _validate_safe_relpath,
)

if TYPE_CHECKING:
    from frico_vm.initramfs import CpioEntry


class VmManifestApi(Protocol):
    def sha256_file(self, path: Path) -> tuple[int, str]: ...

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


def collect_verified_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
    *,
    vm_helpers: tuple[VmManifestApi, VmArchiveApi],
    verify_package_inputs: Callable[[DriverClosureManifest, Path], dict[str, Any]],
) -> tuple[list[CpioEntry], dict[str, dict[str, Any]]]:
    """Single unified verifier + allowlisted extractor returning ``(CpioEntry[], verified_members)``.

    Verifies every archive's SHA-256 and byte size, extracts only allowlisted files/symlinks
    via ``vm/frico_vm/initramfs.py``, rejects path collisions and file/symlink-vs-directory
    ancestor conflicts before touching disk, and checks every expected member's SHA-256,
    exact size, ELF64 AArch64 header, and GNU Build ID in memory.
    """
    vm_manifest, vm_initramfs = vm_helpers

    check = verify_package_inputs(manifest, pkg_dir)
    if not check["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - " + "\n  - ".join(check["errors"])
        )

    resolved_pkg_dir = pkg_dir.resolve()
    collected: list[CpioEntry] = []
    seen_paths: dict[str, int] = {}
    required_parent_dirs: set[str] = set()
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg in manifest.packages:
        pkg_path = resolved_pkg_dir / pkg.filename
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
