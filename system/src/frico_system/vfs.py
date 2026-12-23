# SPDX-License-Identifier: MIT
"""Virtual root filesystem staging, usr-merge normalization, and safe archive ingestion.

Never extracts untrusted archive paths or symlinks onto the host filesystem.
Package payloads are verified by independent SHA-256 pin first, streamed through
strict decompression byte caps, and stored in flat content-addressed owner-only
(0600) blobs inside a private scratch directory.
"""

from __future__ import annotations

import bz2
from dataclasses import dataclass, field
import gzip
import hashlib
import io
import lzma
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import subprocess
import tarfile
from typing import Any, BinaryIO, Iterator

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+
except ImportError:  # pragma: no cover - Python 3.10-3.13 fallback
    _stdlib_zstd = None  # type: ignore[assignment]

from .contract import DEFAULT_SOURCE_DATE_EPOCH, validate_package_license_policy
from .integrity import (
    CHUNK_SIZE,
    IntegrityError,
    sha256_file_bounded,
    verify_file_sha256,
    verify_overlay_manifest,
)

# Canonical Arch Linux / Holo Core / SteamOS usr-merge prefixes and symlinks.
USR_MERGE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("bin", "usr/bin"),
    ("sbin", "usr/bin"),
    ("lib", "usr/lib"),
    ("lib64", "usr/lib"),
    ("usr/sbin", "usr/bin"),
    ("usr/lib64", "usr/lib"),
    ("var/run", "run"),
    ("var/lock", "run/lock"),
)

USR_MERGE_SYMLINKS: tuple[tuple[str, str], ...] = (
    ("bin", "usr/bin"),
    ("sbin", "usr/bin"),
    ("lib", "usr/lib"),
    ("lib64", "usr/lib"),
    ("usr/sbin", "bin"),
    ("usr/lib64", "lib"),
    ("var/run", "../run"),
    ("var/lock", "../run/lock"),
)

_USR_MERGE_CANONICAL_TARGET: dict[str, str] = dict(USR_MERGE_PREFIXES)
_USR_MERGE_SYMLINK_MAP: dict[str, str] = dict(USR_MERGE_SYMLINKS)

# Arch package root metadata files that must never be copied into rootfs.
ARCH_PKG_META_FILES: frozenset[str] = frozenset(
    {
        ".PKGINFO",
        ".MTREE",
        ".BUILDINFO",
        ".INSTALL",
        ".CHANGELOG",
    }
)

MAX_PKGINFO_BYTES = 256 * 1024

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


# Shared system traversal directories that should not inherit private host umask 0700
# when normalizing a local directory to root ownership.
_SHARED_SYSTEM_DIRS: frozenset[str] = frozenset(
    {
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/libexec",
        "usr/local",
        "usr/local/bin",
        "usr/local/lib",
        "usr/local/share",
        "usr/share",
        "etc",
        "var",
        "var/lib",
        "opt",
        "run",
        "home",
        "mnt",
    }
)


def _normalize_local_dir_mode(
    mode: int,
    mapped_path: str,
    *,
    is_verified_overlay: bool,
    preserve_host_ownership: bool,
) -> int:
    """Prevent restrictive host umasks from breaking known shared system traversal or verified Frico template dirs.

    Preserves operator-chosen private permissions (such as 0700 on /root, private
    user homes, or arbitrary application subdirectories) in unverified overlays
    and local base directories.
    """
    if preserve_host_ownership:
        return mode
    if mapped_path in _SHARED_SYSTEM_DIRS or is_verified_overlay:
        if (mode & 0o777) in (0o700, 0o750):
            return mode | 0o055
    return mode


class VfsError(ValueError):
    """Raised on unsafe paths, policy violations, resource exhaustion, or merge conflicts."""


@dataclass(frozen=True)
class ResourceLimits:
    max_compressed_pkg_bytes: int = 256 * 1024 * 1024
    max_uncompressed_bytes: int = 512 * 1024 * 1024
    max_file_bytes: int = 128 * 1024 * 1024
    max_entries: int = 100_000
    max_path_len: int = 4096
    max_symlink_len: int = 4096
    max_image_mib: int = 1024


@dataclass
class VfsEntry:
    path: str
    kind: str  # "dir", "file", "symlink", "hardlink"
    mode: int
    uid: int
    gid: int
    mtime: int
    size: int = 0
    sha256: str | None = None
    linkname: str | None = None
    content_path: Path | None = None  # Backing regular file for "file" entries
    source_layer: str = ""
    elf_info: dict[str, Any] | None = None

    def manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": "/" + self.path if self.path else "/",
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "uid": self.uid,
            "gid": self.gid,
            "mtime": self.mtime,
            "size": self.size,
            "source_layer": self.source_layer,
        }
        if self.sha256 is not None:
            rec["sha256"] = self.sha256
        if self.linkname is not None:
            rec["linkname"] = self.linkname
        if self.elf_info is not None:
            rec["elf"] = self.elf_info
        return rec


@dataclass
class PackageRecord:
    filename: str
    sha256: str
    compressed_bytes: int
    pkgname: str
    pkgver: str
    arch: str
    licenses: list[str]
    pkgdesc: str
    entry_count: int
    has_install_script: bool
    alpm_hooks: list[str]
    pin_source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "compressed_bytes": self.compressed_bytes,
            "pkgname": self.pkgname,
            "pkgver": self.pkgver,
            "arch": self.arch,
            "licenses": list(self.licenses),
            "pkgdesc": self.pkgdesc,
            "entry_count": self.entry_count,
            "has_install_script": self.has_install_script,
            "alpm_hooks": list(self.alpm_hooks),
            "pin_source": self.pin_source,
        }


class _BoundedReader(io.RawIOBase):
    """Stream wrapper that enforces a shared uncompressed byte budget on read()."""

    def __init__(self, wrapped: BinaryIO, budget: list[int], max_total: int) -> None:
        self._wrapped = wrapped
        self._budget = budget
        self._max_total = max_total

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk = self._wrapped.read(CHUNK_SIZE if size is None or size < 0 else size)
        if chunk:
            self._budget[0] += len(chunk)
            if self._budget[0] > self._max_total:
                raise VfsError(
                    f"Uncompressed input stream exceeded resource limit ({self._max_total} bytes)"
                )
        return chunk

    def readinto(self, b: bytearray | memoryview) -> int:  # type: ignore[override]
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def normalize_virtual_path(raw: str, *, max_len: int = 4096) -> str:
    """Normalize a tar/overlay path strictly inside the virtual root (no leading '/').

    Returns ``""`` for the root directory itself. Rejects NUL bytes, control
    newlines, and ``..`` traversal components.
    """
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise VfsError(f"Unsafe control character in path: {raw!r}")
    if len(raw) > max_len:
        raise VfsError(f"Path exceeds maximum length ({max_len}): {raw[:80]!r}...")

    stripped = raw.strip("/")
    if not stripped or stripped == ".":
        return ""

    parts: list[str] = []
    for part in stripped.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise VfsError(f"Path traversal component '..' rejected: {raw!r}")
        parts.append(part)

    normalized = "/".join(parts)
    if len(normalized) > max_len:
        raise VfsError(f"Normalized path exceeds maximum length ({max_len})")
    return normalized


def resolve_virtual_symlink(link_path: str, target: str, *, max_len: int = 4096) -> str:
    """Resolve a symlink target strictly within virtual root ``/``.

    Raises :class:`VfsError` if the target is empty, contains NUL/newlines, or
    escapes above virtual ``/`` via ``..``. Returns the resolved virtual path
    without leading slash (``""`` for root).
    """
    if not target:
        raise VfsError(f"Empty symlink target at /{link_path}")
    if "\x00" in target or "\n" in target or "\r" in target:
        raise VfsError(f"Unsafe control character in symlink target at /{link_path}: {target!r}")
    if len(target) > max_len:
        raise VfsError(f"Symlink target exceeds maximum length ({max_len}) at /{link_path}")

    if target.startswith("/"):
        stack: list[str] = []
        raw_parts = target.lstrip("/").split("/")
    else:
        parent = str(PurePosixPath(link_path).parent)
        stack = [] if parent in ("", ".") else parent.split("/")
        raw_parts = target.split("/")

    for part in raw_parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                raise VfsError(
                    f"Symlink /{link_path} -> {target!r} escapes above virtual root '/'"
                )
            stack.pop()
            continue
        stack.append(part)
    return "/".join(stack)


def _rewrite_usr_merge_path(path: str) -> tuple[str, str | None]:
    """Rewrite paths beneath usr-merge aliases to their canonical locations.

    Returns ``(new_path, matched_alias)``. Does NOT rewrite an exact alias
    itself; callers handle exact alias dir/symlink/file semantics explicitly.
    """
    for alias, target in USR_MERGE_PREFIXES:
        prefix = alias + "/"
        if path.startswith(prefix):
            return target + path[len(alias) :], alias
    return path, None


def _compute_relative_symlink(from_link_path: str, to_virtual_path: str) -> str:
    """Compute a clean relative POSIX symlink from ``from_link_path`` to ``to_virtual_path``."""
    from_parent = PurePosixPath(from_link_path).parent
    from_parts = [] if str(from_parent) in ("", ".") else list(from_parent.parts)
    to_parts = [] if not to_virtual_path else to_virtual_path.split("/")

    common = 0
    for a, b in zip(from_parts, to_parts):
        if a != b:
            break
        common += 1
    up = [".."] * (len(from_parts) - common)
    down = to_parts[common:]
    rel = "/".join(up + down)
    return rel if rel else "."


def parse_elf_header(header: bytes) -> dict[str, Any] | None:
    """Parse the first 64 bytes of a regular file if it starts with ELF magic."""
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return None
    ei_class = header[4]
    ei_data = header[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"valid": False, "reason": "unknown ELF class or endianness"}
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack(f"{endian}HH", header[16:20])
    return {
        "valid": True,
        "bits": 32 if ei_class == 1 else 64,
        "endian": "little" if ei_data == 1 else "big",
        "e_type": e_type,
        "e_machine": e_machine,
        "arch": _ELF_MACHINES.get(e_machine, f"unknown({e_machine})"),
    }


def parse_pkginfo(raw: bytes) -> dict[str, Any]:
    """Parse Arch ``.PKGINFO`` key/value pairs without executing anything."""
    if len(raw) > MAX_PKGINFO_BYTES:
        raise VfsError(f".PKGINFO exceeds maximum bounded size ({MAX_PKGINFO_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VfsError(f".PKGINFO is not valid UTF-8: {exc}") from exc

    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {"license": []}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "license":
            if val:
                multi["license"].append(val)
        elif key not in single:
            single[key] = val

    return {
        "pkgname": single.get("pkgname", ""),
        "pkgver": single.get("pkgver", ""),
        "arch": single.get("arch", ""),
        "pkgdesc": single.get("pkgdesc", ""),
        "licenses": multi["license"],
    }


def _open_archive_stream(
    pkg_path: Path,
) -> tuple[BinaryIO, subprocess.Popen[bytes] | None, BinaryIO | None]:
    """Open a streaming decompressor for a verified ``.pkg.tar.*`` or ``.tar`` archive."""
    name = pkg_path.name.lower()
    if name.endswith(".zst") or name.endswith(".zstd"):
        if _stdlib_zstd is not None:
            zf = _stdlib_zstd.open(pkg_path, mode="rb")
            return zf, None, zf
        zstd_bin = _find_system_binary("zstd")
        if zstd_bin is None:
            raise VfsError("Cannot decompress .zst archive: Python lacks compression.zstd and zstd binary not found")
        proc = subprocess.Popen(
            [str(zstd_bin), "-dc", "--no-progress", "--", str(pkg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        return proc.stdout, proc, None
    if name.endswith(".xz"):
        xf = lzma.open(pkg_path, mode="rb")
        return xf, None, xf
    if name.endswith(".gz") or name.endswith(".tgz"):
        gf = gzip.open(pkg_path, mode="rb")
        return gf, None, gf
    if name.endswith(".bz2"):
        bf = bz2.open(pkg_path, mode="rb")
        return bf, None, bf
    if name.endswith(".tar"):
        rf = open(pkg_path, "rb")
        return rf, None, rf
    raise VfsError(f"Unsupported archive compression/format: {pkg_path.name}")


def _find_system_binary(name: str) -> Path | None:
    for prefix in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        cand = Path(prefix) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name)
    return Path(found) if found else None


class VirtualRootFS:
    """In-memory virtual Linux rootfs with private content-addressed blob staging."""

    def __init__(
        self,
        blob_dir: Path,
        *,
        layout: str = "usr-merge",
        source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
        limits: ResourceLimits | None = None,
        allow_suid: bool = False,
        license_policy: str = "foss-only",
        allowed_arches: frozenset[str] = frozenset({"aarch64", "any"}),
        ensure_runtime_dirs: bool = True,
    ) -> None:
        if layout not in ("usr-merge", "preserve"):
            raise VfsError(f"Unsupported root layout mode: {layout!r}")
        self.blob_dir = blob_dir
        self.blob_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.layout = layout
        self.source_date_epoch = int(source_date_epoch)
        self.limits = limits or ResourceLimits()
        self.allow_suid = allow_suid
        self.license_policy = license_policy
        self.allowed_arches = allowed_arches
        self.ensure_runtime_dirs = ensure_runtime_dirs

        self.entries: dict[str, VfsEntry] = {}
        self.packages: list[PackageRecord] = []
        self.layers_applied: list[dict[str, Any]] = []
        self.usr_merge_redirects: list[dict[str, str]] = []
        self.usr_merge_symlink_adjustments: list[dict[str, str]] = []
        self.overridden_paths: list[dict[str, str]] = []
        self.skipped_install_scripts: list[str] = []
        self.unexecuted_alpm_hooks: list[str] = []
        self.suid_paths: list[str] = []
        self._uncompressed_budget: list[int] = [0]
        self._finalized = False

    def _clamp_mtime(self, raw_mtime: int | float | None) -> int:
        if raw_mtime is None:
            return self.source_date_epoch
        val = int(raw_mtime)
        if val < 0:
            return 0
        return min(val, self.source_date_epoch)

    def _validate_mode(self, mode: int, kind: str, path: str) -> int:
        if kind == "symlink":
            return 0o777
        perm = mode & 0o7777
        if perm & 0o6000:
            if not self.allow_suid:
                raise VfsError(
                    f"Refusing setuid/setgid mode {perm:04o} on /{path} "
                    "(pass --allow-suid only for trusted owner bases)"
                )
            self.suid_paths.append("/" + path)
        return perm

    def _check_entry_budget(self, path: str) -> None:
        if path not in self.entries and len(self.entries) >= self.limits.max_entries:
            raise VfsError(
                f"Virtual rootfs exceeded maximum entry limit ({self.limits.max_entries})"
            )

    def _store_blob_stream(self, stream: BinaryIO, expected_size: int | None, path_label: str) -> tuple[Path, str, int, dict[str, Any] | None]:
        """Stream a file payload into a private 0600 content-addressed blob."""
        if expected_size is not None and expected_size > self.limits.max_file_bytes:
            raise VfsError(
                f"File /{path_label} exceeds single-file limit ({expected_size} > {self.limits.max_file_bytes})"
            )

        tmp_path = self.blob_dir / f".tmp-{os.getpid()}-{len(self.entries)}-{self._uncompressed_budget[0]}"
        hasher = hashlib.sha256()
        total = 0
        header = bytearray()

        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as out:
                while True:
                    chunk = stream.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.limits.max_file_bytes:
                        raise VfsError(
                            f"File /{path_label} exceeded single-file limit ({self.limits.max_file_bytes} bytes)"
                        )
                    if expected_size is not None and total > expected_size:
                        raise VfsError(f"Stream length exceeded tar header size for /{path_label}")
                    if len(header) < 64:
                        need = 64 - len(header)
                        header.extend(chunk[:need])
                    hasher.update(chunk)
                    out.write(chunk)
        except BaseException:
            os.close(fd)
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        os.close(fd)

        digest = hasher.hexdigest()
        shard = self.blob_dir / digest[:2]
        shard.mkdir(exist_ok=True, mode=0o700)
        final_blob = shard / digest
        if final_blob.exists():
            tmp_path.unlink(missing_ok=True)
        else:
            os.replace(tmp_path, final_blob)

        elf_info = parse_elf_header(bytes(header))
        return final_blob, digest, total, elf_info

    def _put_entry(
        self,
        entry: VfsEntry,
        *,
        allow_override: bool,
        override_dir_metadata: bool = False,
        seen_in_layer: set[str] | None = None,
    ) -> None:
        if not entry.path:
            return
        self._check_entry_budget(entry.path)
        existing = self.entries.get(entry.path)

        if existing is not None:
            if existing.kind == "dir" and entry.kind == "dir":
                # Replace synthesized defaults; preserve earlier explicit package directory
                # permissions (e.g., filesystem's /tmp 01777 or /root 0750) unless an
                # explicit overlay/recipe dir requests metadata override.
                if override_dir_metadata or existing.source_layer in (
                    "implicit-parent",
                    "runtime-mountpoint",
                    "usr-merge-default",
                ):
                    existing.mode = entry.mode
                    existing.uid = entry.uid
                    existing.gid = entry.gid
                    existing.mtime = entry.mtime
                    existing.source_layer = entry.source_layer
                return
            if existing.kind == "dir" or entry.kind == "dir":
                raise VfsError(
                    f"Type collision at /{entry.path}: existing {existing.kind} ({existing.source_layer}) "
                    f"vs incoming {entry.kind} ({entry.source_layer})"
                )
            if existing.kind == "symlink" and entry.kind == "symlink" and existing.linkname == entry.linkname:
                return
            if seen_in_layer is not None and entry.path in seen_in_layer:
                raise VfsError(
                    f"Duplicate conflicting entry /{entry.path} within single layer {entry.source_layer!r}"
                )
            if not allow_override:
                raise VfsError(
                    f"Conflict at /{entry.path}: already provided by {existing.source_layer!r}"
                )
            self.overridden_paths.append(
                {
                    "path": "/" + entry.path,
                    "previous_layer": existing.source_layer,
                    "new_layer": entry.source_layer,
                }
            )

        self.entries[entry.path] = entry
        if seen_in_layer is not None:
            seen_in_layer.add(entry.path)

    def _map_entry_for_layout(
        self,
        path: str,
        kind: str,
        linkname: str | None,
        source_layer: str,
    ) -> tuple[str, str, str | None]:
        """Apply usr-merge normalization to path and symlink/hardlink targets."""
        if self.layout != "usr-merge":
            if kind == "symlink":
                assert linkname is not None
                resolve_virtual_symlink(path, linkname, max_len=self.limits.max_symlink_len)
            elif kind == "hardlink":
                assert linkname is not None
                linkname = normalize_virtual_path(linkname, max_len=self.limits.max_path_len)
            return path, kind, linkname

        # Case 1: Entry sits directly on a canonical usr-merge alias (e.g., "bin", "usr/sbin", "var/run")
        if path in _USR_MERGE_CANONICAL_TARGET:
            canonical_dir = _USR_MERGE_CANONICAL_TARGET[path]
            canonical_sym = _USR_MERGE_SYMLINK_MAP[path]
            if kind == "symlink":
                assert linkname is not None
                resolved = resolve_virtual_symlink(path, linkname, max_len=self.limits.max_symlink_len)
                if resolved != canonical_dir:
                    raise VfsError(
                        f"Usr-merge alias /{path} symlink points to /{resolved}, expected /{canonical_dir}"
                    )
                return path, "symlink", canonical_sym
            if kind == "dir":
                self.usr_merge_redirects.append(
                    {"from": "/" + path, "to": "/" + canonical_dir, "layer": source_layer, "kind": "dir"}
                )
                return canonical_dir, "dir", None
            raise VfsError(
                f"Cannot place {kind} directly at usr-merge alias /{path} (layer {source_layer!r})"
            )

        # Case 2: Entry sits strictly beneath a usr-merge alias (e.g., "bin/sh", "lib64/ld.so")
        new_path, matched_alias = _rewrite_usr_merge_path(path)
        if matched_alias is not None:
            self.usr_merge_redirects.append(
                {"from": "/" + path, "to": "/" + new_path, "layer": source_layer, "kind": kind}
            )

        if kind == "symlink":
            assert linkname is not None
            orig_resolved = resolve_virtual_symlink(path, linkname, max_len=self.limits.max_symlink_len)
            # If the entry itself was redirected under usr-merge AND linkname is relative,
            # ensure the relative symlink still resolves to the equivalent post-usr-merge target.
            if matched_alias is not None and not linkname.startswith("/"):
                target_after, _ = _rewrite_usr_merge_path(orig_resolved)
                if orig_resolved in _USR_MERGE_CANONICAL_TARGET:
                    target_after = _USR_MERGE_CANONICAL_TARGET[orig_resolved]
                current_resolved = resolve_virtual_symlink(
                    new_path, linkname, max_len=self.limits.max_symlink_len
                )
                current_after, _ = _rewrite_usr_merge_path(current_resolved)
                if current_resolved in _USR_MERGE_CANONICAL_TARGET:
                    current_after = _USR_MERGE_CANONICAL_TARGET[current_resolved]
                if current_after != target_after:
                    adjusted = _compute_relative_symlink(new_path, target_after)
                    self.usr_merge_symlink_adjustments.append(
                        {
                            "path": "/" + new_path,
                            "original_target": linkname,
                            "adjusted_target": adjusted,
                            "layer": source_layer,
                        }
                    )
                    linkname = adjusted
            else:
                resolve_virtual_symlink(new_path, linkname, max_len=self.limits.max_symlink_len)
        elif kind == "hardlink":
            assert linkname is not None
            norm_link = normalize_virtual_path(linkname, max_len=self.limits.max_path_len)
            mapped_link, _ = _rewrite_usr_merge_path(norm_link)
            linkname = mapped_link

        return new_path, kind, linkname

    def add_arch_package(
        self,
        pkg_path: Path,
        expected_sha256: str,
        *,
        pin_source: str = "inline",
        allow_override: bool = True,
    ) -> PackageRecord:
        """Verify an Arch ``.pkg.tar.*`` archive against its SHA-256 pin and ingest it."""
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")

        actual_sha, compressed_size = verify_file_sha256(
            pkg_path,
            expected_sha256,
            max_bytes=self.limits.max_compressed_pkg_bytes,
            label=f"package {pkg_path.name}",
        )

        # First pass metadata holders (Arch packages always put .PKGINFO/.MTREE/.BUILDINFO first,
        # but we still validate policy even if .PKGINFO appears later by staging into a per-package batch.)
        pkginfo: dict[str, Any] | None = None
        has_install = False
        alpm_hooks: list[str] = []
        staged_entries: list[VfsEntry] = []
        seen_in_pkg: set[str] = set()
        layer_name = f"pkg:{pkg_path.name}"

        raw_stream, proc, closable = _open_archive_stream(pkg_path)
        bounded = _BoundedReader(raw_stream, self._uncompressed_budget, self.limits.max_uncompressed_bytes)
        try:
            with tarfile.open(fileobj=bounded, mode="r|") as tf:
                for member in tf:
                    raw_name = member.name
                    meta_name = raw_name[2:] if raw_name.startswith("./") else raw_name
                    if meta_name in ARCH_PKG_META_FILES:
                        if meta_name == ".PKGINFO":
                            if not member.isreg():
                                raise VfsError(f"Non-regular .PKGINFO in {pkg_path.name}")
                            if member.size > MAX_PKGINFO_BYTES:
                                raise VfsError(f".PKGINFO exceeds limit in {pkg_path.name}")
                            ef = tf.extractfile(member)
                            if ef is None:
                                raise VfsError(f"Cannot read .PKGINFO from {pkg_path.name}")
                            pkginfo = parse_pkginfo(ef.read(MAX_PKGINFO_BYTES + 1))
                        elif meta_name == ".INSTALL":
                            has_install = True
                            self.skipped_install_scripts.append(pkg_path.name)
                        continue

                    norm_path = normalize_virtual_path(raw_name, max_len=self.limits.max_path_len)
                    if not norm_path:
                        continue

                    if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
                        raise VfsError(
                            f"Refusing special device/FIFO member /{norm_path} in {pkg_path.name}"
                        )

                    uid = int(member.uid)
                    gid = int(member.gid)
                    mtime = self._clamp_mtime(member.mtime)

                    if member.isdir():
                        kind = "dir"
                        mapped_path, mapped_kind, _ = self._map_entry_for_layout(
                            norm_path, kind, None, layer_name
                        )
                        mode = self._validate_mode(member.mode, mapped_kind, mapped_path)
                        staged_entries.append(
                            VfsEntry(
                                path=mapped_path,
                                kind="dir",
                                mode=mode,
                                uid=uid,
                                gid=gid,
                                mtime=mtime,
                                source_layer=layer_name,
                            )
                        )
                    elif member.issym():
                        mapped_path, mapped_kind, mapped_target = self._map_entry_for_layout(
                            norm_path, "symlink", member.linkname, layer_name
                        )
                        assert mapped_target is not None
                        staged_entries.append(
                            VfsEntry(
                                path=mapped_path,
                                kind="symlink",
                                mode=0o777,
                                uid=uid,
                                gid=gid,
                                mtime=mtime,
                                size=len(mapped_target.encode("utf-8")),
                                linkname=mapped_target,
                                source_layer=layer_name,
                            )
                        )
                    elif member.islnk():
                        mapped_path, mapped_kind, mapped_target = self._map_entry_for_layout(
                            norm_path, "hardlink", member.linkname, layer_name
                        )
                        assert mapped_target is not None
                        staged_entries.append(
                            VfsEntry(
                                path=mapped_path,
                                kind="hardlink",
                                mode=0o644,
                                uid=uid,
                                gid=gid,
                                mtime=mtime,
                                linkname=mapped_target,
                                source_layer=layer_name,
                            )
                        )
                    elif member.isreg():
                        mapped_path, mapped_kind, _ = self._map_entry_for_layout(
                            norm_path, "file", None, layer_name
                        )
                        mode = self._validate_mode(member.mode, "file", mapped_path)
                        ef = tf.extractfile(member)
                        if ef is None:
                            raise VfsError(f"Cannot extract file stream for /{norm_path} in {pkg_path.name}")
                        blob_path, digest, fsize, elf_info = self._store_blob_stream(
                            ef, member.size, mapped_path
                        )
                        if mapped_path.startswith("usr/share/libalpm/hooks/") and mapped_path.endswith(".hook"):
                            alpm_hooks.append("/" + mapped_path)
                        staged_entries.append(
                            VfsEntry(
                                path=mapped_path,
                                kind="file",
                                mode=mode,
                                uid=uid,
                                gid=gid,
                                mtime=mtime,
                                size=fsize,
                                sha256=digest,
                                content_path=blob_path,
                                source_layer=layer_name,
                                elf_info=elf_info,
                            )
                        )
                    else:
                        raise VfsError(
                            f"Refusing unsupported tar member type {member.type!r} at /{norm_path} in {pkg_path.name}"
                        )
        except (tarfile.TarError, lzma.LZMAError, OSError) as exc:
            if isinstance(exc, VfsError):
                raise
            raise VfsError(f"Failed to read archive {pkg_path.name}: {exc}") from exc
        finally:
            if closable is not None:
                try:
                    closable.close()
                except OSError:
                    pass
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.kill()
                    _, err = proc.communicate(timeout=5)
                except Exception:
                    err = b""
                if proc.returncode not in (0, None, -9):
                    raise VfsError(
                        f"zstd decompression failed for {pkg_path.name} (rc={proc.returncode}): "
                        f"{err.decode('utf-8', errors='replace').strip()}"
                    )

        if pkginfo is None:
            raise VfsError(
                f"Package {pkg_path.name} is missing .PKGINFO metadata (required for arch and license validation)"
            )

        pkgname = pkginfo["pkgname"] or pkg_path.name
        pkgver = pkginfo["pkgver"]
        arch = pkginfo["arch"]
        licenses = pkginfo["licenses"]
        pkgdesc = pkginfo["pkgdesc"]

        if arch not in self.allowed_arches:
            raise VfsError(
                f"Package {pkgname!r} ({pkg_path.name}) has disallowed architecture {arch!r}; "
                f"allowed: {sorted(self.allowed_arches)}"
            )

        policy_violations = validate_package_license_policy(
            pkgname, licenses, policy=self.license_policy
        )
        if policy_violations:
            raise VfsError("; ".join(policy_violations))

        for entry in staged_entries:
            self._put_entry(entry, allow_override=allow_override, seen_in_layer=seen_in_pkg)

        self.unexecuted_alpm_hooks.extend(alpm_hooks)
        rec = PackageRecord(
            filename=pkg_path.name,
            sha256=actual_sha,
            compressed_bytes=compressed_size,
            pkgname=pkgname,
            pkgver=pkgver,
            arch=arch,
            licenses=licenses,
            pkgdesc=pkgdesc,
            entry_count=len(staged_entries),
            has_install_script=has_install,
            alpm_hooks=alpm_hooks,
            pin_source=pin_source,
        )
        self.packages.append(rec)
        self.layers_applied.append(
            {
                "kind": "arch_package",
                "name": pkg_path.name,
                "pkgname": pkgname,
                "pkgver": pkgver,
                "arch": arch,
                "sha256": actual_sha,
                "entries": len(staged_entries),
            }
        )
        return rec

    def add_local_directory(
        self,
        root_dir: Path,
        *,
        layer_kind: str = "base_dir",
        target_prefix: str = "",
        preserve_host_ownership: bool = False,
        default_uid: int = 0,
        default_gid: int = 0,
        verify_manifest: bool = False,
        manifest_sha256: str | None = None,
        allow_override: bool = True,
    ) -> dict[str, Any]:
        """Ingest a prepared local base rootfs or Frico overlay directory strictly read-only.

        Never follows host symlinks (uses ``os.lstat`` / ``O_NOFOLLOW``). Stores
        symlinks verbatim inside the virtual root after checking confinement.
        """
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")

        if os.path.islink(root_dir):
            raise VfsError(f"Refusing symlink directory root: {root_dir}")
        if not root_dir.is_dir():
            raise VfsError(f"Directory does not exist: {root_dir}")

        manifest_info: dict[str, Any] | None = None
        allowed_verified_files: set[str] | None = None
        allowed_verified_dirs: set[str] | None = None
        if verify_manifest or manifest_sha256 is not None:
            manifest_info = verify_overlay_manifest(
                root_dir, expected_manifest_sha256=manifest_sha256
            )
            allowed_verified_files = set(manifest_info["allowed_files"])
            allowed_verified_dirs = set(manifest_info["implied_dirs"])

        norm_prefix = normalize_virtual_path(target_prefix, max_len=self.limits.max_path_len) if target_prefix else ""
        layer_name = f"{layer_kind}:{root_dir.name}"
        added_count = 0
        seen_in_layer: set[str] = set()

        # Deterministic sorted walk without ever following symlinks
        def _walk_dir(host_dir: Path, rel_parts: list[str]) -> Iterator[tuple[Path, str, os.stat_result]]:
            try:
                entries = sorted(os.scandir(host_dir), key=lambda e: e.name)
            except OSError as exc:
                raise VfsError(f"Cannot scan directory {host_dir}: {exc}") from exc
            for dirent in entries:
                if dirent.name in (".", ".."):
                    continue
                child_path = Path(dirent.path)
                st = os.lstat(child_path)
                child_rel_parts = rel_parts + [dirent.name]
                child_rel = "/".join(child_rel_parts)
                yield child_path, child_rel, st
                if stat.S_ISDIR(st.st_mode):
                    yield from _walk_dir(child_path, child_rel_parts)

        for host_item, rel_path, st in _walk_dir(root_dir, []):
            if manifest_info is not None:
                assert allowed_verified_files is not None and allowed_verified_dirs is not None
                if stat.S_ISDIR(st.st_mode):
                    if rel_path not in allowed_verified_dirs:
                        raise IntegrityError(
                            f"Verified overlay contains unlisted directory: {rel_path!r}"
                        )
                elif stat.S_ISREG(st.st_mode):
                    if rel_path not in allowed_verified_files:
                        raise IntegrityError(
                            f"Verified overlay contains unlisted file: {rel_path!r}"
                        )
                else:
                    raise IntegrityError(
                        f"Verified overlay contains unlisted/disallowed entry: {rel_path!r}"
                    )

            combined = f"{norm_prefix}/{rel_path}" if norm_prefix else rel_path
            norm_path = normalize_virtual_path(combined, max_len=self.limits.max_path_len)
            uid = st.st_uid if preserve_host_ownership else default_uid
            gid = st.st_gid if preserve_host_ownership else default_gid
            mtime = self._clamp_mtime(st.st_mtime)

            if stat.S_ISDIR(st.st_mode):
                mapped_path, _, _ = self._map_entry_for_layout(norm_path, "dir", None, layer_name)
                mode = self._validate_mode(st.st_mode, "dir", mapped_path)
                mode = _normalize_local_dir_mode(
                    mode,
                    mapped_path,
                    is_verified_overlay=(manifest_info is not None),
                    preserve_host_ownership=preserve_host_ownership,
                )
                self._put_entry(
                    VfsEntry(
                        path=mapped_path,
                        kind="dir",
                        mode=mode,
                        uid=uid,
                        gid=gid,
                        mtime=mtime,
                        source_layer=layer_name,
                    ),
                    allow_override=allow_override,
                    override_dir_metadata=False,
                    seen_in_layer=seen_in_layer,
                )
                added_count += 1
            elif stat.S_ISLNK(st.st_mode):
                target = os.readlink(host_item)
                mapped_path, _, mapped_target = self._map_entry_for_layout(
                    norm_path, "symlink", target, layer_name
                )
                assert mapped_target is not None
                self._put_entry(
                    VfsEntry(
                        path=mapped_path,
                        kind="symlink",
                        mode=0o777,
                        uid=uid,
                        gid=gid,
                        mtime=mtime,
                        size=len(mapped_target.encode("utf-8")),
                        linkname=mapped_target,
                        source_layer=layer_name,
                    ),
                    allow_override=allow_override,
                    seen_in_layer=seen_in_layer,
                )
                added_count += 1
            elif stat.S_ISREG(st.st_mode):
                mapped_path, _, _ = self._map_entry_for_layout(norm_path, "file", None, layer_name)
                mode = self._validate_mode(st.st_mode, "file", mapped_path)
                if st.st_size > self.limits.max_file_bytes:
                    raise VfsError(
                        f"Local file {host_item} exceeds single-file limit ({self.limits.max_file_bytes} bytes)"
                    )
                self._uncompressed_budget[0] += st.st_size
                if self._uncompressed_budget[0] > self.limits.max_uncompressed_bytes:
                    raise VfsError(
                        f"Total ingested bytes exceeded limit ({self.limits.max_uncompressed_bytes} bytes)"
                    )
                digest, actual_size = sha256_file_bounded(
                    host_item, max_bytes=self.limits.max_file_bytes, follow_symlinks=False
                )
                # Read first 64 bytes safely for ELF inspection
                fd = os.open(host_item, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    header = os.read(fd, 64)
                finally:
                    os.close(fd)
                elf_info = parse_elf_header(header)
                self._put_entry(
                    VfsEntry(
                        path=mapped_path,
                        kind="file",
                        mode=mode,
                        uid=uid,
                        gid=gid,
                        mtime=mtime,
                        size=actual_size,
                        sha256=digest,
                        content_path=host_item,
                        source_layer=layer_name,
                        elf_info=elf_info,
                    ),
                    allow_override=allow_override,
                    seen_in_layer=seen_in_layer,
                )
                added_count += 1
            else:
                raise VfsError(f"Refusing non-regular special file in local directory: {host_item}")

        summary: dict[str, Any] = {
            "kind": layer_kind,
            "source_name": root_dir.name,
            "target_prefix": "/" + norm_prefix if norm_prefix else "/",
            "entries": added_count,
            "preserve_host_ownership": preserve_host_ownership,
            "overlay_manifest_verified": manifest_info is not None,
            "trust_scope": (
                "manifest_verified_integrity_only"
                if manifest_info is not None
                else "operator_trusted_unverified"
            ),
        }
        if manifest_info is not None:
            summary["overlay_manifest_sha256"] = manifest_info["manifest_sha256"]
            summary["overlay_verified_file_count"] = len(manifest_info["verified_files"])
        self.layers_applied.append(summary)
        return summary

    def add_injected_file(
        self,
        src_path: Path,
        dest_virtual_path: str,
        *,
        mode: int | None = None,
        uid: int = 0,
        gid: int = 0,
        expected_sha256: str | None = None,
        layer_label: str = "inject",
        allow_override: bool = True,
    ) -> VfsEntry:
        """Inject an explicit Frico binary or config file at a target path in the rootfs."""
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")

        if expected_sha256 is not None:
            verify_file_sha256(
                src_path,
                expected_sha256,
                max_bytes=self.limits.max_file_bytes,
                label=f"injected file {src_path.name}",
            )

        norm_dest = normalize_virtual_path(dest_virtual_path, max_len=self.limits.max_path_len)
        if not norm_dest:
            raise VfsError("Injected file destination cannot be '/'")

        layer_name = f"{layer_label}:{src_path.name}"
        mapped_path, _, _ = self._map_entry_for_layout(norm_dest, "file", None, layer_name)

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(src_path, flags)
        except OSError as exc:
            raise VfsError(f"Cannot safely open injected file {src_path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise VfsError(f"Injected source is not a regular file: {src_path}")
            if st.st_size > self.limits.max_file_bytes:
                raise VfsError(
                    f"Injected file {src_path} exceeds single-file limit ({self.limits.max_file_bytes} bytes)"
                )
            self._uncompressed_budget[0] += st.st_size
            if self._uncompressed_budget[0] > self.limits.max_uncompressed_bytes:
                raise VfsError(
                    f"Total ingested bytes exceeded limit ({self.limits.max_uncompressed_bytes} bytes)"
                )
            chosen_mode = st.st_mode if mode is None else mode
            valid_mode = self._validate_mode(chosen_mode, "file", mapped_path)
            with os.fdopen(fd, "rb", closefd=False) as fh:
                blob_path, digest, fsize, elf_info = self._store_blob_stream(fh, st.st_size, mapped_path)
        finally:
            os.close(fd)

        entry = VfsEntry(
            path=mapped_path,
            kind="file",
            mode=valid_mode,
            uid=uid,
            gid=gid,
            mtime=self.source_date_epoch,
            size=fsize,
            sha256=digest,
            content_path=blob_path,
            source_layer=layer_name,
            elf_info=elf_info,
        )
        self._put_entry(entry, allow_override=allow_override)
        self.layers_applied.append(
            {
                "kind": "inject_file",
                "source_name": src_path.name,
                "dest": "/" + mapped_path,
                "mode": f"{valid_mode:04o}",
                "sha256": digest,
                "size": fsize,
            }
        )
        return entry

    def add_inline_bytes(
        self,
        dest_virtual_path: str,
        payload: bytes,
        *,
        mode: int = 0o644,
        uid: int = 0,
        gid: int = 0,
        source_layer: str = "frico:generated",
        allow_override: bool = True,
    ) -> VfsEntry:
        """Add small generated metadata bytes (e.g. embedded assembly info JSON)."""
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")
        norm_dest = normalize_virtual_path(dest_virtual_path, max_len=self.limits.max_path_len)
        if not norm_dest:
            raise VfsError("Generated file destination cannot be '/'")
        mapped_path, _, _ = self._map_entry_for_layout(norm_dest, "file", None, source_layer)
        valid_mode = self._validate_mode(mode, "file", mapped_path)
        self._uncompressed_budget[0] += len(payload)
        if self._uncompressed_budget[0] > self.limits.max_uncompressed_bytes:
            raise VfsError("Total ingested bytes exceeded resource limit")
        blob_path, digest, fsize, elf_info = self._store_blob_stream(
            io.BytesIO(payload), len(payload), mapped_path
        )
        entry = VfsEntry(
            path=mapped_path,
            kind="file",
            mode=valid_mode,
            uid=uid,
            gid=gid,
            mtime=self.source_date_epoch,
            size=fsize,
            sha256=digest,
            content_path=blob_path,
            source_layer=source_layer,
            elf_info=elf_info,
        )
        self._put_entry(entry, allow_override=allow_override)
        return entry

    def add_symlink(
        self,
        dest_virtual_path: str,
        target: str,
        *,
        uid: int = 0,
        gid: int = 0,
        source_layer: str = "recipe:symlink",
        allow_override: bool = True,
    ) -> VfsEntry:
        """Add an explicit symlink inside the virtual rootfs."""
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")
        norm_dest = normalize_virtual_path(dest_virtual_path, max_len=self.limits.max_path_len)
        if not norm_dest:
            raise VfsError("Symlink destination cannot be '/'")
        mapped_path, _, mapped_target = self._map_entry_for_layout(
            norm_dest, "symlink", target, source_layer
        )
        assert mapped_target is not None
        entry = VfsEntry(
            path=mapped_path,
            kind="symlink",
            mode=0o777,
            uid=uid,
            gid=gid,
            mtime=self.source_date_epoch,
            size=len(mapped_target.encode("utf-8")),
            linkname=mapped_target,
            source_layer=source_layer,
        )
        self._put_entry(entry, allow_override=allow_override)
        return entry

    def add_directory(
        self,
        dest_virtual_path: str,
        *,
        mode: int = 0o755,
        uid: int = 0,
        gid: int = 0,
        source_layer: str = "recipe:dir",
        allow_override: bool = False,
    ) -> VfsEntry:
        """Ensure an explicit directory exists inside the virtual rootfs."""
        if self._finalized:
            raise VfsError("Cannot add inputs after finalize()")
        norm_dest = normalize_virtual_path(dest_virtual_path, max_len=self.limits.max_path_len)
        if not norm_dest:
            raise VfsError("Explicit directory cannot be '/'")
        mapped_path, _, _ = self._map_entry_for_layout(norm_dest, "dir", None, source_layer)
        valid_mode = self._validate_mode(mode, "dir", mapped_path)
        entry = VfsEntry(
            path=mapped_path,
            kind="dir",
            mode=valid_mode,
            uid=uid,
            gid=gid,
            mtime=self.source_date_epoch,
            source_layer=source_layer,
        )
        self._put_entry(
            entry,
            allow_override=allow_override,
            override_dir_metadata=allow_override,
        )
        return self.entries[mapped_path]

    def finalize(self) -> None:
        """Finalize usr-merge symlinks, parent directories, runtime mountpoints, and hardlinks."""
        if self._finalized:
            return

        if self.layout == "usr-merge":
            # Ensure canonical usr-merge targets and symlinks exist
            for target_dir in ("usr", "usr/bin", "usr/lib", "run", "run/lock", "var"):
                if target_dir not in self.entries:
                    self._put_entry(
                        VfsEntry(
                            path=target_dir,
                            kind="dir",
                            mode=0o755,
                            uid=0,
                            gid=0,
                            mtime=self.source_date_epoch,
                            source_layer="usr-merge-default",
                        ),
                        allow_override=False,
                    )
            for alias, sym_target in USR_MERGE_SYMLINKS:
                if alias not in self.entries:
                    self._put_entry(
                        VfsEntry(
                            path=alias,
                            kind="symlink",
                            mode=0o777,
                            uid=0,
                            gid=0,
                            mtime=self.source_date_epoch,
                            size=len(sym_target.encode("utf-8")),
                            linkname=sym_target,
                            source_layer="usr-merge-default",
                        ),
                        allow_override=False,
                    )

        if self.ensure_runtime_dirs:
            runtime_dirs: tuple[tuple[str, int], ...] = (
                ("dev", 0o755),
                ("proc", 0o555),
                ("sys", 0o555),
                ("run", 0o755),
                ("tmp", 0o1777),
                ("data", 0o755),
            )
            for dpath, dmode in runtime_dirs:
                if dpath not in self.entries:
                    self._put_entry(
                        VfsEntry(
                            path=dpath,
                            kind="dir",
                            mode=dmode,
                            uid=0,
                            gid=0,
                            mtime=self.source_date_epoch,
                            source_layer="runtime-mountpoint",
                        ),
                        allow_override=False,
                    )

        # Ensure every ancestor directory exists and is actually a directory (not file/symlink)
        existing_paths = list(self.entries.keys())
        for path in existing_paths:
            parts = path.split("/")
            for i in range(1, len(parts)):
                parent = "/".join(parts[:i])
                parent_entry = self.entries.get(parent)
                if parent_entry is None:
                    self._check_entry_budget(parent)
                    self.entries[parent] = VfsEntry(
                        path=parent,
                        kind="dir",
                        mode=0o755,
                        uid=0,
                        gid=0,
                        mtime=self.source_date_epoch,
                        source_layer="implicit-parent",
                    )
                elif parent_entry.kind != "dir":
                    raise VfsError(
                        f"Invalid hierarchy: /{path} requires parent /{parent} to be a directory, "
                        f"but it is a {parent_entry.kind}"
                    )

        # Validate hardlinks and synchronize inode metadata with their target regular file
        # (prevents mke2fs -d tarball from overwriting shared inode mode/uid/gid with hardlink defaults).
        for entry in self.entries.values():
            if entry.kind == "hardlink":
                assert entry.linkname is not None
                target = self.entries.get(entry.linkname)
                if target is None or target.kind != "file":
                    raise VfsError(
                        f"Hardlink /{entry.path} -> /{entry.linkname} does not reference a regular file"
                    )
                entry.mode = target.mode
                entry.uid = target.uid
                entry.gid = target.gid
                entry.mtime = target.mtime
                entry.size = target.size
                entry.sha256 = target.sha256

        self._finalized = True

    def sorted_entries(self) -> list[VfsEntry]:
        """Return entries in deterministic order: directories (parent-first), files, symlinks, hardlinks."""
        if not self._finalized:
            self.finalize()

        def _sort_key(e: VfsEntry) -> tuple[int, int, str]:
            depth = e.path.count("/")
            # Directories first (parent-first), then regular files (so hardlink targets always exist!),
            # then symlinks & hardlinks.
            kind_rank = {"dir": 0, "file": 1, "symlink": 2, "hardlink": 3}[e.kind]
            return (kind_rank, depth, e.path)

        return sorted(self.entries.values(), key=_sort_key)

    def compute_tree_sha256(self, *, label: str) -> str:
        """Compute deterministic canonical digest over all sorted VFS metadata and content hashes."""
        hasher = hashlib.sha256()
        hasher.update(f"frico-vfs-v1\nlayout={self.layout}\nlabel={label}\nepoch={self.source_date_epoch}\n".encode("utf-8"))
        for e in self.sorted_entries():
            line = (
                f"{e.path}\t{e.kind}\t{e.mode:04o}\t{e.uid}:{e.gid}\t"
                f"{e.mtime}\t{e.size}\t{e.sha256 or ''}\t{e.linkname or ''}\n"
            )
            hasher.update(line.encode("utf-8"))
        return hasher.hexdigest()

    def collect_elf_summary(self) -> dict[str, Any]:
        """Summarize parsed ELF headers across assembled regular files."""
        counts: dict[str, int] = {}
        samples: list[dict[str, Any]] = []
        foreign_arches: list[str] = []
        for e in sorted(self.entries.values(), key=lambda item: item.path):
            if e.kind == "file" and e.elf_info is not None:
                arch = str(e.elf_info.get("arch", "invalid"))
                counts[arch] = counts.get(arch, 0) + 1
                if len(samples) < 64:
                    samples.append(
                        {
                            "path": "/" + e.path,
                            "arch": arch,
                            "bits": e.elf_info.get("bits"),
                            "endian": e.elf_info.get("endian"),
                            "source_layer": e.source_layer,
                        }
                    )
                if arch != "aarch64":
                    foreign_arches.append(f"/{e.path} ({arch})")
        return {
            "total_elf_files": sum(counts.values()),
            "counts_by_arch": counts,
            "foreign_arch_elfs": foreign_arches,
            "samples": samples,
        }

    def estimate_used_bytes(self) -> tuple[int, int]:
        """Return ``(estimated_disk_bytes_4k_aligned, inode_count)``."""
        if not self._finalized:
            self.finalize()
        block = 4096
        total = block * 4  # root dir + lost+found + overhead
        inodes = 16
        for e in self.entries.values():
            if e.kind == "hardlink":
                continue  # shares inode & data blocks with target
            inodes += 1
            if e.kind == "dir":
                total += block
            elif e.kind == "file":
                if e.size > 0:
                    total += ((e.size + block - 1) // block) * block
            elif e.kind == "symlink":
                if e.size > 60:
                    total += ((e.size + block - 1) // block) * block
        return total, inodes

    def write_canonical_tar(self, tar_path: Path) -> None:
        """Emit a deterministic POSIX PAX tarball suitable for ``mke2fs -d <tarball>``.

        Re-verifies content SHA-256 while streaming host files to eliminate TOCTOU.
        """
        if not self._finalized:
            self.finalize()

        fd = os.open(tar_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as raw_fh:
                with tarfile.open(fileobj=raw_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                    for e in self.sorted_entries():
                        ti = tarfile.TarInfo(name=e.path)
                        ti.uid = e.uid
                        ti.gid = e.gid
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = e.mtime
                        ti.mode = e.mode

                        if e.kind == "dir":
                            ti.type = tarfile.DIRTYPE
                            ti.size = 0
                            tf.addfile(ti)
                        elif e.kind == "symlink":
                            assert e.linkname is not None
                            ti.type = tarfile.SYMTYPE
                            ti.linkname = e.linkname
                            ti.size = 0
                            tf.addfile(ti)
                        elif e.kind == "hardlink":
                            assert e.linkname is not None
                            ti.type = tarfile.LNKTYPE
                            ti.linkname = e.linkname
                            ti.size = 0
                            tf.addfile(ti)
                        elif e.kind == "file":
                            assert e.content_path is not None and e.sha256 is not None
                            ti.type = tarfile.REGTYPE
                            ti.size = e.size
                            src_fd = os.open(
                                e.content_path,
                                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                            )
                            try:
                                # Wrap stream to verify SHA-256 & exact length during emission (anti-TOCTOU)
                                with os.fdopen(src_fd, "rb", closefd=False) as src_fh:
                                    verifier = _HashingStream(src_fh, e.size, e.path)
                                    tf.addfile(ti, verifier)
                                    if verifier.bytes_read != e.size:
                                        raise VfsError(
                                            f"Source file /{e.path} changed size while emitting tar"
                                        )
                                    if verifier.hexdigest() != e.sha256:
                                        raise VfsError(
                                            f"Source file /{e.path} changed content while emitting tar"
                                        )
                            finally:
                                os.close(src_fd)
        except BaseException:
            os.close(fd)
            try:
                tar_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        os.close(fd)


class _HashingStream(io.RawIOBase):
    """Read-through verifier confirming exact byte count and SHA-256 during tar write."""

    def __init__(self, wrapped: BinaryIO, expected_size: int, label: str) -> None:
        self._wrapped = wrapped
        self._expected_size = expected_size
        self._label = label
        self._hasher = hashlib.sha256()
        self.bytes_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk = self._wrapped.read(CHUNK_SIZE if size is None or size < 0 else size)
        if chunk:
            self.bytes_read += len(chunk)
            if self.bytes_read > self._expected_size:
                raise VfsError(f"Source file /{self._label} grew beyond expected size")
            self._hasher.update(chunk)
        return chunk

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()
