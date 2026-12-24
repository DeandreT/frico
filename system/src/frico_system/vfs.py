# SPDX-License-Identifier: MIT
"""Virtual root filesystem staging, usr-merge normalization, and safe archive ingestion.

Never extracts untrusted archive paths or symlinks onto the host filesystem.
Package payloads are verified by independent SHA-256 pin first, streamed through
strict decompression byte caps, and stored in flat content-addressed owner-only
(0600) blobs inside a private scratch directory.
"""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any, BinaryIO, cast

from . import _vfs_archives, _vfs_local, _vfs_paths, _vfs_records, _vfs_tar
from ._file_integrity import verified_package_snapshot
from ._vfs_archives import ArchiveStream, ReadableStream
from ._vfs_records import PackageRecord, ResourceLimits, VfsEntry, VfsError
from .contract import DEFAULT_SOURCE_DATE_EPOCH, validate_package_license_policy
from .integrity import (
    CHUNK_SIZE,
    verify_file_sha256,
    verify_overlay_manifest,
)

if TYPE_CHECKING:
    from _typeshed import WriteableBuffer

# Public imports and archive-reader hooks remain available at this module boundary.
ARCH_PKG_META_FILES = _vfs_archives.ARCH_PKG_META_FILES
MAX_PKGINFO_BYTES = _vfs_archives.MAX_PKGINFO_BYTES
IntegrityError = _vfs_local.IntegrityError
USR_MERGE_PREFIXES = _vfs_paths.USR_MERGE_PREFIXES
USR_MERGE_SYMLINKS = _vfs_paths.USR_MERGE_SYMLINKS
_USR_MERGE_CANONICAL_TARGET = _vfs_paths._USR_MERGE_CANONICAL_TARGET
_USR_MERGE_SYMLINK_MAP = _vfs_paths._USR_MERGE_SYMLINK_MAP
_SHARED_SYSTEM_DIRS = _vfs_paths._SHARED_SYSTEM_DIRS
_ELF_MACHINES = _vfs_records._ELF_MACHINES
_stdlib_zstd = _vfs_archives.load_stdlib_zstd()
_find_system_binary = _vfs_archives._find_system_binary
_compute_relative_symlink = _vfs_paths._compute_relative_symlink
normalize_virtual_path = _vfs_paths.normalize_virtual_path
resolve_virtual_symlink = _vfs_paths.resolve_virtual_symlink
bz2 = _vfs_archives.bz2
gzip = _vfs_archives.gzip
lzma = _vfs_archives.lzma
shutil = _vfs_archives.shutil
struct = _vfs_records.struct
subprocess = _vfs_archives.subprocess
tarfile = _vfs_archives.tarfile


def _rewrite_usr_merge_path(path: str) -> tuple[str, str | None]:
    return _vfs_paths._rewrite_usr_merge_path(path, USR_MERGE_PREFIXES)


def _normalize_local_dir_mode(
    mode: int,
    mapped_path: str,
    *,
    is_verified_overlay: bool,
    preserve_host_ownership: bool,
) -> int:
    return _vfs_paths._normalize_local_dir_mode(
        mode,
        mapped_path,
        _SHARED_SYSTEM_DIRS,
        is_verified_overlay=is_verified_overlay,
        preserve_host_ownership=preserve_host_ownership,
    )


def parse_elf_header(header: bytes) -> dict[str, Any] | None:
    """Parse the first 64 bytes of a regular file if it starts with ELF magic."""
    return _vfs_records.parse_elf_header(header, _ELF_MACHINES)


def parse_pkginfo(raw: bytes) -> dict[str, Any]:
    """Parse Arch .PKGINFO without executing anything."""
    return _vfs_archives.parse_pkginfo(raw, MAX_PKGINFO_BYTES)


def _open_archive_stream(
    pkg_path: Path, *, snapshot: BinaryIO | None = None
) -> ArchiveStream:
    return _vfs_archives._open_archive_stream(
        pkg_path,
        stdlib_zstd=_stdlib_zstd,
        find_binary=_find_system_binary,
        snapshot=snapshot,
    )


class _BoundedReader(io.RawIOBase):
    """Stream wrapper that enforces a shared uncompressed byte budget on read()."""

    def __init__(
        self, wrapped: ReadableStream, budget: list[int], max_total: int
    ) -> None:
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

    def readinto(self, b: WriteableBuffer) -> int:
        # Keep the byte-buffer slice behavior of the original raw reader.
        buffer = cast("bytearray", b)
        data = self.read(len(buffer))
        n = len(data)
        buffer[:n] = data
        return n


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

    def _clamp_mtime(self, raw_mtime: float | None) -> int:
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

    def _store_blob_stream(
        self, stream: ReadableStream, expected_size: int | None, path_label: str
    ) -> tuple[Path, str, int, dict[str, Any] | None]:
        """Stream a file payload into a private 0600 content-addressed blob."""
        if expected_size is not None and expected_size > self.limits.max_file_bytes:
            raise VfsError(
                f"File /{path_label} exceeds single-file limit ({expected_size} > {self.limits.max_file_bytes})"
            )

        tmp_path = (
            self.blob_dir
            / f".tmp-{os.getpid()}-{len(self.entries)}-{self._uncompressed_budget[0]}"
        )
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
                        raise VfsError(
                            f"Stream length exceeded tar header size for /{path_label}"
                        )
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
            if (
                existing.kind == "symlink"
                and entry.kind == "symlink"
                and existing.linkname == entry.linkname
            ):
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
                resolve_virtual_symlink(
                    path, linkname, max_len=self.limits.max_symlink_len
                )
            elif kind == "hardlink":
                assert linkname is not None
                linkname = normalize_virtual_path(
                    linkname, max_len=self.limits.max_path_len
                )
            return path, kind, linkname

        # Case 1: Entry sits directly on a canonical usr-merge alias (e.g., "bin", "usr/sbin", "var/run")
        if path in _USR_MERGE_CANONICAL_TARGET:
            canonical_dir = _USR_MERGE_CANONICAL_TARGET[path]
            canonical_sym = _USR_MERGE_SYMLINK_MAP[path]
            if kind == "symlink":
                assert linkname is not None
                resolved = resolve_virtual_symlink(
                    path, linkname, max_len=self.limits.max_symlink_len
                )
                if resolved != canonical_dir:
                    raise VfsError(
                        f"Usr-merge alias /{path} symlink points to /{resolved}, expected /{canonical_dir}"
                    )
                return path, "symlink", canonical_sym
            if kind == "dir":
                self.usr_merge_redirects.append(
                    {
                        "from": "/" + path,
                        "to": "/" + canonical_dir,
                        "layer": source_layer,
                        "kind": "dir",
                    }
                )
                return canonical_dir, "dir", None
            raise VfsError(
                f"Cannot place {kind} directly at usr-merge alias /{path} (layer {source_layer!r})"
            )

        # Case 2: Entry sits strictly beneath a usr-merge alias (e.g., "bin/sh", "lib64/ld.so")
        new_path, matched_alias = _rewrite_usr_merge_path(path)
        if matched_alias is not None:
            self.usr_merge_redirects.append(
                {
                    "from": "/" + path,
                    "to": "/" + new_path,
                    "layer": source_layer,
                    "kind": kind,
                }
            )

        if kind == "symlink":
            assert linkname is not None
            orig_resolved = resolve_virtual_symlink(
                path, linkname, max_len=self.limits.max_symlink_len
            )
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
                resolve_virtual_symlink(
                    new_path, linkname, max_len=self.limits.max_symlink_len
                )
        elif kind == "hardlink":
            assert linkname is not None
            norm_link = normalize_virtual_path(
                linkname, max_len=self.limits.max_path_len
            )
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
        with verified_package_snapshot(
            pkg_path,
            expected_sha256,
            max_bytes=self.limits.max_compressed_pkg_bytes,
            directory=self.blob_dir,
        ) as (snapshot, digest):
            return _vfs_archives.ingest_arch_package(
                self,
                pkg_path,
                digest,
                pin_source=pin_source,
                allow_override=allow_override,
                open_stream=lambda path: _open_archive_stream(path, snapshot=snapshot),
                limit_stream=_BoundedReader,
                parse_metadata=parse_pkginfo,
                normalize_path=normalize_virtual_path,
                validate_licenses=validate_package_license_policy,
                metadata_files=ARCH_PKG_META_FILES,
                metadata_limit=MAX_PKGINFO_BYTES,
            )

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
        return _vfs_local.ingest_local_directory(
            self,
            root_dir,
            layer_kind=layer_kind,
            target_prefix=target_prefix,
            preserve_host_ownership=preserve_host_ownership,
            default_uid=default_uid,
            default_gid=default_gid,
            verify_manifest=verify_manifest,
            manifest_sha256=manifest_sha256,
            allow_override=allow_override,
            verify_overlay=verify_overlay_manifest,
            parse_elf=parse_elf_header,
            normalize_path=normalize_virtual_path,
            normalize_dir_mode=_normalize_local_dir_mode,
        )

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

        norm_dest = normalize_virtual_path(
            dest_virtual_path, max_len=self.limits.max_path_len
        )
        if not norm_dest:
            raise VfsError("Injected file destination cannot be '/'")

        layer_name = f"{layer_label}:{src_path.name}"
        mapped_path, _, _ = self._map_entry_for_layout(
            norm_dest, "file", None, layer_name
        )

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(src_path, flags)
        except OSError as exc:
            raise VfsError(
                f"Cannot safely open injected file {src_path}: {exc}"
            ) from exc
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
                blob_path, digest, fsize, elf_info = self._store_blob_stream(
                    fh, st.st_size, mapped_path
                )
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
        norm_dest = normalize_virtual_path(
            dest_virtual_path, max_len=self.limits.max_path_len
        )
        if not norm_dest:
            raise VfsError("Generated file destination cannot be '/'")
        mapped_path, _, _ = self._map_entry_for_layout(
            norm_dest, "file", None, source_layer
        )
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
        norm_dest = normalize_virtual_path(
            dest_virtual_path, max_len=self.limits.max_path_len
        )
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
        norm_dest = normalize_virtual_path(
            dest_virtual_path, max_len=self.limits.max_path_len
        )
        if not norm_dest:
            raise VfsError("Explicit directory cannot be '/'")
        mapped_path, _, _ = self._map_entry_for_layout(
            norm_dest, "dir", None, source_layer
        )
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
        hasher.update(
            f"frico-vfs-v1\nlayout={self.layout}\nlabel={label}\nepoch={self.source_date_epoch}\n".encode()
        )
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
            elif e.kind == "symlink" and e.size > 60:
                total += ((e.size + block - 1) // block) * block
        return total, inodes

    def write_canonical_tar(self, tar_path: Path) -> None:
        """Emit a deterministic POSIX PAX tarball suitable for ``mke2fs -d <tarball>``.

        Re-verifies content SHA-256 while streaming host files to eliminate TOCTOU.
        """
        if not self._finalized:
            self.finalize()
        _vfs_tar.write_canonical_tar(tar_path, self.sorted_entries, _HashingStream)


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
