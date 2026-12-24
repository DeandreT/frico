# SPDX-License-Identifier: MIT
"""Read-only ingestion of prepared directories and verified overlays."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any, Protocol

from ._vfs_paths import NormalizePath
from ._vfs_records import VfsEntry, VfsError
from .integrity import FileCheck, IntegrityError, check_files, file_batches

if TYPE_CHECKING:
    from .vfs import VirtualRootFS


class _VerifyOverlay(Protocol):
    def __call__(
        self, root_dir: Path, /, *, expected_manifest_sha256: str | None
    ) -> dict[str, Any]: ...


class _NormalizeDirMode(Protocol):
    def __call__(
        self,
        mode: int,
        mapped_path: str,
        *,
        is_verified_overlay: bool,
        preserve_host_ownership: bool,
    ) -> int: ...


# Deterministic sorted walk without ever following symlinks
def _walk_dir(
    host_dir: Path, rel_parts: list[str]
) -> Iterator[tuple[Path, str, os.stat_result]]:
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


def _hashed_entries(
    root: VirtualRootFS, root_dir: Path, allowed_files: set[str] | None
) -> Iterator[
    tuple[Path, str, os.stat_result, tuple[str, int] | IntegrityError | None]
]:
    for batch in file_batches(_walk_dir(root_dir, [])):
        checks: list[FileCheck] = []
        remaining = root.limits.max_uncompressed_bytes - root._uncompressed_budget[0]
        for path, rel, st in batch:
            if not stat.S_ISREG(st.st_mode):
                continue
            if allowed_files is not None and rel not in allowed_files:
                break
            if st.st_size > min(root.limits.max_file_bytes, remaining):
                break
            remaining -= st.st_size
            checks.append(FileCheck(path, root.limits.max_file_bytes))
        reports = dict(
            zip((check.path for check in checks), check_files(checks), strict=True)
        )
        for path, rel, st in batch:
            yield path, rel, st, reports.get(path)


def ingest_local_directory(
    root: VirtualRootFS,
    root_dir: Path,
    *,
    verify_overlay: _VerifyOverlay,
    parse_elf: Callable[[bytes], dict[str, Any] | None],
    normalize_path: NormalizePath,
    normalize_dir_mode: _NormalizeDirMode,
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
    if root._finalized:
        raise VfsError("Cannot add inputs after finalize()")

    if os.path.islink(root_dir):
        raise VfsError(f"Refusing symlink directory root: {root_dir}")
    if not root_dir.is_dir():
        raise VfsError(f"Directory does not exist: {root_dir}")

    manifest_info: dict[str, Any] | None = None
    allowed_verified_files: set[str] | None = None
    allowed_verified_dirs: set[str] | None = None
    if verify_manifest or manifest_sha256 is not None:
        manifest_info = verify_overlay(
            root_dir, expected_manifest_sha256=manifest_sha256
        )
        allowed_verified_files = set(manifest_info["allowed_files"])
        allowed_verified_dirs = set(manifest_info["implied_dirs"])

    norm_prefix = (
        normalize_path(target_prefix, max_len=root.limits.max_path_len)
        if target_prefix
        else ""
    )
    layer_name = f"{layer_kind}:{root_dir.name}"
    added_count = 0
    seen_in_layer: set[str] = set()

    for host_item, rel_path, st, report in _hashed_entries(
        root, root_dir, allowed_verified_files
    ):
        if manifest_info is not None:
            assert (
                allowed_verified_files is not None and allowed_verified_dirs is not None
            )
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
        norm_path = normalize_path(combined, max_len=root.limits.max_path_len)
        uid = st.st_uid if preserve_host_ownership else default_uid
        gid = st.st_gid if preserve_host_ownership else default_gid
        mtime = root._clamp_mtime(st.st_mtime)

        if stat.S_ISDIR(st.st_mode):
            mapped_path, _, _ = root._map_entry_for_layout(
                norm_path, "dir", None, layer_name
            )
            mode = root._validate_mode(st.st_mode, "dir", mapped_path)
            mode = normalize_dir_mode(
                mode,
                mapped_path,
                is_verified_overlay=(manifest_info is not None),
                preserve_host_ownership=preserve_host_ownership,
            )
            root._put_entry(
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
            mapped_path, _, mapped_target = root._map_entry_for_layout(
                norm_path, "symlink", target, layer_name
            )
            assert mapped_target is not None
            root._put_entry(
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
            mapped_path, _, _ = root._map_entry_for_layout(
                norm_path, "file", None, layer_name
            )
            mode = root._validate_mode(st.st_mode, "file", mapped_path)
            if st.st_size > root.limits.max_file_bytes:
                raise VfsError(
                    f"Local file {host_item} exceeds single-file limit ({root.limits.max_file_bytes} bytes)"
                )
            root._uncompressed_budget[0] += st.st_size
            if root._uncompressed_budget[0] > root.limits.max_uncompressed_bytes:
                raise VfsError(
                    f"Total ingested bytes exceeded limit ({root.limits.max_uncompressed_bytes} bytes)"
                )
            if isinstance(report, IntegrityError):
                raise report
            assert report is not None
            digest, actual_size = report
            # Read first 64 bytes safely for ELF inspection
            fd = os.open(host_item, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                header = os.read(fd, 64)
            finally:
                os.close(fd)
            elf_info = parse_elf(header)
            root._put_entry(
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
            raise VfsError(
                f"Refusing non-regular special file in local directory: {host_item}"
            )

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
    root.layers_applied.append(summary)
    return summary
