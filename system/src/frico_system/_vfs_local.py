# SPDX-License-Identifier: MIT
"""Read-only ingestion of prepared directories and verified overlays."""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterator
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any, Protocol

from ._vfs_paths import NormalizePath
from ._vfs_records import VerifiedSource, VfsEntry, VfsError
from .integrity import FileCheck, IntegrityError, check_files, file_batches
from .native_boundary import OverlayFileIdentity, OverlayReport

if TYPE_CHECKING:
    from .vfs import VirtualRootFS


class _VerifyOverlay(Protocol):
    def __call__(
        self, root_dir: Path, /, *, expected_manifest_sha256: str | None
    ) -> OverlayReport: ...


class _NormalizeDirMode(Protocol):
    def __call__(
        self,
        mode: int,
        mapped_path: str,
        *,
        is_verified_overlay: bool,
        preserve_host_ownership: bool,
    ) -> int: ...


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _file_stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        *divmod(info.st_mtime_ns, 1_000_000_000),
        *divmod(info.st_ctime_ns, 1_000_000_000),
    )


# Deterministic sorted walk, descriptor-relative for verified inputs.
def _walk_dir(
    host_dir: Path, rel_parts: list[str], *, dir_fd: int | None = None
) -> Iterator[tuple[Path, str, os.stat_result]]:
    try:
        with os.scandir(host_dir if dir_fd is None else dir_fd) as items:
            names = sorted(e.name for e in items)
    except OSError as exc:
        raise VfsError(f"Cannot scan directory {host_dir}: {exc}") from exc
    for name in names:
        child_path = host_dir / name
        st = os.lstat(child_path if dir_fd is None else name, dir_fd=dir_fd)
        child_rel_parts = rel_parts + [name]
        child_rel = "/".join(child_rel_parts)
        yield child_path, child_rel, st
        if stat.S_ISDIR(st.st_mode):
            if dir_fd is None:
                yield from _walk_dir(child_path, child_rel_parts)
            else:
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
                try:
                    if _file_stamp(os.fstat(child_fd)) != _file_stamp(st):
                        raise IntegrityError(
                            f"Verified overlay directory changed: {child_rel!r}"
                        )
                    yield from _walk_dir(child_path, child_rel_parts, dir_fd=child_fd)
                finally:
                    os.close(child_fd)


def _hashed_entries(
    root: VirtualRootFS, root_dir: Path
) -> Iterator[
    tuple[Path, str, os.stat_result, tuple[str, int] | IntegrityError | None]
]:
    for batch in file_batches(_walk_dir(root_dir, [])):
        checks: list[FileCheck] = []
        remaining = root.limits.max_uncompressed_bytes - root._uncompressed_budget[0]
        for path, _, st in batch:
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > min(root.limits.max_file_bytes, remaining):
                break
            remaining -= st.st_size
            checks.append(FileCheck(path, root.limits.max_file_bytes))
        reports = dict(
            zip((check.path for check in checks), check_files(checks), strict=True)
        )
        for path, rel, st in batch:
            yield path, rel, st, reports.get(path)


def _verified_entries(
    root_dir: Path, report: OverlayReport
) -> Iterator[tuple[Path, str, os.stat_result, OverlayFileIdentity | None]]:
    remaining_files = report["file_identities"].copy()
    remaining_dirs = set(report["implied_dirs"])
    try:
        fd = os.open(root_dir, _DIR_FLAGS)
        try:
            for path, rel, st in _walk_dir(root_dir, [], dir_fd=fd):
                identity = None
                if stat.S_ISDIR(st.st_mode):
                    if rel not in remaining_dirs:
                        raise IntegrityError(
                            f"Verified overlay contains unlisted directory: {rel!r}"
                        )
                    remaining_dirs.remove(rel)
                elif stat.S_ISREG(st.st_mode):
                    identity = remaining_files.pop(rel, None)
                    if identity is None:
                        raise IntegrityError(
                            f"Verified overlay contains unlisted file: {rel!r}"
                        )
                    if identity.stamp != _file_stamp(st):
                        raise IntegrityError(
                            f"Verified overlay file changed after verification: {rel!r}"
                        )
                else:
                    raise IntegrityError(
                        f"Verified overlay contains unlisted/disallowed entry: {rel!r}"
                    )
                yield path, rel, st, identity
        finally:
            os.close(fd)
    except OSError as exc:
        raise IntegrityError(f"Cannot walk verified overlay {root_dir}: {exc}") from exc
    missing = remaining_files.keys() | remaining_dirs
    if missing:
        raise IntegrityError(
            f"Verified overlay entry missing after verification: {min(missing)!r}"
        )


@contextmanager
def open_content(entry: VfsEntry) -> Generator[int, None, None]:
    """Open an entry for copy; verified sources keep their original file stamp."""
    assert entry.content_path is not None
    source = entry.verified_source
    if source is None:
        fd = os.open(entry.content_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            yield fd
        finally:
            os.close(fd)
        return

    with ExitStack() as stack:
        try:
            parent = os.open(source.root, _DIR_FLAGS)
            stack.callback(os.close, parent)
            parts = source.relative_path.split("/")
            for part in parts[:-1]:
                parent = os.open(part, _DIR_FLAGS, dir_fd=parent)
                stack.callback(os.close, parent)
            leaf = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, leaf)
            if _file_stamp(os.fstat(leaf)) != source.stamp:
                raise VfsError(
                    f"Verified overlay source /{entry.path} changed before copy"
                )
            fd = os.open(f"/proc/self/fd/{leaf}", os.O_RDONLY)
            stack.callback(os.close, fd)
        except OSError as exc:
            raise VfsError(
                f"Cannot open verified overlay source /{entry.path}: {exc}"
            ) from exc
        yield fd
        try:
            current = os.lstat(parts[-1], dir_fd=parent)
        except OSError as exc:
            raise VfsError(
                f"Cannot recheck verified overlay source /{entry.path}: {exc}"
            ) from exc
        if (
            _file_stamp(os.fstat(fd)) != source.stamp
            or _file_stamp(current) != source.stamp
        ):
            raise VfsError(f"Verified overlay source /{entry.path} changed during copy")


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

    manifest_info = None
    if verify_manifest or manifest_sha256 is not None:
        manifest_info = verify_overlay(
            root_dir, expected_manifest_sha256=manifest_sha256
        )

    norm_prefix = (
        normalize_path(target_prefix, max_len=root.limits.max_path_len)
        if target_prefix
        else ""
    )
    layer_name = f"{layer_kind}:{root_dir.name}"
    added_count = 0
    seen_in_layer: set[str] = set()

    entries = (
        _hashed_entries(root, root_dir)
        if manifest_info is None
        else _verified_entries(root_dir, manifest_info)
    )
    for host_item, rel_path, st, report in entries:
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
            verified_source = None
            if isinstance(report, OverlayFileIdentity):
                digest, actual_size, _, header = report
                verified_source = VerifiedSource(
                    root_dir.absolute(), rel_path, report.stamp
                )
            else:
                digest, actual_size = report
                fd = os.open(host_item, os.O_RDONLY | os.O_NOFOLLOW)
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
                    verified_source=verified_source,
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
