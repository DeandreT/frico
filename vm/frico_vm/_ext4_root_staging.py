# SPDX-License-Identifier: MIT
"""Confine staging paths, verify layer collisions, and materialize verified entries."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat

from ._ext4_root_contract import Ext4RootError
from .initramfs import CpioEntry, InitramfsError, _validate_symlink_target

REQUIRED_DRIVER_TARGET_OVERLAPS: tuple[str, ...] = (
    "usr/bin/monado-service",
    "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
    "usr/lib/libbasalt.so.2.0.1",
)


def reconcile_driver_entries_with_target(
    driver_entries: list[CpioEntry],
    staged_by_path: Mapping[str, Mapping[str, object]],
) -> tuple[list[CpioEntry], tuple[str, ...]]:
    """Verify driver/ entries overlapping curated target/ are byte/mode-identical and avoid duplicating them."""
    non_target_entries: list[CpioEntry] = []
    verified_overlaps: list[str] = []

    for entry in driver_entries:
        _validate_rel_entry_path(entry.path)
        target_rec = staged_by_path.get(entry.path)
        if target_rec is None:
            non_target_entries.append(entry)
            continue

        kind = target_rec.get("kind")
        if stat.S_ISREG(entry.mode):
            if kind != "file":
                raise Ext4RootError(
                    f"Target overlap kind mismatch at /{entry.path}: driver has regular file, target has {kind!r}"
                )
            entry_sha = hashlib.sha256(entry.data).hexdigest()
            entry_mode = stat.S_IMODE(entry.mode)
            try:
                target_mode = int(str(target_rec.get("mode", "")), 8)
            except ValueError as exc:
                raise Ext4RootError(
                    f"Target manifest has malformed mode for /{entry.path}: {target_rec.get('mode')!r}"
                ) from exc
            if (
                entry_sha != target_rec.get("sha256")
                or len(entry.data) != target_rec.get("size_bytes")
                or entry_mode != target_mode
            ):
                raise Ext4RootError(
                    f"Target overlap mismatch at /{entry.path}: "
                    f"driver(sha={entry_sha}, size={len(entry.data)}, mode={oct(entry_mode)}) != "
                    f"target(sha={target_rec.get('sha256')!r}, size={target_rec.get('size_bytes')!r}, mode={oct(target_mode)})"
                )
            verified_overlaps.append(entry.path)
        elif stat.S_ISLNK(entry.mode):
            if kind != "symlink":
                raise Ext4RootError(
                    f"Target overlap kind mismatch at /{entry.path}: driver has symlink, target has {kind!r}"
                )
            try:
                entry_link = entry.data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Ext4RootError(
                    f"Non-UTF-8 symlink target for /{entry.path}"
                ) from exc
            if entry_link != target_rec.get("linkname"):
                raise Ext4RootError(
                    f"Target overlap symlink target mismatch at /{entry.path}: "
                    f"driver={entry_link!r} != target={target_rec.get('linkname')!r}"
                )
            verified_overlaps.append(entry.path)
        else:
            raise Ext4RootError(
                f"Unsupported driver entry type colliding with target at /{entry.path}"
            )

    missing_required = sorted(
        set(REQUIRED_DRIVER_TARGET_OVERLAPS) - set(verified_overlaps)
    )
    if missing_required:
        raise Ext4RootError(
            "Expected driver/target overlap(s) missing from curated target verification: "
            + ", ".join("/" + p for p in missing_required)
        )
    return non_target_entries, tuple(sorted(verified_overlaps))


def _validate_rel_entry_path(raw_path: str) -> tuple[str, ...]:
    """Validate that a staging entry path is strictly confined and normalized."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise Ext4RootError(f"Unsafe staging entry path: {raw_path!r}")
    if raw_path.startswith("/") or raw_path.endswith("/"):
        raise Ext4RootError(
            f"Staging entry path must be relative without leading/trailing slash: {raw_path!r}"
        )
    parts = tuple(raw_path.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise Ext4RootError(
            f"Unsafe path traversal or empty segment in staging path: {raw_path!r}"
        )
    return parts


def merge_verified_entries(
    entries: list[CpioEntry],
) -> tuple[list[CpioEntry], tuple[str, ...]]:
    """Deduplicate identical entries across verified layers and reject conflicts or symlink-ancestor paths."""
    dirs: dict[str, CpioEntry] = {}
    non_dirs: dict[str, CpioEntry] = {}
    deduped: set[str] = set()

    for entry in entries:
        _validate_rel_entry_path(entry.path)
        if stat.S_ISDIR(entry.mode):
            if entry.path in non_dirs:
                raise Ext4RootError(
                    f"Path conflict between directory and non-directory: {entry.path!r}"
                )
            if entry.path not in dirs:
                dirs[entry.path] = entry
        elif stat.S_ISREG(entry.mode) or stat.S_ISLNK(entry.mode):
            if entry.path in dirs:
                raise Ext4RootError(
                    f"Path conflict between directory and non-directory: {entry.path!r}"
                )
            if stat.S_ISLNK(entry.mode):
                try:
                    target = entry.data.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise Ext4RootError(
                        f"Non-UTF-8 symlink target for {entry.path!r}"
                    ) from exc
                try:
                    _validate_symlink_target(entry.path, target)
                except InitramfsError as exc:
                    raise Ext4RootError(str(exc)) from exc
            prev = non_dirs.get(entry.path)
            if prev is not None:
                same_type = stat.S_IFMT(prev.mode) == stat.S_IFMT(entry.mode)
                same_perm = (prev.mode & 0o777) == (entry.mode & 0o777)
                if same_type and same_perm and prev.data == entry.data:
                    deduped.add(entry.path)
                    continue
                raise Ext4RootError(
                    f"Conflicting entry across layers at {entry.path!r}: "
                    f"existing mode={oct(prev.mode)} ({len(prev.data)}B) vs "
                    f"incoming mode={oct(entry.mode)} ({len(entry.data)}B)"
                )
            non_dirs[entry.path] = entry
        else:
            raise Ext4RootError(
                f"Unsupported special file entry type ({oct(stat.S_IFMT(entry.mode))}) during staging: {entry.path!r}"
            )

    # Refuse ANY entry whose ancestor prefix is a non-directory (regular file OR symlink).
    all_paths = list(dirs.keys()) + list(non_dirs.keys())
    for path in all_paths:
        parts = path.split("/")
        for depth in range(1, len(parts)):
            ancestor = "/".join(parts[:depth])
            if ancestor in non_dirs:
                anc_kind = (
                    "symlink"
                    if stat.S_ISLNK(non_dirs[ancestor].mode)
                    else "non-directory"
                )
                raise Ext4RootError(
                    f"Refusing path {path!r} beneath {anc_kind} ancestor {ancestor!r}"
                )

    merged: list[CpioEntry] = [dirs[p] for p in sorted(dirs)]
    merged.extend(
        non_dirs[p] for p in sorted(non_dirs) if stat.S_ISREG(non_dirs[p].mode)
    )
    merged.extend(
        non_dirs[p] for p in sorted(non_dirs) if stat.S_ISLNK(non_dirs[p].mode)
    )
    return merged, tuple(sorted(deduped))


def _open_or_create_confined_dir(
    root_fd: int, parts: tuple[str, ...]
) -> tuple[int, list[int]]:
    """Walk/create directory segments strictly via dir_fd + O_DIRECTORY | O_NOFOLLOW (never follows symlinks)."""
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except OSError as exc:
                    rel = "/".join(parts[: idx + 1])
                    raise Ext4RootError(
                        f"Failed creating staging directory {rel!r}: {exc}"
                    ) from exc
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    rel = "/".join(parts[: idx + 1])
                    raise Ext4RootError(
                        f"Failed opening created staging directory {rel!r}: {exc}"
                    ) from exc
                os.fchmod(next_fd, 0o755)
            except OSError as exc:
                rel = "/".join(parts[: idx + 1])
                raise Ext4RootError(
                    f"Refusing non-directory or symlink ancestor while staging {rel!r}: {exc}"
                ) from exc
            opened.append(next_fd)
            cur_fd = next_fd
        return cur_fd, opened
    except BaseException:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _materialize_entries(stage_dir: Path, entries: list[CpioEntry]) -> None:
    """Materialize verified entries into a private staging base_dir using O_NOFOLLOW confinement.

    Rejects conflicting paths, special files, escaping paths/symlinks, and ANY traversal
    through a previously materialized symlink or non-directory ancestor.
    """
    merged, _ = merge_verified_entries(entries)

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        root_fd = os.open(stage_dir, dir_flags)
    except OSError as exc:
        raise Ext4RootError(
            f"Staging directory must be an existing non-symlink directory: {stage_dir} ({exc})"
        ) from exc

    file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    try:
        for entry in merged:
            parts = _validate_rel_entry_path(entry.path)
            if stat.S_ISDIR(entry.mode):
                dir_fd, opened = _open_or_create_confined_dir(root_fd, parts)
                try:
                    clean_dir_mode = (entry.mode & 0o755) or 0o755
                    os.fchmod(dir_fd, clean_dir_mode)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)
                continue

            parent_fd, opened = _open_or_create_confined_dir(root_fd, parts[:-1])
            leaf = parts[-1]
            try:
                if stat.S_ISREG(entry.mode):
                    clean_mode = (entry.mode & 0o777) & ~0o022
                    if clean_mode == 0:
                        clean_mode = 0o644
                    try:
                        fd = os.open(leaf, file_flags, clean_mode, dir_fd=parent_fd)
                    except OSError as exc:
                        raise Ext4RootError(
                            f"Refusing conflicting or symlink file destination during staging: {entry.path!r} ({exc})"
                        ) from exc
                    try:
                        with os.fdopen(fd, "wb", closefd=False) as fh:
                            fh.write(entry.data)
                        os.fchmod(fd, clean_mode)
                    finally:
                        os.close(fd)
                elif stat.S_ISLNK(entry.mode):
                    target = entry.data.decode("utf-8")
                    try:
                        os.symlink(target, leaf, dir_fd=parent_fd)
                    except OSError as exc:
                        raise Ext4RootError(
                            f"Refusing conflicting symlink destination during staging: {entry.path!r} ({exc})"
                        ) from exc
                else:
                    raise Ext4RootError(
                        f"Unsupported entry type during ext4 staging: {entry.path!r}"
                    )
            finally:
                for fd in reversed(opened):
                    os.close(fd)
    finally:
        os.close(root_fd)


def _resolve_staged_file_sha256(
    staged_by_path: Mapping[str, Mapping[str, object]],
    rel_path: str,
) -> str:
    """Resolve the SHA-256 of a staged target file, following confined intra-overlay symlinks if needed."""
    cur = rel_path.lstrip("/")
    for _ in range(5):
        rec = staged_by_path.get(cur)
        if rec is None:
            raise Ext4RootError(
                f"Curated target manifest missing expected key path: /{cur}"
            )
        kind = rec.get("kind")
        if kind == "file":
            sha = rec.get("sha256")
            if not isinstance(sha, str) or len(sha) != 64:
                raise Ext4RootError(
                    f"Curated target manifest missing valid sha256 for /{cur}"
                )
            return sha
        if kind == "symlink":
            linkname = rec.get("linkname")
            if not isinstance(linkname, str) or not linkname:
                raise Ext4RootError(
                    f"Curated target manifest has invalid symlink target for /{cur}"
                )
            if linkname.startswith("/"):
                next_parts = [
                    p for p in PurePosixPath(linkname).parts if p not in ("/", "", ".")
                ]
            else:
                parent_parts = list(PurePosixPath(cur).parent.parts)
                if parent_parts == ["."]:
                    parent_parts = []
                next_parts = parent_parts + [
                    p for p in PurePosixPath(linkname).parts if p not in ("", ".")
                ]
            resolved: list[str] = []
            for part in next_parts:
                if part == "..":
                    if not resolved:
                        raise Ext4RootError(
                            f"Symlink /{cur} -> {linkname!r} escapes overlay root"
                        )
                    resolved.pop()
                else:
                    resolved.append(part)
            cur = "/".join(resolved)
            continue
        raise Ext4RootError(f"Unsupported staged entry kind {kind!r} for /{cur}")
    raise Ext4RootError(
        f"Symlink loop while resolving curated target path: /{rel_path}"
    )
