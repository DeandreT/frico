# SPDX-License-Identifier: MIT
"""Typed bridge and confined reads for the target's caller-local content policies."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_DIGEST = re.compile(r"[0-9a-f]{64}")
_OUTPUT_LIMIT = 8 * 1024 * 1024
_REFUSALS = {
    "STAGED_TREE_REFUSED": "Staged overlay tree changed or was refused",
    "TARGET_MANIFEST": "Staged tree could not use the exact manifest.json bytes",
    "TARGET_DIRECTORY_MODE": "Staged overlay directory mode must be 0755",
    "TARGET_UNEXPECTED_ENTRY": "Unexpected unstaged/untracked entry in overlay/",
    "TARGET_LIMIT": "Staged overlay exceeded a tree depth, entry, or byte limit",
}
_ENTRY_REFUSALS = {
    "TARGET_INVALID_ENTRY": "Invalid staged-tree record or escaping symlink at /{}",
    "TARGET_MISSING_ENTRY": "Manifest entry missing from overlay/: /{}",
    "TARGET_ENTRY_KIND": "Kind mismatch or forbidden special file type at /{}",
    "TARGET_ENTRY_MODE": "Mode mismatch at /{}",
    "TARGET_LINK": "Symlink target mismatch at /{}",
    "TARGET_READ": "Cannot read/hash /{} within the staged file size limit",
}

FileStamp = tuple[int, ...]


@dataclass(frozen=True)
class OverlayFile:
    index: int
    stamp: FileStamp
    wrong_sha256: str | None


@dataclass(frozen=True)
class OverlayReport:
    tree_sha256: str
    directories: int
    symlinks: int
    overlay_stamp: FileStamp
    files: list[OverlayFile]
    tree_pin_matched: bool | None = None


class StagedTreeRefusal(ValueError):
    """The paired engine refused the manifest or physical overlay."""


def file_stamp(info: os.stat_result) -> FileStamp:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        *divmod(info.st_mtime_ns, 1_000_000_000),
        *divmod(info.st_ctime_ns, 1_000_000_000),
    )


def read_confined_regular(
    root_fd: int, path: str, limit: int, stamp: FileStamp | None = None
) -> bytes:
    """Read an exact listed inode for content inspection, without hashing it again."""
    parts = path.split("/")
    if any(part in ("", ".", "..") or "\x00" in part for part in parts):
        raise ValueError(f"non-canonical relative path: {path!r}")
    with ExitStack() as stack:
        parent = root_fd
        for part in parts[:-1]:
            try:
                parent = os.open(part, _DIR_FLAGS, dir_fd=parent)
            except OSError as exc:
                raise OSError(
                    f"refused or missing intermediate directory {part!r} for /{path}: {exc}"
                ) from exc
            stack.callback(os.close, parent)
        leaf = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, leaf)
        info = os.fstat(leaf)
        before = file_stamp(info)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"not a regular file: /{path}")
        if stamp is not None and before != stamp:
            raise ValueError(f"/{path} changed after staged-tree verification")
        if info.st_size > limit:
            raise ValueError(
                f"/{path} exceeds size limit ({info.st_size} > {limit} bytes)"
            )
        with open(f"/proc/self/fd/{leaf}", "rb") as handle:
            raw = handle.read(info.st_size + 1)
        if (
            len(raw) != info.st_size
            or before != file_stamp(os.fstat(leaf))
            or before
            != file_stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False))
        ):
            raise ValueError(f"/{path} changed while reading")
        return raw


def verify_target_tree(
    stage: Path,
    manifest_sha256: str,
    paths: Sequence[str],
    file_indexes: Sequence[int],
    file_limit: tuple[int, int] | None,
    *,
    expected_tree_sha256: str | None = None,
) -> OverlayReport:
    from frico_system.native_boundary import (
        ArtifactEngineUnavailable,
        _response,
        _run_request,
    )

    root = os.fsencode(stage.absolute())
    if len(root) > 4096:
        raise StagedTreeRefusal("Staged target path exceeds the tree path limit")
    request: dict[str, object] = {
        "operation": "verify_staged_tree",
        "policy": "target_overlay",
        "root_hex": root.hex(),
        "manifest_sha256": manifest_sha256,
        "file_limit": file_limit,
    }
    if expected_tree_sha256 is not None:
        request["expected_tree_sha256"] = expected_tree_sha256
    payload = json.dumps(request, separators=(",", ":")).encode("ascii")
    code, output = _run_request(payload, output_limit=_OUTPUT_LIMIT)
    ok, body = _response(code, output, output_limit=_OUTPUT_LIMIT)
    if not ok:
        match body:
            case {"code": str(reason), **extra} if not extra and reason in _REFUSALS:
                raise StagedTreeRefusal(_REFUSALS[reason])
            case {"code": str(reason), "index": int(index), **extra} if (
                not extra
                and reason in _ENTRY_REFUSALS
                and type(index) is int
                and 0 <= index < len(paths)
            ):
                raise StagedTreeRefusal(_ENTRY_REFUSALS[reason].format(paths[index]))
    else:
        match body:
            case {
                "canonical_tree_sha256": str(digest),
                "checked_dirs": int(dirs),
                "checked_symlinks": int(links),
                "overlay_stamp": list(root_stamp),
                "files": list(files),
                **extra,
            } if (
                _DIGEST.fullmatch(digest)
                and type(dirs) is int
                and 1 <= dirs <= 32_769
                and type(links) is int
                and links == len(paths) - len(file_indexes)
                and len(files) == len(file_indexes)
            ):
                if expected_tree_sha256 is None:
                    if extra:
                        raise ArtifactEngineUnavailable()
                    tree_pin_matched = None
                else:
                    match extra:
                        case {"tree_pin_matched": bool(matched), **fields} if (
                            not fields
                        ):
                            tree_pin_matched = matched
                        case _:
                            raise ArtifactEngineUnavailable()
                records: list[OverlayFile] = []
                for entry, expected_index in zip(files, file_indexes, strict=True):
                    match entry:
                        case {
                            "index": int(index),
                            "stamp": list(stamp),
                            "wrong_sha256": wrong,
                            **fields,
                        } if (
                            not fields
                            and type(index) is int
                            and index == expected_index
                            and (
                                wrong is None
                                or (isinstance(wrong, str) and _DIGEST.fullmatch(wrong))
                            )
                        ):
                            records.append(
                                OverlayFile(index, _decode_stamp(stamp), wrong)
                            )
                        case _:
                            raise ArtifactEngineUnavailable()
                return OverlayReport(
                    digest,
                    dirs,
                    links,
                    _decode_stamp(root_stamp),
                    records,
                    tree_pin_matched,
                )
    raise ArtifactEngineUnavailable()


def _decode_stamp(stamp: list[object]) -> FileStamp:
    from frico_system.native_boundary import ArtifactEngineUnavailable

    if len(stamp) != 8:
        raise ArtifactEngineUnavailable()
    numbers: list[int] = []
    for part in stamp:
        if type(part) is not int or not -(1 << 63) <= part < (1 << 64):
            raise ArtifactEngineUnavailable()
        numbers.append(part)
    return tuple(numbers)
