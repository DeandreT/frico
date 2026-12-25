# SPDX-License-Identifier: MIT
"""Typed local adapter for the clean-base policy of the staged-tree bridge."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Literal, cast

from . import native_boundary as bridge
from ._file_integrity import IntegrityError

_ENTRY_LIMIT = 50_000
_Kind = Literal["dir", "file", "symlink"]
_Code = Literal["match", "missing", "special", "too_large", "read", "mismatch"]
_Difference = Literal[
    "kind", "mode", "digest_size", "link", "unsafe_mode", "unsafe_link"
]
_REFUSALS = {
    "CLEAN_BASE_ROOT": "Cannot safely open private clean base or base/ directory",
    "CLEAN_BASE_MANIFEST": "Clean-base tree could not use the exact manifest.json bytes",
    "CLEAN_BASE_CHANGED": "Clean-base tree changed or could not be verified safely",
    "CLEAN_BASE_LIMIT": "Clean-base tree exceeded an entry or diagnostic limit",
}


@dataclass(frozen=True)
class Observed:
    kind: _Kind
    mode: int
    size_bytes: int
    linkname: str | None


@dataclass(frozen=True)
class EntryCheck:
    index: int
    code: _Code
    detail: int | None = None
    difference: _Difference | None = None
    observed: Observed | None = None


@dataclass(frozen=True)
class Unlisted:
    path: str


@dataclass(frozen=True)
class Verdict:
    checked_entries: int
    directories: int
    regular_files: int
    symlinks: int
    regular_file_bytes: int
    tree_sha256: str | None
    events: list[EntryCheck | Unlisted]


def _fs_text(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) % 2
        or not bridge._HEX.fullmatch(value)
    ):
        raise bridge.ArtifactEngineUnavailable()
    raw = bytes.fromhex(value)
    if b"\0" in raw:
        raise bridge.ArtifactEngineUnavailable()
    return os.fsdecode(raw)


def _observed(value: object) -> Observed:
    match value:
        case {
            "kind": ("dir" | "file" | "symlink") as kind,
            "mode": mode,
            "size_bytes": size,
            "link": link,
            **extra,
        } if not extra and (kind == "symlink") == (link is not None):
            return Observed(
                cast("_Kind", kind),
                bridge._uint(mode, maximum=0o7777),
                bridge._uint(size),
                _fs_text(link) if link is not None else None,
            )
    raise bridge.ArtifactEngineUnavailable()


def _event(value: object, entry_count: int) -> EntryCheck | Unlisted:
    match value:
        case {"code": "extra", "path_hex": path, **extra} if not extra:
            return Unlisted(_fs_text(path))
        case {
            "code": ("match" | "missing" | "special") as code,
            "index": index,
            **extra,
        } if not extra:
            return EntryCheck(
                bridge._uint(index, maximum=entry_count - 1), cast("_Code", code)
            )
        case {"code": "too_large", "index": index, "size": size, **extra} if not extra:
            return EntryCheck(
                bridge._uint(index, maximum=entry_count - 1),
                "too_large",
                bridge._uint(size),
            )
        case {"code": "read", "index": index, "errno": errno, **extra} if not extra:
            return EntryCheck(
                bridge._uint(index, maximum=entry_count - 1),
                "read",
                bridge._uint(errno, maximum=65535),
            )
        case {
            "code": "mismatch",
            "index": index,
            "difference": (
                "kind" | "mode" | "digest_size" | "link" | "unsafe_mode" | "unsafe_link"
            ) as reason,
            "observed": observed,
            **extra,
        } if not extra:
            return EntryCheck(
                bridge._uint(index, maximum=entry_count - 1),
                "mismatch",
                difference=cast("_Difference", reason),
                observed=_observed(observed),
            )
    raise bridge.ArtifactEngineUnavailable()


def _verdict(value: object, entry_count: int) -> Verdict:
    match value:
        case {
            "checked_entries": total,
            "directories": directories,
            "regular_files": files,
            "symlinks": symlinks,
            "regular_file_bytes": size,
            "tree_sha256": tree_sha,
            "events": list(raw),
            **extra,
        } if (
            not extra
            and len(raw) <= _ENTRY_LIMIT + entry_count
            and (
                tree_sha is None
                or isinstance(tree_sha, str)
                and bridge._DIGEST.fullmatch(tree_sha)
            )
        ):
            events = [_event(event, entry_count) for event in raw]
            total = bridge._uint(total, maximum=_ENTRY_LIMIT)
            indexed = [event.index for event in events if isinstance(event, EntryCheck)]
            missing = sum(
                isinstance(event, EntryCheck) and event.code == "missing"
                for event in events
            )
            if (
                len(indexed) != entry_count
                or len(set(indexed)) != entry_count
                or total != len(events) - missing
            ):
                raise bridge.ArtifactEngineUnavailable()
            return Verdict(
                total,
                bridge._uint(directories, maximum=total),
                bridge._uint(files, maximum=total),
                bridge._uint(symlinks, maximum=total),
                bridge._uint(size),
                tree_sha,
                events,
            )
    raise bridge.ArtifactEngineUnavailable()


def verify_clean_base_tree(
    root: Path, manifest_sha256: str, entry_count: int
) -> Verdict:
    """Verify the exact staged tree described by the manifest the caller parsed."""
    if not 0 < entry_count <= _ENTRY_LIMIT:
        raise IntegrityError("Clean-base tree exceeded an entry limit")
    try:
        request = json.dumps(
            {
                "operation": "verify_staged_tree",
                "policy": "clean_base",
                "root_hex": os.fsencode(root).hex(),
                "manifest_sha256": manifest_sha256,
            },
            separators=(",", ":"),
        ).encode("ascii")
        if len(request) > bridge._REQUEST_LIMIT:
            raise bridge.ArtifactEngineUnavailable()
        rc, response = bridge._run_request(request)
        succeeded, result = bridge._response(rc, response)
        if not succeeded:
            match result:
                case {"code": str(code), **extra} if not extra and code in _REFUSALS:
                    raise IntegrityError(_REFUSALS[code])
            raise bridge.ArtifactEngineUnavailable()
        return _verdict(result, entry_count)
    except (bridge.ArtifactEngineUnavailable, UnicodeError) as exc:
        raise IntegrityError(str(bridge.ArtifactEngineUnavailable())) from exc
