# SPDX-License-Identifier: MIT
"""Metadata-only adapter for the paired Rust canonical tree digest."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import io
import struct
from typing import Literal

from . import native_boundary as bridge
from ._file_integrity import IntegrityError

TreeDomain = Literal["clean-base", "gamescope-overlay", "composed-base"]
_BASE_PROFILES = {"minimal": 0, "xr-extended": 1, "pico4-runtime": 2}
_KINDS = {"dir": 0, "file": 1, "symlink": 2}
_HEADER = struct.Struct(">4sBQQ")
_LENGTH = struct.Struct(">I")
_RECORD_HEADER = struct.Struct(">IBHI")
_FILE_SIZE = struct.Struct(">Q")
_MAX_TEXT_BYTES = 256 * 1024 * 1024
_REPLY_LIMIT = 1024


@dataclass(frozen=True)
class TreeDigestEntry:
    path: str
    kind: str
    mode: int
    size: int = 0
    sha256: str | None = None
    linkname: str | None = None


def _text(value: str) -> bytes:
    result = value.encode("utf-8")
    if not 0 < len(result) <= _MAX_TEXT_BYTES or b"\0" in result:
        raise IntegrityError("Invalid text in canonical tree metadata")
    return result


def _record(entry: TreeDigestEntry) -> tuple[bytes, ...]:
    kind = _KINDS.get(entry.kind)
    if kind is None or not 0 <= entry.mode <= 0o7777:
        raise IntegrityError("Invalid kind or mode in canonical tree metadata")
    path = _text(entry.path)
    suffix: tuple[bytes, ...] = ()
    if entry.kind == "file":
        if entry.sha256 is None or not bridge._DIGEST.fullmatch(entry.sha256):
            raise IntegrityError("Invalid file digest in canonical tree metadata")
        suffix = (_FILE_SIZE.pack(entry.size), bytes.fromhex(entry.sha256))
    elif entry.kind == "symlink":
        target = _text(entry.linkname or "")
        suffix = (_LENGTH.pack(len(target)), target)
    length = _RECORD_HEADER.size - _LENGTH.size + len(path) + sum(map(len, suffix))
    return (_RECORD_HEADER.pack(length, kind, entry.mode, len(path)), path, *suffix)


def _payload(domain: int, entries: list[TreeDigestEntry]) -> bytes:
    # run_engine already caps its pipe writes. Materialize only this compact
    # metadata payload, not the manifest, file contents, or canonical text.
    with io.BytesIO() as output:
        output.write(b"\0" * _HEADER.size)
        frame = bytearray()
        body_length = 0
        for entry in entries:
            for part in _record(entry):
                body_length += len(part)
                remaining = memoryview(part)
                while remaining:
                    take = bridge._REQUEST_LIMIT - len(frame)
                    frame.extend(remaining[:take])
                    remaining = remaining[take:]
                    if len(frame) == bridge._REQUEST_LIMIT:
                        output.write(_LENGTH.pack(len(frame)))
                        output.write(frame)
                        frame.clear()
        if frame:
            output.write(_LENGTH.pack(len(frame)))
            output.write(frame)
        output.write(_LENGTH.pack(0))
        output.seek(0)
        output.write(_HEADER.pack(b"FCT1", domain, len(entries), body_length))
        return output.getvalue()


def canonical_tree_sha256(
    domain: TreeDomain,
    records: Iterable[TreeDigestEntry],
    *,
    profile: str | None = None,
) -> str:
    """Submit one exact, ordered metadata list and return its legacy identity."""
    if domain == "clean-base":
        code = _BASE_PROFILES.get(profile or "")
        entries = sorted(records, key=lambda entry: (entry.path, entry.kind))
    else:
        code = {"gamescope-overlay": 3, "composed-base": 4}.get(domain)
        if profile is not None:
            raise IntegrityError("Unexpected profile in canonical tree metadata")
        entries = sorted(records, key=lambda entry: entry.path)
    if code is None:
        raise IntegrityError("Invalid canonical tree domain or profile")
    try:
        request = _payload(code, entries)
    except (UnicodeError, struct.error) as exc:
        raise IntegrityError("Invalid canonical tree metadata encoding") from exc
    try:
        rc, response = bridge._run_request(
            request, output_limit=_REPLY_LIMIT, command="tree-digest-python-v1"
        )
        succeeded, result = bridge._response(rc, response, output_limit=_REPLY_LIMIT)
        if not succeeded and result == {"code": "INVALID_TREE_DIGEST_STREAM"}:
            raise IntegrityError(
                "The offline Rust artifact engine refused canonical tree metadata"
            )
        match result:
            case {"sha256": str(digest), "entries": count, **extra} if (
                succeeded
                and not extra
                and bridge._DIGEST.fullmatch(digest)
                and bridge._uint(count) == len(entries)
            ):
                return digest
        raise bridge.ArtifactEngineUnavailable()
    except bridge.ArtifactEngineUnavailable as exc:
        raise IntegrityError(str(exc)) from None
