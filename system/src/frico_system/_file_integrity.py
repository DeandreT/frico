# SPDX-License-Identifier: MIT
"""Typed Python reports for bounded host-file requests to the paired Rust engine."""

from __future__ import annotations

from collections.abc import Generator, Iterable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import islice
import json
import os
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO, TypeVar

from . import native_boundary as bridge

FILE_BATCH_SIZE = 128
_UINT64_MAX = (1 << 64) - 1
_PACKAGE_REPLY_LIMIT = 4096
_PACKAGE_FOOTER_SIZE = 4
FileDigest = tuple[str, int]
_Entry = TypeVar("_Entry")


class IntegrityError(ValueError):
    """Raised when an input fails independent SHA-256 or safety checks."""


class DigestMismatchError(IntegrityError):
    """The engine read the input, but its bytes did not match the pin."""


@dataclass(frozen=True)
class FileCheck:
    path: Path
    max_bytes: int | None = None
    expected_sha256: str | None = None
    label: str = "input"
    follow_symlinks: bool = False
    reject_symlink_ancestry: bool = False


def file_batches(entries: Iterable[_Entry]) -> Iterator[list[_Entry]]:
    """Bound lookahead, preserving entries already read before a walk error."""
    batch: list[_Entry] = []
    try:
        for entry in entries:
            batch.append(entry)
            if len(batch) == FILE_BATCH_SIZE:
                yield batch
                batch = []
    except OSError:
        if batch:
            yield batch
        raise
    if batch:
        yield batch


def _serialize(request: dict[str, object]) -> bytes:
    return json.dumps(request, separators=(",", ":")).encode("ascii")


def _call(payload: bytes, *, output_limit: int | None = None) -> tuple[bool, object]:
    if len(payload) > bridge._REQUEST_LIMIT:
        raise bridge.ArtifactEngineUnavailable()
    code, stdout = bridge._run_request(payload, output_limit=output_limit)
    return bridge._response(code, stdout, output_limit=output_limit)


def _batch(operation: str, field: str, requests: Sequence[object]) -> Iterator[object]:
    if not requests:
        return
    payload = _serialize({"operation": operation, field: requests})
    if len(payload) > bridge._REQUEST_LIMIT and len(requests) > 1:
        split = len(requests) // 2
        yield from _batch(operation, field, requests[:split])
        yield from _batch(operation, field, requests[split:])
        return
    try:
        succeeded, result = _call(payload)
        if (
            not succeeded
            or not isinstance(result, list)
            or len(result) != len(requests)
        ):
            raise bridge.ArtifactEngineUnavailable()
    except bridge.ArtifactEngineUnavailable as exc:
        yield from (IntegrityError(str(exc)) for _ in requests)
        return
    yield from result


def _digest(value: object) -> str:
    if not isinstance(value, str) or bridge._DIGEST.fullmatch(value) is None:
        raise bridge.ArtifactEngineUnavailable()
    return value


def _pin_error(digest: str, context: str) -> IntegrityError:
    return IntegrityError(
        f"Invalid {context}: expected 64 lowercase hex characters, got {digest!r}"
    )


def _wire_pin(pin: str) -> str:
    # Serde strings cannot carry unpaired surrogates; no such string is a valid pin.
    return pin if pin.encode("utf-8", errors="replace").decode("utf-8") == pin else ""


def normalize_pins(pins: Iterable[tuple[str, str]]) -> Iterator[str | IntegrityError]:
    pairs = iter(pins)
    while chunk := list(islice(pairs, FILE_BATCH_SIZE)):
        results = _batch("normalize_pins", "pins", [_wire_pin(pin) for pin, _ in chunk])
        for (pin, context), result in zip(chunk, results, strict=True):
            if isinstance(result, IntegrityError):
                yield result
            elif result is None:
                yield _pin_error(pin, context)
            else:
                try:
                    yield _digest(result)
                except bridge.ArtifactEngineUnavailable as exc:
                    yield IntegrityError(str(exc))


def _wire_file(check: FileCheck) -> dict[str, object]:
    path = os.fsencode(check.path)
    limit = check.max_bytes
    pin = check.expected_sha256
    request: dict[str, object] = {
        "path_hex": path.hex(),
        "max_bytes": None if limit is None else min(limit, _UINT64_MAX),
        "expected_sha256": None if pin is None else _wire_pin(pin),
        "follow_symlinks": check.follow_symlinks,
    }
    if check.reject_symlink_ancestry:
        request["reject_symlink_ancestry"] = True
    return request


def _refusal(error: object, check: FileCheck) -> IntegrityError:
    path, label, limit = check.path, check.label, check.max_bytes
    match error:
        case {"code": "INVALID_PIN"} if check.expected_sha256 is not None:
            return _pin_error(check.expected_sha256, f"{label} sha256 pin")
        case {"code": "INVALID_PATH"}:
            return IntegrityError(f"Cannot safely open {path}: invalid file path")
        case {"code": "FILE_OPEN_FAILED", "errno": errno}:
            return IntegrityError(
                f"Cannot safely open {path}: {bridge._os_error(errno, path)}"
            )
        case {"code": "FILE_NOT_REGULAR"}:
            return IntegrityError(f"Refusing non-regular file: {path}")
        case {"code": "FILE_READ_FAILED", "errno": errno}:
            return IntegrityError(
                f"Cannot read {path}: {bridge._os_error(errno, path)}"
            )
        case {"code": "FILE_TOO_LARGE", "size": size, "limit": wire_limit} if (
            limit is not None and bridge._uint(wire_limit) == min(limit, _UINT64_MAX)
        ):
            return IntegrityError(
                f"File {path} exceeds size limit ({bridge._uint(size)} bytes > {limit} bytes)"
            )
        case {"code": "FILE_GREW_PAST_LIMIT", "limit": wire_limit} if (
            limit is not None and bridge._uint(wire_limit) == min(limit, _UINT64_MAX)
        ):
            return IntegrityError(
                f"File {path} exceeded size limit while reading (> {limit} bytes)"
            )
        case {"code": "DIGEST_MISMATCH", "expected": expected, "actual": actual} if (
            check.expected_sha256 is not None
        ):
            return DigestMismatchError(
                f"SHA-256 mismatch for {label} ({path.name}): expected {_digest(expected)}, got {_digest(actual)}"
            )
        case {"code": "LOCKFILE_NOT_UTF8", "offset": offset}:
            return IntegrityError(
                f"Lockfile {path} is not valid UTF-8 at byte {bridge._uint(offset)}"
            )
        case {"code": "MALFORMED_LOCKFILE_LINE", "line": line}:
            return IntegrityError(
                f"Malformed line {bridge._uint(line)} in lockfile {path.name}"
            )
        case {"code": "NON_BASENAME_LOCKFILE_ENTRY", "line": line}:
            return IntegrityError(
                f"Lockfile {path.name} line {bridge._uint(line)} contains non-basename path"
            )
        case {"code": "CONFLICTING_LOCKFILE_ENTRY", "name": str(name)}:
            return IntegrityError(
                f"Conflicting SHA-256 entries for {name!r} in lockfile {path.name}"
            )
        case {"code": "EMPTY_LOCKFILE"}:
            return IntegrityError(f"Lockfile {path.name} contains no SHA-256 entries")
    raise bridge.ArtifactEngineUnavailable()


def check_files(checks: Sequence[FileCheck]) -> Iterator[FileDigest | IntegrityError]:
    requests: list[dict[str, object]] = []
    local_errors: dict[int, IntegrityError] = {}
    for index, check in enumerate(checks):
        try:
            if check.max_bytes is not None and check.max_bytes < 0:
                raise IntegrityError(
                    f"Invalid size limit for file {check.path}: {check.max_bytes}"
                )
            requests.append(_wire_file(check))
        except UnicodeError:
            local_errors[index] = IntegrityError(
                f"Cannot safely open {check.path}: invalid file path"
            )
        except IntegrityError as exc:
            local_errors[index] = exc
    results = _batch("hash_files", "files", requests)
    for index, check in enumerate(checks):
        if index in local_errors:
            yield local_errors[index]
            continue
        try:
            match next(results):
                case {
                    "result": {"sha256": digest, "bytes": size, **extra},
                    **outer,
                } if not extra and not outer:
                    yield _digest(digest), bridge._uint(size)
                case {"error": error, **outer} if not outer:
                    yield _refusal(error, check)
                case IntegrityError() as exc:
                    yield exc
                case _:
                    raise bridge.ArtifactEngineUnavailable()
        except bridge.ArtifactEngineUnavailable as exc:
            yield IntegrityError(str(exc))


def verified_lockfile_pins(check: FileCheck, *, limit: int) -> dict[str, str]:
    if limit < 0:
        raise IntegrityError(f"Invalid size limit for file {check.path}: {limit}")
    try:
        request = _wire_file(check)
        payload = _serialize(
            {
                "operation": "read_pinned_lockfile",
                "path_hex": request["path_hex"],
                "expected_sha256": request["expected_sha256"],
                "max_bytes": min(limit, _UINT64_MAX),
            }
        )
        # JSON can expand characters into six-byte escapes. Unparsed bytes
        # (including comments and malformed lines) never cross the boundary.
        output_limit = max(1024, 6 * min(limit, _UINT64_MAX) + 1024)
        succeeded, result = _call(payload, output_limit=output_limit)
        if not succeeded:
            raise _refusal(result, check)
        match result:
            case {"pins": list(entries), **extra} if entries and not extra:
                pins: dict[str, str] = {}
                for entry in entries:
                    match entry:
                        case [str(name), digest] if name not in pins:
                            pins[name] = _digest(digest)
                        case _:
                            raise bridge.ArtifactEngineUnavailable()
                return pins
        raise bridge.ArtifactEngineUnavailable()
    except UnicodeError:
        raise IntegrityError(
            f"Cannot safely open {check.path}: invalid file path"
        ) from None
    except bridge.ArtifactEngineUnavailable as exc:
        raise IntegrityError(str(exc)) from None


def _receive_package(check: FileCheck, limit: int, snapshot: BinaryIO) -> FileDigest:
    request = _wire_file(check)
    request.pop("follow_symlinks")  # Package snapshots always refuse leaf symlinks.
    request["operation"] = "stage_pinned_package"
    request["max_bytes"] = limit
    payload = _serialize(request)
    if len(payload) > bridge._REQUEST_LIMIT:
        raise bridge.ArtifactEngineUnavailable()
    code, _ = bridge._run_request(
        payload,
        output_limit=limit + _PACKAGE_REPLY_LIMIT + _PACKAGE_FOOTER_SIZE,
        stdout_sink=snapshot,
    )
    end = snapshot.tell()
    if end < _PACKAGE_FOOTER_SIZE:
        raise bridge.ArtifactEngineUnavailable()
    snapshot.seek(end - _PACKAGE_FOOTER_SIZE)
    reply_size = int.from_bytes(snapshot.read(_PACKAGE_FOOTER_SIZE), "big")
    package_size = end - _PACKAGE_FOOTER_SIZE - reply_size
    if not 0 < reply_size <= _PACKAGE_REPLY_LIMIT or not 0 <= package_size <= limit:
        raise bridge.ArtifactEngineUnavailable()
    snapshot.seek(package_size)
    succeeded, result = bridge._response(
        code, snapshot.read(reply_size), output_limit=_PACKAGE_REPLY_LIMIT
    )
    if not succeeded:
        raise _refusal(result, check)
    match result:
        case {"sha256": digest, "bytes": size, **extra} if (
            not extra and bridge._uint(size) == package_size
        ):
            pin = _digest(digest)
        case _:
            raise bridge.ArtifactEngineUnavailable()
    snapshot.truncate(package_size)
    return pin, package_size


@contextmanager
def verified_package_snapshot(
    path: Path,
    expected_sha256: str,
    *,
    max_bytes: int,
    directory: Path,
    label: str | None = None,
    reject_symlink_ancestry: bool = False,
) -> Generator[tuple[BinaryIO, FileDigest], None, None]:
    """Expose only the verified payload from the paired engine's stdout stream."""
    if max_bytes < 0:
        raise IntegrityError(f"Invalid size limit for file {path}: {max_bytes}")
    check = FileCheck(
        path,
        max_bytes,
        expected_sha256,
        f"package {path.name}" if label is None else label,
        reject_symlink_ancestry=reject_symlink_ancestry,
    )
    with ExitStack() as files:
        try:
            with TemporaryFile(mode="w+b", buffering=0, dir=directory) as snapshot:
                digest = _receive_package(check, min(max_bytes, _UINT64_MAX), snapshot)
                if digest[0] != expected_sha256.strip().lower():
                    raise bridge.ArtifactEngineUnavailable()
                # Hand off only the anonymous spool, read-only from byte zero.
                # Close the writer before any consumer can use the snapshot.
                os.fchmod(snapshot.fileno(), 0o400)
                verified = files.enter_context(
                    open(f"/proc/self/fd/{snapshot.fileno()}", "rb", buffering=0)
                )
        except UnicodeError:
            raise IntegrityError(
                f"Cannot safely open {path}: invalid file path"
            ) from None
        except bridge.ArtifactEngineUnavailable as exc:
            raise IntegrityError(str(exc)) from None
        except OSError:
            raise IntegrityError(
                f"Cannot stage package {path.name} in scratch"
            ) from None
        yield verified, digest
