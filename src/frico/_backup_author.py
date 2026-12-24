# SPDX-License-Identifier: MIT
"""Fixed-role transport for the offline backup worker's private inventory."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from selectors import EVENT_READ, EVENT_WRITE, DefaultSelector
import subprocess
from time import monotonic
from typing import Final

from ._backup_engine import _count, _mapping
from ._backup_policy import ALLOWED_SHARED_FOLDERS, MAX_BACKUP_FILES
from ._engine import (
    EngineSpec,
    EngineUnavailable,
    _exchange,
    _pinned_engine,
    run_engine,
)
from .adb import SafetyStopError

_PROTOCOL: Final = "frico.backup.author.bridge.v1"
_COMMAND: Final = ("backup", "author-python-v1")
_FRAME_LIMIT: Final = 64 * 1024
_TIMEOUT: Final = 300

_REFUSALS: Final = {
    "UNSAFE_PATH": "The offline backup path could not be opened safely.",
    "SYMLINK_PATH_REFUSED": "Refusing a symlink component in the offline backup path.",
    "PATH_NOT_FOUND": "A required offline backup directory was not found.",
    "PATH_INSIDE_PROJECT_REPO": "Refusing an offline backup path inside or containing the repository.",
    "UNSAFE_PARENT_OWNER": "The destination parent is not owned by the current user.",
    "UNSAFE_PARENT_PERMISSIONS": "The offline backup path has unsafe parent permissions.",
    "OVERLAPPING_PATHS": "The offline source and destination paths overlap.",
    "UNSAFE_FILENAME": "An allowlisted offline source name violates the bounded filename rules.",
    "UNSAFE_SYMLINK_OR_SPECIAL_FILE": "Refusing a symlink or special file inside the fixed allowlist.",
    "SOURCE_UNREADABLE": "The offline export could not be read safely.",
    "EMPTY_BACKUP_SELECTION": "The fixed shared-folder selection contains no readable regular files.",
    "INVALID_FILE_METADATA": "The offline export contains invalid file size metadata.",
    "BACKUP_FILE_LIMIT_EXCEEDED": "The selection exceeds the offline backup file limit.",
    "BACKUP_MANIFEST_INVALID": "The private backup manifest exceeds its bounded representation.",
    "SOURCE_MODIFIED_DURING_BACKUP": "The offline export changed while it was being backed up.",
    "SOURCE_READ_FAILED": "An offline source file could not be read.",
    "TRUNCATED_TRANSFER": "An offline source file ended before its inspected size.",
    "DESTINATION_WRITE_FAILED": "The exclusive backup destination could not be written safely.",
    "PRIVATE_PERMISSIONS_UNSUPPORTED": "The filesystem did not retain owner-only backup permissions.",
    "INSUFFICIENT_DISK_SPACE": "No space left on the destination volume while writing the backup.",
}


def _unavailable() -> SafetyStopError:
    return SafetyStopError(
        code="BACKUP_ENGINE_UNAVAILABLE",
        reason="The paired offline Rust backup author is unavailable or incompatible.",
        remediation="Use the matching trusted prebuilt frico-rs executable and retry.",
    )


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _reply(raw: bytes) -> dict[str, object]:
    if not raw.endswith(b"\n") or len(raw) > _FRAME_LIMIT or raw.count(b"\n") != 1:
        raise ValueError
    result = _mapping(json.loads(raw, object_pairs_hook=_unique))
    if result.get("protocol") != _PROTOCOL:
        raise ValueError
    return result


def _refusal(envelope: dict[str, object]) -> SafetyStopError:
    code = envelope.get("code")
    if (
        envelope.keys() != {"protocol", "status", "code"}
        or envelope["status"] != "refused"
        or not isinstance(code, str)
        or code not in _REFUSALS
    ):
        return _unavailable()
    return SafetyStopError(
        code=code,
        reason=_REFUSALS[code],
        remediation="Check the offline source and destination prerequisites before retrying.",
    )


@dataclass(frozen=True)
class OfflineInventory:
    file_count: int
    total_bytes: int
    folders: dict[str, dict[str, int]]
    excluded_top_level_count: int
    unreadable_count: int


def _inventory(reply: dict[str, object]) -> OfflineInventory:
    if reply.get("status") == "refused":
        raise _refusal(reply)
    if (
        reply.keys() != {"protocol", "status", "summary"}
        or reply["status"] != "inventory"
    ):
        raise ValueError
    summary = _mapping(reply["summary"])
    if summary.keys() != {
        "file_count",
        "total_bytes",
        "folders",
        "excluded_top_level_count",
        "unreadable_count",
    }:
        raise ValueError
    count, size = _count(summary["file_count"]), _count(summary["total_bytes"])
    by_folder = _mapping(summary["folders"])
    if count > MAX_BACKUP_FILES or not by_folder.keys() <= set(ALLOWED_SHARED_FOLDERS):
        raise ValueError
    folders: dict[str, dict[str, int]] = {}
    for name in ALLOWED_SHARED_FOLDERS:
        if name in by_folder:
            entry = _mapping(by_folder[name])
            if (
                entry.keys() != {"file_count", "total_bytes"}
                or _count(entry["file_count"]) == 0
            ):
                raise ValueError
            folders[name] = {key: _count(value) for key, value in entry.items()}
    if (
        sum(row["file_count"] for row in folders.values()) != count
        or sum(row["total_bytes"] for row in folders.values()) != size
    ):
        raise ValueError
    return OfflineInventory(
        count,
        size,
        folders,
        _count(summary["excluded_top_level_count"]),
        _count(summary["unreadable_count"]),
    )


def _path(path: Path) -> list[int]:
    raw = os.fsencode(path)
    if not path.is_absolute() or not raw or len(raw) > 4096 or b"\0" in raw:
        raise _refusal(
            {"protocol": _PROTOCOL, "status": "refused", "code": "UNSAFE_PATH"}
        )
    return list(raw)


def _request(**fields: object) -> bytes:
    data = (
        json.dumps({"protocol": _PROTOCOL, **fields}, separators=(",", ":")).encode(
            "ascii"
        )
        + b"\n"
    )
    if len(data) > _FRAME_LIMIT:
        raise ValueError
    return data


def offline_inventory(source: Path) -> OfflineInventory:
    """Read only aggregate counters, with no destination request or write grant."""
    try:
        result = run_engine(
            _COMMAND,
            payload=_request(action="plan", source=_path(source)),
            spec=EngineSpec.FRICO_RS,
            timeout=_TIMEOUT,
            output_limit=_FRAME_LIMIT,
        )
        reply = _reply(result.stdout)
        expected = 2 if reply.get("status") == "refused" else 0
        if result.returncode != expected:
            raise ValueError
        return _inventory(reply)
    except (EngineUnavailable, OSError, ValueError, TypeError, RecursionError):
        raise _unavailable() from None


def _preflight(
    process: subprocess.Popen[bytes], source: Path, deadline: float
) -> OfflineInventory:
    stdin, stdout = process.stdin, process.stdout
    if stdin is None or stdout is None:
        raise EngineUnavailable()
    infd, outfd = stdin.fileno(), stdout.fileno()
    os.set_blocking(infd, False)
    os.set_blocking(outfd, False)
    pending = memoryview(_request(action="create", source=_path(source)))
    answer = bytearray()
    with DefaultSelector() as selector:
        selector.register(infd, EVENT_WRITE)
        selector.register(outfd, EVENT_READ)
        while b"\n" not in answer:
            wait = deadline - monotonic()
            if wait <= 0:
                raise EngineUnavailable()
            for key, _ in selector.select(wait):
                try:
                    if key.fd == infd:
                        pending = pending[os.write(infd, pending) :]
                        if not pending:
                            selector.unregister(infd)
                    else:
                        block = os.read(outfd, _FRAME_LIMIT + 1 - len(answer))
                        if not block:
                            raise EngineUnavailable()
                        answer.extend(block)
                        if len(answer) > _FRAME_LIMIT:
                            raise EngineUnavailable()
                except BlockingIOError:
                    continue
    if pending:
        raise EngineUnavailable()
    return _inventory(_reply(bytes(answer)))


@dataclass(frozen=True)
class OfflineAuthor:
    inventory: OfflineInventory
    _process: subprocess.Popen[bytes]

    def write(self, dest: Path, identity: os.stat_result, created_utc: str) -> str:
        """Grant only the new Python-owned leaf, and wait for worker exit."""
        try:
            result = _exchange(
                self._process,
                _request(
                    destination=_path(dest),
                    device=identity.st_dev,
                    inode=identity.st_ino,
                    created_utc=created_utc,
                ),
                # Leave room for large byte sets and per-file syncs as well as
                # transport overhead. Cap pathological waits on a dead worker.
                monotonic()
                + _TIMEOUT
                + min(self.inventory.total_bytes // (1024 * 1024), 24 * 60 * 60)
                + self.inventory.file_count // 25,
                _FRAME_LIMIT,
                stdout_sink=None,
            )
            reply = _reply(result.stdout)
            if result.returncode == 2:
                raise _refusal(reply)
            digest = reply.get("manifest_sha256")
            if (
                result.returncode != 0
                or reply.keys() != {"protocol", "status", "manifest_sha256"}
                or reply["status"] != "written"
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            ):
                raise ValueError
            return digest
        except (
            EngineUnavailable,
            OSError,
            ValueError,
            TypeError,
            RecursionError,
            subprocess.TimeoutExpired,
        ):
            raise _unavailable() from None


@contextmanager
def offline_author(source: Path) -> Generator[OfflineAuthor, None, None]:
    """Hold one worker from aggregate preflight until copy, cancellation, or failure."""
    deadline = monotonic() + _TIMEOUT
    try:
        with (
            _pinned_engine(EngineSpec.FRICO_RS) as executable,
            subprocess.Popen(
                ("frico-rs", *_COMMAND),
                executable=f"/proc/self/fd/{executable}",
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                pass_fds=(executable,),
            ) as process,
        ):
            try:
                try:
                    inventory = _preflight(process, source, deadline)
                except (
                    EngineUnavailable,
                    OSError,
                    ValueError,
                    TypeError,
                    RecursionError,
                ):
                    raise _unavailable() from None
                yield OfflineAuthor(inventory, process)
            finally:
                # Reap an incompatible or cancelled worker before removing its output.
                if process.poll() is None:
                    process.kill()
    except (EngineUnavailable, OSError):
        raise _unavailable() from None
