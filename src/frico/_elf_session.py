# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fixed-role exchange for ELF inspection on caller-owned data."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from enum import Enum
import fcntl
import json
import os
from selectors import EVENT_READ, EVENT_WRITE, DefaultSelector
import stat
import struct
import subprocess
from time import monotonic
from typing import BinaryIO, TypeGuard

from ._engine import EngineSpec, EngineUnavailable, _pinned_engine

_MAX_READ = 4 * 1024 * 1024
_MAX_BYTES = 256 * 1024 * 1024
_MAX_READS = 16_384
_MAX_REPORT = 4 * 1024 * 1024
_MAX_OPTIONS = 4096
_TIMEOUT = 30.0


class ElfSessionError(ValueError):
    """No file, process, or caller-provided diagnostic is exposed."""

    def __init__(self) -> None:
        super().__init__(
            "The paired Rust ELF inspector is unavailable or refused the exchange."
        )


class ElfRole(Enum):
    STEAM_FRAME = "steam-frame"
    XR = "xr"


@dataclass(frozen=True)
class XrOptions:
    expect_shared_object: bool
    parse_dynamic: bool
    check_exports: tuple[str, ...]
    require_executable_entry: bool


def string_list(value: object) -> TypeGuard[list[str]]:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _poll(fd: int, events: int, deadline: float) -> None:
    with DefaultSelector() as selector:
        selector.register(fd, events)
        remaining = deadline - monotonic()
        if remaining <= 0 or not selector.select(remaining):
            raise ElfSessionError()


def _read(fd: int, count: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < count:
        _poll(fd, EVENT_READ, deadline)
        try:
            chunk = os.read(fd, min(count - len(data), 65_536))
        except BlockingIOError:
            continue
        if not chunk:
            raise ElfSessionError()
        data.extend(chunk)
    return bytes(data)


def _write(fd: int, data: bytes, deadline: float) -> None:
    pending = memoryview(data)
    while pending:
        _poll(fd, EVENT_WRITE, deadline)
        try:
            written = os.write(fd, pending[:65_536])
        except BlockingIOError:
            continue
        pending = pending[written:]


class _Batch:
    def __init__(self, role: ElfRole) -> None:
        self.role = role
        self.process: subprocess.Popen[bytes] | None = None
        self.failed = False

    def _start(self, deadline: float) -> subprocess.Popen[bytes]:
        with _pinned_engine(EngineSpec.FRICO_RS) as executable:
            process = subprocess.Popen(
                ("frico-rs", "elf-session-v1", self.role.value),
                executable=f"/proc/self/fd/{executable}",
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                pass_fds=(executable,),
            )
            self.process = process
        if process.stdin is None or process.stdout is None:
            raise ElfSessionError()
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        if _read(process.stdout.fileno(), 4, deadline) != b"ELF1":
            raise ElfSessionError()
        return process

    def close(self, *, abort: bool = False) -> None:
        process, self.process = self.process, None
        if process is None:
            return
        try:
            if abort:
                process.kill()
            if process.stdin is not None:
                process.stdin.close()
            if process.wait(timeout=1.0) and not abort:
                raise ElfSessionError()
            if not abort and process.stdout is not None and process.stdout.read(1):
                raise ElfSessionError()
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            if process.stdout is not None:
                process.stdout.close()

    def inspect(
        self,
        size: int,
        read_at: Callable[[int, int], bytes],
        options: bytes,
    ) -> dict[str, object]:
        if self.failed or not 0 <= size < 2**64 or len(options) > _MAX_OPTIONS:
            raise ElfSessionError()
        deadline = monotonic() + _TIMEOUT
        try:
            process = self.process or self._start(deadline)
            if process.stdout is None or process.stdin is None:
                raise ElfSessionError()
            reader, writer = process.stdout.fileno(), process.stdin.fileno()
            _write(
                writer,
                struct.pack("<cQH", b"I", size, len(options)) + options,
                deadline,
            )
            return _exchange(reader, writer, size, read_at, deadline)
        except (OSError, ValueError, RecursionError, EngineUnavailable):
            self.failed = True
            self.close(abort=True)
            raise ElfSessionError() from None
        except BaseException:
            self.failed = True
            self.close(abort=True)
            raise


def _exchange(
    reader: int,
    writer: int,
    size: int,
    read_at: Callable[[int, int], bytes],
    deadline: float,
) -> dict[str, object]:
    remaining = _MAX_BYTES
    reads = _MAX_READS
    while True:
        marker = _read(reader, 1, deadline)
        if marker == b"J":
            (length,) = struct.unpack("<I", _read(reader, 4, deadline))
            if not 0 < length <= _MAX_REPORT:
                raise ElfSessionError()
            report: object = json.loads(_read(reader, length, deadline))
            if not isinstance(report, dict):
                raise ElfSessionError()
            return {key: value for key, value in report.items() if isinstance(key, str)}
        if marker != b"R":
            raise ElfSessionError()
        offset, count = struct.unpack("<QI", _read(reader, 12, deadline))
        if (
            not 0 < count <= min(_MAX_READ, remaining)
            or reads == 0
            or offset > size - count
        ):
            raise ElfSessionError()
        data = read_at(offset, count)
        if len(data) != count:
            raise ElfSessionError()
        _write(writer, data, deadline)
        remaining -= count
        reads -= 1


_STEAM_FRAME: ContextVar[_Batch | None] = ContextVar("steam_frame_elf", default=None)
_XR: ContextVar[_Batch | None] = ContextVar("xr_elf", default=None)


@contextmanager
def elf_batch(role: ElfRole) -> Generator[_Batch, None, None]:
    """One lazy paired process for a whole audit or a standalone file check."""
    if role is ElfRole.STEAM_FRAME:
        slot = _STEAM_FRAME
    elif role is ElfRole.XR:
        slot = _XR
    else:
        raise ElfSessionError()
    active = slot.get()
    if active is not None:
        yield active
        return
    batch = _Batch(role)
    token = slot.set(batch)
    try:
        yield batch
    except BaseException:
        batch.close(abort=True)
        raise
    else:
        try:
            batch.close()
            if batch.failed:
                raise ElfSessionError()
        except (OSError, ValueError, subprocess.TimeoutExpired):
            raise ElfSessionError() from None
    finally:
        slot.reset(token)


def inspect_steamframe(file: BinaryIO) -> dict[str, object]:
    """Read only the already-open regular file, without altering its position."""
    try:
        fd = file.fileno()
        metadata = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if not stat.S_ISREG(metadata.st_mode) or flags & (os.O_ACCMODE | os.O_PATH):
            raise ElfSessionError()

        def read_at(offset: int, count: int) -> bytes:
            return os.pread(fd, count, offset)

        with elf_batch(ElfRole.STEAM_FRAME) as batch:
            report = batch.inspect(metadata.st_size, read_at, b"")
            after = os.fstat(fd)
            if (
                after.st_size != metadata.st_size
                or after.st_dev != metadata.st_dev
                or after.st_ino != metadata.st_ino
                or after.st_mtime_ns != metadata.st_mtime_ns
                or after.st_ctime_ns != metadata.st_ctime_ns
            ):
                raise ElfSessionError()
            return report
    except (OSError, OverflowError, ValueError):
        raise ElfSessionError() from None


def inspect_xr(data: bytes, options: XrOptions) -> dict[str, object]:
    """Range reads can only address this immutable, confined byte buffer."""
    with elf_batch(ElfRole.XR) as batch:
        return batch.inspect(
            len(data),
            lambda offset, count: data[offset : offset + count],
            json.dumps(asdict(options), separators=(",", ":")).encode("ascii"),
        )
