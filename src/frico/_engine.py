# SPDX-License-Identifier: MIT
"""Run a trusted, paired Linux executable without a PATH lookup."""

from __future__ import annotations

from collections.abc import Generator, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
import fcntl
import json
import math
import os
from pathlib import Path
import re
from selectors import EVENT_READ, EVENT_WRITE, DefaultSelector
import stat
import subprocess
import sys
from time import monotonic
from typing import BinaryIO, Literal


class EngineUnavailable(RuntimeError):
    """Discovery, execution, or a transport limit failed; no raw details are exposed."""

    def __init__(self) -> None:
        super().__init__("The offline Rust engine is unavailable or incompatible.")


@dataclass(frozen=True)
class EngineResult:
    returncode: int
    stdout: bytes


class EngineSpec(Enum):
    """The closed set of installed, paired Rust executable roles."""

    FRICO_RS = ("frico-rs", "FRICO_RS_BIN")
    BOOT_IMAGE = ("boot-image", "FRICO_BOOT_IMAGE_BIN")
    FIRMWARE_IMAGE = ("firmware-image", "FRICO_FIRMWARE_IMAGE_BIN")


_INSTALLED_ONLY: ContextVar[bool] = ContextVar("frico_installed_engines", default=False)


@contextmanager
def installed_engines() -> Generator[None, None, None]:
    """Use only the paired installation, including in transitive staging calls."""
    token = _INSTALLED_ONLY.set(True)
    try:
        yield
    finally:
        _INSTALLED_ONLY.reset(token)


_BackupFormat = Literal["frico_allowlist_backup_v1", "owner_shared_snapshot_v1"]
_DEVICE_BRIDGE = ("--format", "json", "device", "python-v1")
_DIRECTORY_PROBE = (
    b'{"operation":"verify_archive_at","inputs":{"format":"frico_allowlist_backup_v1",'
    b'"archive_root":0,"archive_payload":1,"manifest_sha256":"' + b"0" * 64 + b'"}}'
)


@dataclass(frozen=True)
class VerifyArchiveAt:
    format: _BackupFormat
    archive_root: int
    archive_payload: int
    manifest_sha256: str


@dataclass(frozen=True)
class VerifyExportReadbackAt:
    format: _BackupFormat
    archive_root: int
    export_output: int
    source_device: int
    source_inode: int
    manifest_sha256: str


def _directory_request(
    verification: VerifyArchiveAt | VerifyExportReadbackAt,
) -> tuple[bytes, tuple[int, int]]:
    if type(verification) not in (VerifyArchiveAt, VerifyExportReadbackAt):
        raise EngineUnavailable()
    if verification.format not in (
        "frico_allowlist_backup_v1",
        "owner_shared_snapshot_v1",
    ) or (
        not isinstance(verification.manifest_sha256, str)
        or re.fullmatch("[0-9a-f]{64}", verification.manifest_sha256) is None
    ):
        raise EngineUnavailable()
    request: dict[str, object] = {
        "format": verification.format,
        "archive_root": verification.archive_root,
        "manifest_sha256": verification.manifest_sha256,
    }
    if type(verification) is VerifyArchiveAt:
        tree = verification.archive_payload
        request["archive_payload"] = tree
        operation = "verify_archive_at"
    elif type(verification) is VerifyExportReadbackAt:
        if any(
            type(number) is not int or not 0 <= number < 2**64
            for number in (verification.source_device, verification.source_inode)
        ):
            raise EngineUnavailable()
        tree = verification.export_output
        request.update(
            export_output=tree,
            source_device=verification.source_device,
            source_inode=verification.source_inode,
        )
        operation = "verify_export_readback_at"
    else:
        raise EngineUnavailable()

    left = verification.archive_root
    if (
        type(left) is not int
        or type(tree) is not int
        or min(left, tree) < 3
        or left == tree
    ):
        raise EngineUnavailable()
    identities = set()
    try:
        for fd in (left, tree):
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            info = os.fstat(fd)
            if (
                flags & (os.O_ACCMODE | os.O_PATH)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise EngineUnavailable()
            identities.add((info.st_dev, info.st_ino))
    except (OSError, OverflowError, ValueError):
        raise EngineUnavailable() from None
    if len(identities) != 2:
        raise EngineUnavailable()
    return json.dumps({"operation": operation, "inputs": request}).encode("utf-8"), (
        left,
        tree,
    )


@contextmanager
def _open_trusted_executable(
    path: Path, expected_name: str
) -> Generator[int, None, None]:
    if path.anchor != "/" or ".." in path.parts or path.name != expected_name:
        raise EngineUnavailable()

    # A trusted sticky directory (e.g. /tmp) cannot replace another owner's child.
    owner = os.geteuid()
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    try:
        directory = os.open("/", flags)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
                info = os.fstat(directory)
                writable_nonsticky = (
                    info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
                )
                if info.st_uid not in (0, owner) or writable_nonsticky:
                    raise EngineUnavailable()
            metadata = os.open(path.name, os.O_NOFOLLOW | os.O_PATH, dir_fd=directory)
            try:
                info = os.fstat(metadata)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid not in (0, owner)
                    or info.st_mode & 0o6022
                    or not info.st_mode & 0o111
                ):
                    raise EngineUnavailable()
                executable = os.open(f"/proc/self/fd/{metadata}", os.O_RDONLY)
                try:
                    if os.read(executable, 4) != b"\x7fELF":
                        raise EngineUnavailable()
                    yield executable
                finally:
                    os.close(executable)
            finally:
                os.close(metadata)
        finally:
            os.close(directory)
    except OSError:
        raise EngineUnavailable() from None


@contextmanager
def _pinned_engine(spec: EngineSpec) -> Generator[int, None, None]:
    if sys.platform != "linux" or not isinstance(spec, EngineSpec):
        raise EngineUnavailable()
    name, override = spec.value
    configured = os.environ.get(override) if not _INSTALLED_ONLY.get() else None
    path = (
        Path(configured) if configured is not None else Path(sys.prefix) / "bin" / name
    )
    with _open_trusted_executable(path, name) as executable:
        yield executable


@contextmanager
def _pinned_installed_system_volume() -> Generator[int, None, None]:
    """Open only the paired installed `system-volume` selector without env overrides."""
    if sys.platform != "linux":
        raise EngineUnavailable()
    path = Path(sys.prefix) / "bin" / "system-volume"
    with _open_trusted_executable(path, "system-volume") as executable:
        yield executable


def require_engine(spec: EngineSpec = EngineSpec.FRICO_RS) -> None:
    """Check pairing and file trust without running the engine."""
    with _pinned_engine(spec):
        pass


def _exchange(
    process: subprocess.Popen[bytes],
    payload: bytes,
    deadline: float,
    output_limit: int,
    stdout_sink: BinaryIO | None,
    *,
    input_chunks: Iterator[bytes] | None = None,
) -> EngineResult:
    reader, writer = process.stdout, process.stdin
    if reader is None or writer is None:
        raise EngineUnavailable()
    output = bytearray()
    received = 0
    remaining = memoryview(payload)
    with DefaultSelector() as selector:
        os.set_blocking(reader.fileno(), False)
        selector.register(reader, EVENT_READ)
        if remaining:
            os.set_blocking(writer.fileno(), False)
            selector.register(writer, EVENT_WRITE)
        else:
            writer.close()

        while selector.get_map():
            wait = deadline - monotonic()
            if wait <= 0:
                raise EngineUnavailable()
            for key, _ in selector.select(wait):
                try:
                    if key.fileobj is reader:
                        chunk = os.read(
                            reader.fileno(), min(65536, output_limit - received + 1)
                        )
                        if not chunk:
                            selector.unregister(reader)
                            reader.close()
                        received += len(chunk)
                        if received > output_limit:
                            raise EngineUnavailable()
                        if stdout_sink is None:
                            output.extend(chunk)
                        else:
                            try:
                                written = stdout_sink.write(chunk)
                            except OSError:
                                raise EngineUnavailable() from None
                            if written != len(chunk):
                                raise EngineUnavailable()
                    else:
                        if not remaining and input_chunks is not None:
                            remaining = memoryview(next(input_chunks, b""))
                            if not remaining:
                                selector.unregister(writer)
                                writer.close()
                                continue
                        try:
                            sent = os.write(writer.fileno(), remaining[:65536])
                        except BrokenPipeError:
                            if input_chunks is not None:
                                raise EngineUnavailable() from None
                            sent = len(remaining)
                        remaining = remaining[sent:]
                        if not remaining and input_chunks is None:
                            selector.unregister(writer)
                            writer.close()
                except BlockingIOError:
                    continue

    return EngineResult(
        process.wait(timeout=max(0.0, deadline - monotonic())), bytes(output)
    )


def _run_pinned(
    executable: int,
    argv: tuple[str, ...],
    payload: bytes,
    deadline: float,
    output_limit: int,
    directory_fds: tuple[int, ...] = (),
    *,
    stdout_sink: BinaryIO | None = None,
    input_chunks: Iterator[bytes] | None = None,
) -> EngineResult:
    try:
        with subprocess.Popen(
            argv,
            executable=f"/proc/self/fd/{executable}",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            pass_fds=(executable, *directory_fds),
        ) as process:
            try:
                return _exchange(
                    process,
                    payload,
                    deadline,
                    output_limit,
                    stdout_sink,
                    input_chunks=input_chunks,
                )
            except BaseException:
                process.kill()
                raise
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise EngineUnavailable() from None


def verify_held_vm_input(
    role: Literal["source", "guest_run"],
    size: int,
    pin: str,
    chunks: Iterator[bytes],
    *,
    timeout: float,
) -> EngineResult:
    """Send only a fixed VM artifact frame through the pinned engine's stdin."""
    if role == "source":
        tag, minimum, maximum = b"\x01", 1, 2 * 1024**3
    elif role == "guest_run":
        tag, minimum, maximum = b"\x02", 64, 512 * 1024
    else:
        raise EngineUnavailable()
    if (
        type(size) is not int
        or not minimum <= size <= maximum
        or re.fullmatch("[0-9a-f]{64}", pin) is None
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise EngineUnavailable()
    header = b"FRICOVM1" + tag + size.to_bytes(8, "big") + bytes.fromhex(pin)

    def bounded_chunks() -> Iterator[bytes]:
        remaining = size
        for chunk in chunks:
            if not 0 < len(chunk) <= min(65536, remaining):
                raise EngineUnavailable()
            remaining -= len(chunk)
            yield chunk
        if remaining:
            raise EngineUnavailable()

    deadline = monotonic() + timeout
    with _pinned_engine(EngineSpec.FRICO_RS) as executable:
        return _run_pinned(
            executable,
            ("frico-rs", "artifact", "held-vm-input-v1"),
            header,
            deadline,
            4096,
            input_chunks=bounded_chunks(),
        )


def run_engine(
    arguments: Sequence[str],
    *,
    payload: bytes | None = None,
    timeout: float,
    output_limit: int,
    spec: EngineSpec = EngineSpec.FRICO_RS,
    directory_verification: VerifyArchiveAt | VerifyExportReadbackAt | None = None,
    stdout_sink: BinaryIO | None = None,
) -> EngineResult:
    """Run a trusted subcommand, returning its exit status and capped stdout.

    ``arguments`` excludes the executable and is visible in the process list.
    Pass private data through ``payload`` and validate the command's response
    schema and exit status in the caller. Stderr and the caller's environment
    are never forwarded. The artifact bridge may spool capped stdout to a
    caller-owned file; it is never inherited by the child, and the result then
    has empty ``stdout``. Transport errors raise only ``EngineUnavailable``.
    """
    if (
        not isinstance(spec, EngineSpec)
        or not math.isfinite(timeout)
        or timeout <= 0
        or output_limit <= 0
    ):
        raise EngineUnavailable()
    args = tuple(arguments)
    if stdout_sink is not None and (
        spec is not EngineSpec.FRICO_RS or args != ("artifact", "python-v1")
    ):
        raise EngineUnavailable()
    argv = (spec.value[0], *args)
    directory_fds: tuple[int, ...] = ()
    if directory_verification is not None:
        if (
            spec is not EngineSpec.FRICO_RS
            or args != _DEVICE_BRIDGE
            or payload is not None
        ):
            raise EngineUnavailable()
        payload, directory_fds = _directory_request(directory_verification)
    deadline = monotonic() + timeout
    with _pinned_engine(spec) as executable:
        if directory_fds:
            # Check the protocol on the same pinned executable without exposing
            # any archive bytes or descriptors to an incompatible engine.
            probe = _run_pinned(executable, argv, _DIRECTORY_PROBE, deadline, 4096)
            try:
                refused = json.loads(probe.stdout)
            except (ValueError, RecursionError):
                raise EngineUnavailable() from None
            if (
                probe.returncode != 2
                or not isinstance(refused, dict)
                or refused.get("status") != "SAFETY_STOP"
                or refused.get("stop_code") != "INVALID_BACKUP_DIRECTORY_FDS"
            ):
                raise EngineUnavailable()
        return _run_pinned(
            executable,
            argv,
            payload or b"",
            deadline,
            output_limit,
            directory_fds,
            stdout_sink=stdout_sink,
        )
