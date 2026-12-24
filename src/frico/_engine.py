# SPDX-License-Identifier: MIT
"""Run the trusted, paired Linux frico-rs executable without a PATH lookup."""

from __future__ import annotations

from collections.abc import Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import math
import os
from pathlib import Path
from selectors import EVENT_READ, EVENT_WRITE, DefaultSelector
import stat
import subprocess
import sys
from time import monotonic


class EngineUnavailable(RuntimeError):
    """Discovery, execution, or a transport limit failed; no raw details are exposed."""

    def __init__(self) -> None:
        super().__init__("The offline Rust engine is unavailable or incompatible.")


@dataclass(frozen=True)
class EngineResult:
    returncode: int
    stdout: bytes


@contextmanager
def _pinned_engine() -> Generator[int, None, None]:
    if sys.platform != "linux":
        raise EngineUnavailable()
    configured = os.environ.get("FRICO_RS_BIN")
    path = (
        Path(configured)
        if configured is not None
        else Path(sys.prefix) / "bin/frico-rs"
    )
    if path.anchor != "/" or ".." in path.parts or path.name != "frico-rs":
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


def require_engine() -> None:
    """Check pairing and file trust without running the engine."""
    with _pinned_engine():
        pass


def _exchange(
    process: subprocess.Popen[bytes],
    payload: bytes,
    deadline: float,
    output_limit: int,
) -> EngineResult:
    reader, writer = process.stdout, process.stdin
    if reader is None or writer is None:
        raise EngineUnavailable()
    output = bytearray()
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
                            reader.fileno(), min(65536, output_limit - len(output) + 1)
                        )
                        if not chunk:
                            selector.unregister(reader)
                            reader.close()
                        output.extend(chunk)
                        if len(output) > output_limit:
                            raise EngineUnavailable()
                    else:
                        try:
                            sent = os.write(writer.fileno(), remaining[:65536])
                        except BrokenPipeError:
                            sent = len(remaining)
                        remaining = remaining[sent:]
                        if not remaining:
                            selector.unregister(writer)
                            writer.close()
                except BlockingIOError:
                    continue

    return EngineResult(
        process.wait(timeout=max(0.0, deadline - monotonic())), bytes(output)
    )


def run_engine(
    arguments: Sequence[str],
    *,
    payload: bytes = b"",
    timeout: float,
    output_limit: int,
) -> EngineResult:
    """Run a trusted subcommand, returning its exit status and capped stdout.

    ``arguments`` excludes the executable and is visible in the process list.
    Pass private data through ``payload`` and validate the command's response
    schema and exit status in the caller. Stderr and the caller's environment
    are never forwarded. Transport errors raise only ``EngineUnavailable``.
    """
    if not math.isfinite(timeout) or timeout <= 0 or output_limit <= 0:
        raise EngineUnavailable()
    deadline = monotonic() + timeout
    with _pinned_engine() as executable:
        try:
            with subprocess.Popen(
                ("frico-rs", *arguments),
                executable=f"/proc/self/fd/{executable}",
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                pass_fds=(executable,),
            ) as process:
                try:
                    return _exchange(process, payload, deadline, output_limit)
                except BaseException:
                    process.kill()
                    raise
        except (OSError, ValueError, subprocess.TimeoutExpired):
            raise EngineUnavailable() from None
