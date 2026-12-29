# SPDX-License-Identifier: MIT
"""One guest-only full composition, with anonymous storage and matched completion."""

from collections.abc import Callable
from contextlib import ExitStack
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import threading
import time
from typing import Any
import zlib

CLIENT = ("/usr/libexec/seat-capture",)
LIMIT = 6_000_000


def validate(data: bytes) -> None:
    # Check framing before handing a single bounded image to the fixture decoder.
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("PNG signature")
    pos = 8
    pixels = False
    while pos + 12 <= len(data):
        size = int.from_bytes(data[pos : pos + 4], "big")
        kind = data[pos + 4 : pos + 8]
        end = pos + 8 + size
        if end + 4 > len(data):
            break
        checksum = int.from_bytes(data[end : end + 4], "big")
        if zlib.crc32(data[pos + 4 : end]) != checksum:
            raise RuntimeError("PNG checksum")
        if pos == 8 and (kind != b"IHDR" or size != 13):
            raise RuntimeError("PNG header")
        pixels |= kind == b"IDAT" and size > 0
        pos = end + 4
        if kind == b"IEND":
            if size or pos != len(data) or not pixels:
                raise RuntimeError("PNG trailer")
            return
    raise RuntimeError("incomplete PNG")


STAGES = {
    "E": "entered",
    "V": "validated",
    "B": "bound",
    "P": "linked",
    "S": "submitted",
    "R": "synced",
}


def milestones(raw: bytes, start: float, end: float) -> dict[str, float | None]:
    """Keep independently observed stages, including gaps from dropped writes."""
    result: dict[str, float | None] = dict.fromkeys(STAGES.values())
    last = start
    index = -1
    for line in raw.splitlines(keepends=True):
        if not re.fullmatch(rb"[EVBPSR] [0-9]{10,19}\n", line):
            continue
        key = chr(line[0])
        current = tuple(STAGES).index(key)
        stamp = int(line[2:]) / 1_000_000_000
        if current <= index or not last <= stamp <= end:
            continue
        index = current
        result[STAGES[key]] = last = stamp
    return result


def _progress(
    path: Path, info: dict[str, Any], progress: Callable[[Path, dict[str, Any]], None]
) -> None:
    raw = info.pop("_progress", b"")
    info.update(milestones(raw, info["request"], info["exit"] or info["cleanup"]))
    try:
        progress(path, info.copy())
    except Exception:  # noqa: BLE001 - preserve the original capture result
        info["progress_lost"] = True


class Late:
    """One-way transfer of the live capture to a diagnostic-only reader."""

    def __init__(self, progress: Callable[[Path, dict[str, Any]], None]) -> None:
        self.progress = progress
        self.thread: threading.Thread | None = None
        self.wake: int | None = None
        self.incomplete = False

    def stop(self) -> None:
        if self.wake is not None:
            os.close(self.wake)
            self.wake = None
        if self.thread is not None:
            self.thread.join()

    def take(
        self,
        stack: ExitStack,
        child: subprocess.Popen[bytes],
        fd: int,
        path: Path,
        info: dict[str, Any],
    ) -> None:
        reader, self.wake = os.pipe()
        stack.callback(os.close, reader)
        owned = stack.pop_all()

        def watch() -> None:
            try:
                with owned:
                    assert child.stdout is not None
                    while True:
                        ready, _, _ = select.select([reader, child.stdout], [], [], 0.1)
                        if reader in ready:
                            info["teardown"] = time.monotonic()
                        if ready:
                            break  # matching callback, native alarm/exit or teardown
                        size = os.fstat(fd).st_size
                        if size and info["late_first"] is None:
                            info["late_first"] = time.monotonic()
                        if size > LIMIT:
                            break
                info["bytes"] = os.fstat(fd).st_size
                info["size_at"] = time.monotonic()
            except Exception:  # noqa: BLE001 - missing evidence; no worker traceback
                self.incomplete = True
                return
            finally:
                try:
                    os.close(fd)
                except OSError:
                    self.incomplete = True
            info["cleanup"] = time.monotonic()
            _progress(path, info, self.progress)
            if info.get("progress_lost"):
                self.incomplete = True

        try:
            thread = threading.Thread(target=watch)
            thread.start()
        except RuntimeError:
            self.stop()
            owned.close()
            raise
        self.thread = thread


def capture(
    runtime: Path,
    timeout: float = 38,
    *,
    report: Callable[[dict[str, Any]], None] | None = None,
    progress: Callable[[Path, dict[str, Any]], None] | None = None,
    late: Late | None = None,
) -> bytes:
    """Report once. Deferred cleanup belongs exclusively to the late receipt."""
    deadline = time.monotonic() + timeout
    info: dict[str, Any] = {
        "request": None,
        "first": None,
        "completion": None,
        "exit": None,
        "cleanup": None,
        "returncode": None,
        "forced": False,
        "bytes": None,
        "outcome": "failed",
    }
    try:
        args = (runtime, deadline, info, progress is not None)
        data = _capture(*args) if late is None else _capture(*args, late)
        if time.monotonic() > deadline:
            raise TimeoutError("composition", len(data))
        info["outcome"] = "ok"
        return data
    except TimeoutError:
        info["outcome"] = "timeout"
        raise
    finally:
        if not info.get("deferred"):
            info["cleanup"] = time.monotonic()
        path = info.pop("_path", None)
        if progress is not None and path is not None:
            _progress(path, info, progress)
        if late is not None and info["outcome"] == "timeout":
            info["completion"] = None
        if report is not None:
            report(info)


def _retire(live: Path, child: subprocess.Popen[bytes], info: dict[str, Any]) -> None:
    # fopen("wb") can create a file. Retire the whole parent first.
    try:
        if child.stderr is not None:
            info["retiring"] = time.monotonic()
        live.rename(live.parent / "retired")
        if child.stderr is not None:
            info["retired"] = time.monotonic()
    finally:
        if child.poll() is None:
            info["forced"] = True
            child.kill()
        info["returncode"] = child.wait()
        info["exit"] = time.monotonic()
        assert child.stdout is not None
        stamp = child.stdout.read(32)
        if stamp.endswith(b"\n") and stamp[:-1].isdigit():
            event = int(stamp[:-1]) / 1_000_000_000
            if info["request"] <= event <= info["exit"]:
                info["completion"] = event
                if info["first"] is not None and info["first"] > event:
                    info["first"] = None
        if child.stderr is not None:
            try:
                os.set_blocking(child.stderr.fileno(), False)
                info["_progress"] = os.read(child.stderr.fileno(), 160)
            except OSError:
                pass


def _capture(
    runtime: Path,
    deadline: float,
    info: dict[str, Any],
    diagnostic: bool,
    late: Late | None = None,
) -> bytes:
    terminal = info if late is None else info.copy()
    fd = os.memfd_create("seat-capture", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        with ExitStack() as stack:
            folder = stack.enter_context(tempfile.TemporaryDirectory(dir=runtime))
            live = Path(folder) / "live"
            live.mkdir(mode=0o700)
            path = live / "frame.png"
            if diagnostic:
                terminal["_path"] = path
                terminal.update(retiring=None, retired=None)
            terminal["request"] = time.monotonic()
            if terminal["request"] >= deadline:
                raise TimeoutError("composition", 0)
            child = stack.enter_context(
                subprocess.Popen(
                    [*CLIENT, path, *(["--progress"] if diagnostic else [])],
                    env=None
                    if late is None
                    else dict(os.environ, SEAT_LATE_OWNER=str(os.getpid())),
                    stdin=fd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE if diagnostic else subprocess.DEVNULL,
                )
            )
            stack.callback(_retire, live, child, terminal)
            while True:
                exited = child.poll() is not None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if late is not None:
                        info.update(
                            request=terminal["request"],
                            first=terminal["first"],
                            bytes=terminal["bytes"],
                        )
                        terminal.pop("_path", None)
                        terminal.update(
                            cutoff=deadline,
                            late_first=None,
                            teardown=None,
                            outcome="timeout",
                        )
                        try:
                            late.take(stack, child, fd, path, terminal)
                        except (OSError, RuntimeError):
                            info["progress_lost"] = True
                            raise TimeoutError("composition", info["bytes"]) from None
                        info["deferred"] = True
                        raise TimeoutError("composition", info["bytes"])
                    raise TimeoutError("composition", os.fstat(fd).st_size)
                if exited:
                    break
                size = os.fstat(fd).st_size
                observed = time.monotonic()
                if late is not None and observed > deadline:
                    continue
                terminal["bytes"] = size
                if late is not None:
                    terminal["sampled"] = observed
                if size and terminal["first"] is None:
                    terminal["first"] = observed
                if size > LIMIT:
                    raise RuntimeError("oversized PNG")
                try:
                    child.wait(min(remaining, 0.1))
                except subprocess.TimeoutExpired:
                    pass
            if time.monotonic() > deadline:
                raise TimeoutError("composition", os.fstat(fd).st_size)
            if child.returncode:
                raise RuntimeError("typed screenshot failed")
        data = os.pread(fd, LIMIT + 1, 0)
        if len(data) > LIMIT:
            raise RuntimeError("oversized PNG")
        validate(data)
        if terminal["completion"] is None:
            raise RuntimeError("missing screenshot completion")
        return data
    finally:
        if not info.get("deferred"):
            try:
                terminal["bytes"] = os.fstat(fd).st_size
                info.update(terminal)
            finally:
                os.close(fd)
