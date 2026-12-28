# SPDX-License-Identifier: MIT
"""One guest-only full composition, with anonymous storage and matched completion."""

from collections.abc import Callable
import os
from pathlib import Path
import subprocess
import tempfile
import time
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


def capture(
    runtime: Path, timeout: float = 38, *, report: Callable[[dict], None] | None = None
) -> bytes:
    """Report once after cleanup. Times are absolute monotonic seconds, or None."""
    deadline = time.monotonic() + timeout
    info = dict(request=None, first=None, completion=None, exit=None, cleanup=None,
                returncode=None, forced=False, bytes=None, outcome="failed")
    try:
        data = _capture(runtime, deadline, info)
        if time.monotonic() > deadline:
            raise TimeoutError("composition", len(data))
        info["outcome"] = "ok"
        return data
    except TimeoutError:
        info["outcome"] = "timeout"
        raise
    finally:
        info["cleanup"] = time.monotonic()
        if report is not None:
            report(info)


def _capture(runtime: Path, deadline: float, info: dict) -> bytes:
    fd = os.memfd_create("seat-capture", os.MFD_CLOEXEC)
    try:
        os.fchmod(fd, 0o600)
        with tempfile.TemporaryDirectory(dir=runtime) as folder:
            live = Path(folder) / "live"
            live.mkdir(mode=0o700)
            info["request"] = time.monotonic()
            if info["request"] >= deadline:
                raise TimeoutError("composition", 0)
            with subprocess.Popen(
                [*CLIENT, live / "frame.png"],
                stdin=fd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ) as child:
                try:
                    while child.poll() is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("composition", os.fstat(fd).st_size)
                        size = os.fstat(fd).st_size
                        if size and info["first"] is None:
                            info["first"] = time.monotonic()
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
                finally:
                    # fopen("wb") can create a file. Retire the whole parent
                    # before removing the link, killing the client or closing fd.
                    try:
                        live.rename(Path(folder) / "retired")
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
        data = os.pread(fd, LIMIT + 1, 0)
        if len(data) > LIMIT:
            raise RuntimeError("oversized PNG")
        validate(data)
        if info["completion"] is None:
            raise RuntimeError("missing screenshot completion")
        return data
    finally:
        try:
            info["bytes"] = os.fstat(fd).st_size
        finally:
            os.close(fd)
