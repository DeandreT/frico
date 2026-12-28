# SPDX-License-Identifier: MIT
"""One guest-only full composition, with a fresh FIFO and matching completion."""

import os
from pathlib import Path
import select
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


def capture(runtime: Path, timeout: float = 38) -> bytes:
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(dir=runtime) as folder:
        fifo = Path(folder) / "frame.png"
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            with subprocess.Popen(
                [*CLIENT, fifo], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            ) as child:
                data = bytearray()
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("composition", len(data))
                        status = child.poll()
                        if status not in (None, 0):
                            raise RuntimeError("typed screenshot failed")
                        # Success follows the writer's close. Drain any queued tail.
                        wait = min(remaining, 0.1) if status is None else 0
                        if select.select([fd], [], [], wait)[0]:
                            data.extend(os.read(fd, min(65536, LIMIT + 1 - len(data))))
                            if len(data) > LIMIT:
                                raise RuntimeError("oversized PNG")
                        elif status == 0:
                            validate(data)
                            return bytes(data)
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            os.close(fd)
