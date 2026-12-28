# SPDX-License-Identifier: MIT
"""Dedicated one-shot exchange over a caller-owned, already raw descriptor."""

from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
import math
import os
from pathlib import Path
import select
import time

from preserve import receive_preservation

START = b"FRICO_PRESERVE_1\n"


def send(fd: int, data: bytes, end: float) -> None:
    while data:
        left = end - time.monotonic()
        if (
            left <= 0
            or not select.select([], [fd], [], left)[1]
            or time.monotonic() >= end
        ):
            raise TimeoutError("preservation control timeout")
        try:
            count = os.write(fd, data)
        except BlockingIOError:
            continue
        if not count:
            raise BrokenPipeError("closed preservation stream")
        data = data[count:]


def capture(
    root: Path,
    geometry: bytes,
    acquire: Callable[[], AbstractContextManager[int]],
    *,
    total: float,
    idle: float,
    greeting: float,
    receipt: float,
) -> tuple[str, bool]:
    """Return the verified manifest pin and whether the receipt was queued locally."""
    if not (0 < greeting < math.inf and 0 < receipt < math.inf):
        raise ValueError("invalid control intervals")
    end = time.monotonic() + total
    queued = False

    @contextmanager
    def stream() -> Generator[int, None, None]:
        nonlocal queued
        with acquire() as fd:
            os.set_blocking(fd, False)
            send(fd, START, min(end, time.monotonic() + greeting))
            yield fd
            # #816 exits normally only after authenticated completion. A
            # failed reverse write cannot invalidate the received image.
            try:
                send(fd, b".", min(end, time.monotonic() + receipt))
                queued = True
            except OSError:
                pass

    pin = receive_preservation(root, geometry, stream, total=total, idle=idle)
    return pin, queued
