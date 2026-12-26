# SPDX-License-Identifier: MIT
"""Serve one compressed filesystem to a selected Phoenix ACM endpoint."""

import argparse
import os
from pathlib import Path
import re
import select
import termios
import time
import tty


def send(fd: int, data: bytes) -> None:
    # A closed ttyGS can leave the host ACM device present but backpressured.
    view = memoryview(data)
    while view:
        deadline = time.monotonic() + 30
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [fd], [], left)[1]:
                raise TimeoutError("Phoenix stopped accepting root bytes")
            try:
                written = os.write(fd, view)
                break
            except BlockingIOError:
                continue
        if not written:
            raise OSError("short USB write")
        view = view[written:]


def receive(fd: int, expected: bytes, timeout: float) -> None:
    response = bytearray()
    while len(response) < len(expected):
        if not select.select([fd], [], [], timeout)[0]:
            raise TimeoutError("no Phoenix root response")
        part = os.read(fd, len(expected) - len(response))
        if not part or not expected.startswith(response + part):
            raise ValueError("wrong receiver or filesystem")
        response.extend(part)


def feed(fd: int, stream: Path, pin: str) -> None:
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("expected root SHA-256")
    original = termios.tcgetattr(fd)
    blocking = os.get_blocking(fd)
    try:
        tty.setraw(fd)
        os.set_blocking(fd, False)
        send(fd, b"?")
        receive(fd, f"FRICO_ROOT_V1 {pin}\n".encode(), 10)
        with stream.open("rb") as source:
            while data := source.read(256 * 1024):
                send(fd, data)
        # The receiver confirms consumption. A local drain can stall indefinitely.
        receive(fd, b"FRICO_ROOT_VERIFIED\n", 120)
    finally:
        os.set_blocking(fd, blocking)
        termios.tcsetattr(fd, termios.TCSANOW, original)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("acm", type=Path)
    p.add_argument("stream", type=Path)
    p.add_argument("root_sha256", type=Path)
    a = p.parse_args()
    with a.acm.open("r+b", buffering=0) as device:
        feed(device.fileno(), a.stream, a.root_sha256.read_text("ascii").strip())
    print("Root bytes verified in RAM; OS startup is separate.")
