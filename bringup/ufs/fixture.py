# SPDX-License-Identifier: MIT
"""Offline peer for the Rust producer fixture."""

import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import termios
import threading

from cryptography.exceptions import InvalidTag  # ty: ignore[import-not-found]
from receive import LIMITS, MAGIC, prepare, receive


def transfer(base: Path, data: bytes) -> str:
    host, peer = socket.socketpair()

    def serve() -> None:
        with peer:
            assert peer.recv(len(MAGIC)) == MAGIC
            peer.sendall(data)

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        with host:
            return receive(host.fileno(), base, timeout=15)
    finally:
        thread.join()


def serial_transfer(base: Path, data: bytes) -> None:
    peer, host = os.openpty()
    original = termios.tcgetattr(host)

    def serve() -> None:
        assert os.read(peer, len(MAGIC)) == MAGIC
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(peer, remaining) :]

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        assert receive(host, base, timeout=15) == "images"
        assert termios.tcgetattr(host) == original and os.get_blocking(host)
    finally:
        os.close(host)
        thread.join()
        os.close(peer)


def verify(base: Path) -> None:
    assert transfer(base, (base / "missing").read_bytes()) == "inventory-only"
    data = (base / "stream").read_bytes()
    assert b"recovery" not in data and b"Q" * 128 not in data
    before = set(base.iterdir())
    for broken in (
        (base / "short").read_bytes(),
        data[:-1],
        data[:-1] + bytes([data[-1] ^ 1]),
    ):
        try:
            transfer(base, broken)
        except (EOFError, InvalidTag):
            pass
        else:
            raise AssertionError("accepted incomplete or modified stream")
        assert set(base.iterdir()) == before
    serial_transfer(base, data)
    dest = base / "images"
    assert "persist" not in (dest / "geometry.txt").read_text()
    results = json.loads((dest / "installed.json").read_text())
    assert set(results) == set(LIMITS)
    for role in LIMITS:
        image = (dest / f"{role}.img").read_bytes()
        assert image == b"Q" * (2051 * 512)
        assert results[role]["sha256"] == hashlib.sha256(image).hexdigest()


if __name__ == "__main__":
    root = Path(sys.argv[2])
    if sys.argv[1] == "prepare":
        root.chmod(0o700)
        prepare(root)
    else:
        verify(root)
