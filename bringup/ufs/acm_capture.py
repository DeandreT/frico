# SPDX-License-Identifier: MIT
"""Diskless guest only: root feed, live status, synthetic UFS export, status."""

import hashlib
import json
import os
from pathlib import Path
import select
import termios
import time
import tty

from acm.sender import configured, guest_mode
from client import services
from feed import feed
from receive import WINDOW, prepare, receive


def withhold_credit(fd: int) -> None:
    """Stop inside the first image and check the exact outstanding window."""
    original = termios.tcgetattr(fd)
    try:
        tty.setraw(fd, termios.TCSANOW)
        os.write(fd, b"FRICO_UFS_V2\n")
        left = WINDOW
        while left:
            part = os.read(fd, left)
            assert part
            left -= len(part)
        start = time.monotonic()
        assert select.select([fd], [], [], 22)[0]
        assert 13 < time.monotonic() - start < 22
        denial = bytearray()
        while len(denial) < 13:
            denial.extend(os.read(fd, 13 - len(denial)))
        assert denial == b"FRICO_UFS_NO\n"
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, original)


def inputs() -> tuple[Path, Path, bytearray, dict[str, dict[str, int | str]]]:
    capture = Path("/capture")
    capture.mkdir(mode=0o700)
    prepare(capture)
    source = Path("/synthetic")
    source.mkdir()
    geometry = bytearray()
    records = {}
    for i, role in enumerate(("boot", "recovery", "dtbo", "vbmeta"), 1):
        sectors = 4096 + i * 8
        geometry.extend(f"sda {i} {2048 + (i - 1) * 8192} {sectors} {role}\n".encode())
        pattern = bytes(range(i, 256)) + bytes(range(i))
        data = pattern * (sectors * 2)
        (source / role).write_bytes(data)
        records[role] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    return capture, source, geometry, records


def main() -> None:
    if guest_mode() != "ufs":
        raise RuntimeError("expected UFS guest")
    capture, source, geometry, records = inputs()
    _, monitor, _ = configured()
    os.close(monitor)
    with Path("/dev/ttyACM0").open("r+b", buffering=0) as port:
        fd = port.fileno()
        feed(fd, Path("/good.gz"), Path("/pin").read_text())
        assert "steam" in services(fd, 26)
        print("ACM pre-export services verified")
        images = capture / "images"
        saved = os.read
        for mode in ("inventory", "stall", "changed", "slow", "images"):
            Path("/case").write_text(mode)
            os.set_blocking(fd, mode != "changed")
            before = termios.tcgetattr(fd)
            start = time.monotonic()
            if mode == "stall":
                withhold_credit(fd)
                assert not images.exists() and "steam" in services(fd, 26)
                print("window exhausted, denied and status restored")
                continue
            consumed = 0

            def slow_read(f: int, n: int, /) -> bytes:
                nonlocal consumed
                data = saved(f, n)
                if f == fd:
                    if consumed < WINDOW * 3 // 2 <= consumed + len(data):
                        time.sleep(1)
                    consumed += len(data)
                return data

            if mode == "slow":
                os.read = slow_read  # ty: ignore[invalid-assignment]
            try:
                result = receive(fd, capture, paced=mode != "inventory")
            except ValueError as exc:
                # The status service writes FRICO_UFS_NO instead of the final
                # encrypted completion record when the inventory recheck fails.
                if mode != "changed" or str(exc) != "invalid record size":
                    raise
            else:
                assert mode != "changed"
                assert result == ("inventory-only" if mode == "inventory" else "images")
                assert (capture / result / "geometry.txt").read_bytes() == geometry
            finally:
                os.read = saved
            assert termios.tcgetattr(fd) == before
            assert os.get_blocking(fd) == (mode != "changed")
            assert images.exists() == (mode in ("slow", "images"))
            assert "steam" in services(fd, 26)
            print(mode, "status restored after", time.monotonic() - start)
            if images.exists():
                assert json.loads((images / "installed.json").read_bytes()) == records
                for role in records:
                    assert (images / f"{role}.img").read_bytes() == (
                        source / role
                    ).read_bytes()
                if mode == "slow":
                    assert consumed > 8 << 20
                    images.rename(capture / "slow")
        print("ACM export and status verified")


if __name__ == "__main__":
    main()
