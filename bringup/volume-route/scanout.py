# SPDX-License-Identifier: MIT
"""Held, import-only checks. No guest start, input submission or focus control."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
import secrets

import route
from route import require


def challenge() -> int:
    # Both frames contain eight white and eight black tiles.
    return sum(1 << i for i in secrets.SystemRandom().sample(range(16), 8))


def verify_keys(binding: route.Binding) -> None:
    for name, expected, ids, key in (
        (binding.up, "pm8941_resin", (0, 0, 0, 0), 115),
        (binding.down, "gpio-keys", (0x19, 1, 1, 0x100), 114),
    ):
        node = Path("/sys/devices/virtual/input") / name
        require(node.resolve(strict=True) == node)
        require((node / "name").read_text().strip() == expected)
        for field, value in zip(
            ("bustype", "vendor", "product", "version"), ids, strict=True
        ):
            require(int((node / "id" / field).read_text(), 16) == value)
        bits = (node / "capabilities/key").read_text().split()
        require([int(word, 16) for word in bits] == [1 << (key - 64), 0])
        events = list(node.glob("event*"))
        require(len(events) == 1)
        require((Path("/sys/class/input") / events[0].name).samefile(events[0]))


def listeners(unix: str, display: int, inodes: set[int]) -> None:
    path = f"/tmp/.X11-unix/X{display}"
    seen = set()
    for line in unix.splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[7] not in (path, "@" + path):
            continue
        if fields[3:6] != ["00010000", "0001", "01"]:
            continue
        require(int(fields[6]) in inodes and fields[7] not in seen)
        seen.add(fields[7])
    require(seen == {path, "@" + path})


def socket_ids(proc: Path) -> set[int]:
    sockets = set()
    for fd in (proc / "fd").iterdir():
        match = re.fullmatch(r"socket:\[(\d+)\]", str(fd.readlink()))
        if match:
            sockets.add(int(match[1]))
    return sockets


def servers(gamescope: int, pids: tuple[int, int]) -> tuple[int, ...]:
    require(len(set(pids)) == 2 and min(pids) > 1)
    # wlroots double-forks and retains both listeners for each server.
    owner = socket_ids(Path("/proc") / str(gamescope))
    starts = []
    for display, pid in enumerate(pids):
        proc = Path("/proc") / str(pid)
        require(
            proc.stat().st_uid == 1000 and (proc / "exe").samefile("/usr/bin/Xwayland")
        )
        fields = (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()
        starts.append(int(fields[19]))
        require(
            (proc / "cmdline").read_bytes().split(b"\0")[1] == f":{display}".encode()
        )
        listeners((proc / "net/unix").read_text(), display, owner & socket_ids(proc))
    return tuple(starts)


@dataclass(frozen=True)
class Sample:
    window: int
    frame: int
    kms: tuple[int, ...]

    @classmethod
    def parse(cls, draw: str, kms: str) -> "Sample":
        d = re.fullmatch(r"DRAW ([12]) ([1-9]\d*)", draw)
        if not d or not re.fullmatch(r"KMS(?: [1-9]\d*){5}", kms):
            raise ValueError("missing scanout evidence")
        return cls(int(d[2]), int(d[1]), tuple(map(int, kms.split()[1:])))


def pixels(ppm: bytes, mask: int) -> None:
    header = b"P6\n1024 768\n255\n"
    require(0 < mask < 65536 and mask.bit_count() == 8)
    require(ppm.startswith(header) and len(ppm) == len(header) + 1024 * 768 * 3)
    for row in range(4):
        line = b"".join(
            (b"\xff" if mask & (1 << (4 * row + col)) else b"\0") * (256 * 3)
            for col in range(4)
        )
        start = len(header) + row * 192 * len(line)
        require(ppm[start : start + 192 * len(line)] == line * 192)


def compare(
    window: int,
    mask: int,
    draw: Callable[[int], str],
    observe: Callable[[], str],
    screendump: Callable[[], bytes],
) -> None:
    """The supervisor supplies bounded, synchronized callbacks for one live guest."""
    first = None
    for index, pattern in enumerate((mask, mask ^ 0xFFFF), 1):
        ack = draw(pattern)
        before = Sample.parse(ack, observe())
        require(before.window == window and before.frame == index)
        image = screendump()
        require(Sample.parse(ack, observe()) == before)
        pixels(image, pattern)
        if first is None:
            first = before
        else:
            require(first.kms[:4] == before.kms[:4] and first.kms[4] != before.kms[4])
