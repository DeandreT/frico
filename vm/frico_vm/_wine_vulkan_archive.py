# SPDX-License-Identifier: MIT
"""Check ordered stock and derivative records and independently decode a single gzip/newc stream."""

from collections.abc import Iterator
import json
import stat
from typing import IO
import zlib

from .guest_fex_vulkan import HOST
from .guest_gamescope import require, safe_member, sha256

Row = tuple[str, int, int, str]
TRAILER = "TRAILER!!!"
INIT = (5269568, "6302c913c62e89bad33e02b4d694eb6f9c156d1535b76864a37ca33b5d888ad5")
PE = (31744, "1bdb1b6fbcab5c42d04bab543d3a5ce4bdfd314152cb3c112d48ac3abb91d56b")
STOCK = (1055360, "92c2d8f1e7ba878e48fc7c5122cdf54c60896039a58ac97d353eaf64273a3aa3")
HOST_PIN = (1055424, "573cb146a12cd83f5c9d05848aeda5034e85d6cf218914b39a41a73fd6ba68af")
GUEST = "342b72fbba4761e45f11429c891c37983190ce48a19d8c64a50e3b30150289ee"
FLAT = "45a9af6911a338b140c7a94be44f712e7e284eee19c4709469906429c58870f0"
NEWC = 668968504


def row(name: str, mode: int, data: bytes) -> Row:
    return (name, mode, len(data), sha256(data))


def commitment(rows: list[Row], colors: bytes, *, corrected: bool) -> str:
    """Bind every member. Normalize only after independently checking both variable fields."""
    require(len(rows) == 1846 and rows[-1] == row(TRAILER, 0, b""), "member_count")
    require(len(colors) == 8 and colors[:4] != colors[4:], "challenge")
    index = {n: (m, size, h) for n, m, size, h in rows}
    require(len(index) == len(rows), "duplicate")
    require(
        index.get("init") == (0o100755, *INIT)
        and index.get("probe.exe") == (0o100755, *PE),
        "executables",
    )
    require(
        index.get("challenge") == (0o100400, 8, sha256(colors)), "challenge_identity"
    )
    require(
        index.get(HOST) == (0o100755, *(HOST_PIN if corrected else STOCK)),
        "host_identity",
    )
    guest = index["rootfs/usr/lib/libvulkan.so.1"]
    require(guest[0] == 0o100755 and guest[2] == GUEST, "guest_identity")
    require(
        [n for n in index if n.split("/")[-1] == "libvulkan-host.so"] == [HOST],
        "host_path",
    )
    require(
        [n for n, m, _, _ in rows if stat.S_ISLNK(m)] == ["lib"]
        and index["lib"] == (0o120777, 7, sha256(b"usr/lib")),
        "runtime_link",
    )
    normalized = [
        (n, m, *STOCK)
        if n == HOST
        else (n, m, 8, "fresh")
        if n == "challenge"
        else (n, m, z, h)
        for n, m, z, h in rows
    ]
    result = sha256(json.dumps(normalized, separators=(",", ":")).encode())
    require(result == FLAT, "ordered_inventory")
    return result


def select(rows: list[Row], colors: bytes, host: bytes) -> list[Row]:
    commitment(rows, colors, corrected=False)
    projected = [row(n, m, host) if n == HOST else (n, m, z, h) for n, m, z, h in rows]
    commitment(projected, colors, corrected=True)
    return projected


def inflate(stream: IO[bytes]) -> Iterator[bytes]:
    """One gzip member, including CRC and ISIZE; reject even empty extra streams."""
    dec = zlib.decompressobj(31)
    total = 0
    while not dec.eof:
        chunk = dec.unconsumed_tail or stream.read(65536)
        require(chunk, "archive_verification")
        data = dec.decompress(chunk, 1 << 20)
        total += len(data)
        require(total <= NEWC, "newc_limit")
        if data:
            yield data
    require(not dec.unused_data and (not stream.read(1)), "archive_verification")


def readback(
    stream: IO[bytes], expected: list[Row]
) -> Iterator[tuple[str, int, bytes]]:
    chunks = inflate(stream)
    buf = bytearray()

    def read(n: int) -> bytes:
        require(0 <= n <= 256 << 20, "archive_verification")
        while len(buf) < n:
            part = next(chunks, b"")
            require(part, "archive_verification")
            buf.extend(part)
        data = bytes(buf[:n])
        del buf[:n]
        return data

    require(
        0 < len(expected) <= 16384 and expected[-1] == row(TRAILER, 0, b""),
        "archive_verification",
    )
    seen: set[str] = set()
    for i, (name, mode, size, h) in enumerate(expected, 1):
        header = read(110)
        require(
            header.startswith(b"070701")
            and all(c in b"0123456789abcdef" for c in header[6:]),
            "archive_verification",
        )
        fields = [int(header[j : j + 8], 16) for j in range(6, 110, 8)]
        path = name.encode() + b"\x00"
        require(
            name not in seen and safe_member(name) and (len(path) <= 4097),
            "archive_verification",
        )
        require(name != TRAILER or i == len(expected), "archive_verification")
        seen.add(name)
        require(
            fields
            == [
                i,
                mode,
                0,
                0,
                2 if stat.S_ISDIR(mode) else 1,
                0,
                size,
                0,
                0,
                0,
                0,
                len(path),
                0,
            ],
            "archive_verification",
        )
        require(read(len(path)) == path, "archive_verification")
        pad = (-110 - len(path)) % 4
        require(read(pad) == bytes(pad), "archive_verification")
        data = read(size)
        require(
            sha256(data) == h and read(-size % 4) == bytes(-size % 4),
            "archive_verification",
        )
        yield (name, mode, data)
    require(not buf and next(chunks, None) is None, "archive_verification")
