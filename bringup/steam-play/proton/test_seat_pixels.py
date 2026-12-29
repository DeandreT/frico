# SPDX-License-Identifier: MIT
"""Synthetic source and PNG controls. Never connects to a display."""

import os
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from seat_identity import snapshot
from seat_pixels import decode, expected, score


def chunk(kind: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + kind
        + data
        + struct.pack(">I", zlib.crc32(kind + data))
    )


def png(left: int, width: int = 800) -> bytearray:
    rows = []
    for y in range(600):
        row = bytearray(b"\xff\0\0" * width)
        if 150 <= y < 450:
            row[left * 3 : (left + 200) * 3] = b"\0\xff\xff" * 200
        rows.append(b"\0" + row)
    return bytearray(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, 600, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"".join(rows)))
        + chunk(b"IEND", b"")
    )


class SeatPixels(unittest.TestCase):
    def test_service_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            client, compositor = proc / "steam", proc / "gamescope"
            for pid, name in enumerate(
                (
                    "gamescope",
                    "steam",
                    "steam",
                    "steamwebhelper",
                    "Xwayland",
                    "Xwayland",
                ),
                10,
            ):
                path = proc / str(pid)
                path.mkdir()
                (proc / name).touch()
                (path / "exe").symlink_to(proc / name)
                (path / "comm").write_text("renamed" if name == "Xwayland" else name)
                (path / "cmdline").write_bytes(b"steamwebhelper\0-steampid=11\0")
                (path / "stat").write_text(
                    f"{pid} ({name} main) S " + "0 " * 18 + "123"
                )
            self.assertEqual(
                snapshot(10, 11, proc, client, compositor, os.getuid()),
                "gamescope=10:123 steam=11:123 Xwayland=[14, 15]",
            )
            with self.assertRaisesRegex(ValueError, "steam: unexpected"):
                snapshot(10, 13, proc, client, compositor, os.getuid())
            (proc / "13/exe").unlink()
            with self.assertRaisesRegex(ValueError, "helper missing"):
                snapshot(10, 11, proc, client, compositor, os.getuid())
            (proc / "14/exe").unlink()
            with self.assertRaisesRegex(
                ValueError, "gamescope: .*steam: .*Xwayland count=1.*helper missing"
            ):
                snapshot(0, 0, proc, client, compositor, os.getuid())

    def test_exact_transition(self) -> None:
        a, b = decode(png(100)), decode(png(500))
        self.assertEqual(score(a, 0, None), (True, -1))
        self.assertEqual(score(b, 1, a), (True, 120000))
        self.assertEqual(score(a, 1, a), (False, 0))
        self.assertFalse(score(decode(png(499)), 1, a)[0])
        self.assertFalse(score(b, 1, None)[0])
        self.assertFalse(score(b"\0" + b[1:], 1, a)[0])

    def test_bad_capture(self) -> None:
        damaged = png(100)
        damaged[-15] ^= 1
        for data in (damaged, png(100)[:-1], png(100, 801)):
            with self.assertRaises(ValueError):
                decode(data)
        with self.assertRaises(ValueError):
            score(expected(0)[:-1], 0, None)
