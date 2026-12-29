# SPDX-License-Identifier: MIT
import binascii
from contextlib import redirect_stdout
import io
import struct
import unittest
from unittest.mock import patch
import zlib

import seat_welcome as visual
import welcome_observer as observer


class Welcome(unittest.TestCase):
    def test_session_selectors(self) -> None:
        rows = "User=1000\nSeat=seat0\nActive=yes\nRemote=no\nType=wayland"
        with patch.object(observer, "command", return_value=rows) as query:
            observer.verify_session("session")
            query.assert_called_once_with(
                "loginctl",
                "show-session",
                "session",
                "-p",
                "User",
                "-p",
                "Seat",
                "-p",
                "Active",
                "-p",
                "Remote",
                "-p",
                "Type",
            )
            for invalid in (
                "",
                rows.replace("Remote=no", "Remote=yes"),
                rows + "\nUser=1000",
            ):
                query.return_value = invalid
                with self.assertRaisesRegex(RuntimeError, "seat-"):
                    observer.verify_session("session")

    def setUp(self) -> None:
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.left = bytes(range(218)) * 384
        self.arrow = bytes(range(132)) * 55
        self.frame = self.left, self.arrow
        self.seq = visual.Sequence(self.left + self.arrow)
        self.seq.bind((":1", 42))

    def test_gate(self) -> None:
        for t in range(0, 91, 15):
            self.assertEqual(self.seq.sample([self.frame] * 3, t), t)
        self.assertEqual(self.seq.sample([self.frame] * 3, 121), 0)
        self.assertEqual(self.seq.sample([self.frame] * 2, 122), 0)
        self.assertEqual(self.seq.sample([self.frame] * 3, 123), 0)

    def test_stale_even_within_tolerance(self) -> None:
        old = self.left, bytes(x + 1 for x in self.arrow)
        self.seq.sample([old] * 3, 0)
        self.assertEqual(self.seq.sample([self.frame, self.frame, old], 20), 0)
        self.assertIn("earlier-composition True", self.output.getvalue())
        self.assertEqual(self.seq.sample([self.frame] * 3, 30), 0)

    def test_each_region(self) -> None:
        for frame in range(3):
            for region in range(2):
                for value, state in [
                    (None, "unreadable"),
                    (b"", "format"),
                    (bytes(len(self.frame[region])), "uniform"),
                    (bytes(v + 6 for v in self.frame[region]), "different"),
                ]:
                    frames = [list(self.frame) for _ in range(3)]
                    frames[frame][region] = value
                    self.assertEqual(visual.score(value, self.frame[region])[0], state)
                    self.seq.sample([self.frame] * 3, 0)
                    self.assertEqual(self.seq.sample(frames, 12), 0)

    def test_replacement(self) -> None:
        for window, changed in [
            ((":0", 42), False),
            ((":1", 43), False),
            ((":1", 42), True),
        ]:
            with self.assertRaisesRegex(RuntimeError, "surface-replaced"):
                self.seq.bind(window, changed)
        with (
            patch.object(
                observer,
                "unit",
                return_value={
                    "MainPID": "3",
                    "SubState": "running",
                    "Result": "success",
                    "NRestarts": "0",
                    "ActiveState": "active",
                    "InvocationID": "b" * 32,
                },
            ),
            patch.object(observer.Path, "samefile", return_value=True),
            patch.object(observer, "identity", return_value=(3, "10")),
        ):
            trial = observer.Trial()
            trial.main = ((3, "9"), "a" * 32)
            with self.assertRaisesRegex(RuntimeError, "invocation"):
                trial.live()

    def test_png(self) -> None:
        def chunk(name: bytes, data: bytes) -> bytes:
            return (
                struct.pack(">I", len(data))
                + name
                + data
                + struct.pack(">I", binascii.crc32(name + data))
            )

        rows = bytearray(800 * (1280 * 3 + 1))
        for (x, y, w, h), region in zip(visual.REGIONS, self.frame, strict=True):
            for r in range(h):
                start = (r + y) * (1280 * 3 + 1) + 2 + x * 3
                rows[start : start + w * 3 : 3] = region[r * w : (r + 1) * w]
        data = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1280, 800, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b"")
        )
        self.assertEqual(visual.png(data), self.frame)
        with self.assertRaisesRegex(RuntimeError, "png-header"):
            visual.png(b"bad")
