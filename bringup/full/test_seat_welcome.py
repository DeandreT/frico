# SPDX-License-Identifier: MIT
import binascii
from contextlib import redirect_stdout
import io
import os
import shlex
import struct
import unittest
from unittest.mock import patch
import zlib

import seat_welcome as visual
import welcome_observer as observer


class Welcome(unittest.TestCase):
    def test_type_is_independent(self) -> None:
        rows = "User=1000\nSeat=seat0\nName=steamos\nActive=yes\nRemote=no\n"
        for kind in ("wayland", "x11", "unspecified", ""):
            with patch.object(
                observer,
                "login",
                side_effect=["1", rows + ("Type=" + kind if kind else ""), "1"],
            ):
                self.assertEqual(observer.owner("1"), "1")
                self.assertIn(
                    f"session-type {kind or 'missing'} wayland-expectation {kind == 'wayland'}",
                    self.output.getvalue(),
                )
        with (
            patch.object(observer, "login", side_effect=["1", rows, "2"]),
            self.assertRaisesRegex(RuntimeError, "generation changed"),
        ):
            observer.owner("1")

    def test_output(self) -> None:
        args = [
            "--backend",
            "headless",
            "--xwayland-count",
            "2",
            "--nested-width",
            "1280",
            "--nested-height",
            "800",
            "--output-width",
            "1280",
            "--output-height",
            "800",
        ]
        observer.output(args)
        for invalid in (args[:-1], args + args, args[:-1] + ["720"]):
            with self.assertRaisesRegex(RuntimeError, "graphics-"):
                observer.output(invalid)
        with patch.object(
            observer,
            "command",
            return_value="  dimensions:    1280x800 pixels (325x203 millimeters)",
        ) as q:
            observer.screens()
            self.assertEqual(q.call_count, 2)
            q.return_value = "dimensions: 1280x720 pixels"
            with self.assertRaisesRegex(RuntimeError, "screen-"):
                observer.screens()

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
                    frames: list[list[bytes | None]] = [
                        list(self.frame) for _ in range(3)
                    ]
                    frames[frame][region] = value
                    self.assertEqual(visual.score(value, self.frame[region])[0], state)
                    self.seq.sample([self.frame] * 3, 0)
                    self.assertEqual(self.seq.sample([tuple(f) for f in frames], 12), 0)

    def test_replacement(self) -> None:
        for n, window in enumerate([(":0", 42), (":0", 43)], 2):
            self.seq.sample([self.frame] * 3, 0)
            self.seq.bind(window)
            self.assertEqual(self.seq.generation, n)
            self.assertEqual(self.seq.sample([self.frame] * 3, 20), 0)
            self.seq.bind(window)
            self.assertEqual(self.seq.sample([self.frame] * 3, 40), 20)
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

    def generated_png(self) -> bytes:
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
        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1280, 800, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b"")
        )

    def test_png(self) -> None:
        self.assertEqual(visual.png(self.generated_png()), self.frame)
        with self.assertRaisesRegex(RuntimeError, "png-header"):
            visual.png(b"bad")

    @unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply shared typed client")
    def test_typed_welcome(self) -> None:
        import seat_capture
        import seat_settled
        import test_seat_capture as shared

        peer = shared.Wire()
        self.addCleanup(peer.doCleanups)
        peer.setUp()
        with (
            patch.object(visual, "RUNTIME", peer.runtime),
            patch.object(visual, "pending", False),
            patch.object(shared, "PNG", self.generated_png()),
            patch.object(
                seat_capture, "CLIENT", shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
            ),
            redirect_stdout(io.StringIO()) as output,
        ):
            for caller in (
                lambda: visual.png(visual.request()),
                seat_settled.composition,
            ):
                worker = peer.pool.submit(peer.serve, "ok")
                self.assertEqual(caller(), self.frame)
                worker.result(timeout=6)
                self.assertEqual(list(peer.runtime.iterdir()), [])
            self.assertEqual(output.getvalue().count("typed-transfer ok"), 2)
            self.assertNotIn("frame.png", output.getvalue())
            self.assertNotIn("completion None", output.getvalue())
