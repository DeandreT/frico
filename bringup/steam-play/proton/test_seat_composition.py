# SPDX-License-Identifier: MIT
"""Generated phase exchange, native typed peer and in-memory decoder only."""

from collections.abc import Callable
from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from seat_pixels import expected, score
import seat_swap as swap
from test_seat_pixels import png
from test_seat_receipts import receipt


class Transfer(unittest.TestCase):
    def setUp(self) -> None:
        self.log = self.enterContext(redirect_stderr(io.StringIO()))
        self.enterContext(patch.dict(os.environ, XDG_RUNTIME_DIR="/generated"))
        self.helper = self.enterContext(patch.object(swap, "load_capture")).return_value
        self.info: dict[str, object] = {
            "request": 1,
            "first": None,
            "completion": 2,
            "exit": 3,
            "cleanup": 4,
            "outcome": "ok",
            "returncode": 0,
            "forced": False,
            "bytes": 123,
        }

    def test_budget_and_failure(self) -> None:
        def failed(
            runtime: Path, timeout: float, report: Callable[[dict[str, object]], None]
        ) -> None:
            self.assertEqual(runtime, Path("/generated"))
            self.assertEqual(timeout, 7)
            report(self.info)
            raise TimeoutError("late")

        observer = swap.Composition()
        self.helper.capture.side_effect = failed
        self.info.update(outcome="timeout")
        with patch.object(swap.time, "monotonic", return_value=100):
            with self.assertRaises(TimeoutError):
                observer.capture(107)
            self.assertFalse(observer.pending)  # matched, but the failure still stands
            with self.assertRaises(TimeoutError):
                observer.capture(100)
        self.helper.capture.assert_called_once()
        self.assertIn("first None completion 2 exit 3 cleanup 4", self.log.getvalue())

    def test_unresolved_across_phases(self) -> None:
        def expired(
            runtime: Path, timeout: float, report: Callable[[dict[str, object]], None]
        ) -> None:
            self.assertEqual(timeout, 30)
            report(
                dict(
                    self.info,
                    outcome="timeout",
                    completion=None,
                    forced=True,
                    returncode=-9,
                )
            )
            raise TimeoutError("private path")

        self.helper.capture.side_effect = expired
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        run = swap.begin_exchange(home)
        for i, (ready, _) in enumerate(swap.STAGES):
            (home / (ready + ".present")).write_bytes(receipt(run, i + 1))
            (home / (ready + ".xid")).write_bytes(b"42")
            (home / ready).touch()

        def drawable(mode: str, timeout: float) -> bytes:
            return b"42 1\n" + expected(int((home / "seen").exists()))

        with (
            patch.object(swap, "DRIVE", home),
            patch.object(swap, "HOME", home),
            patch.object(swap, "sample", side_effect=drawable) as samples,
            patch.object(swap.time, "sleep"),
            self.assertRaises(SystemExit),
        ):
            swap.seat()
        self.helper.capture.assert_called_once()
        self.assertEqual(samples.call_count, 12)
        for _, ack in swap.STAGES:
            self.assertTrue((home / ack).exists())
        text = self.log.getvalue()
        self.assertEqual(text.count("seat PRESENT"), 2)
        self.assertNotIn("private path", text)
        self.assertNotIn("SEAT-PIXELS-PASS", text)


@unittest.skipUnless(
    os.getenv("SEAT_CAPTURE_CLIENT"), "supply the reviewed typed client"
)
class Typed(unittest.TestCase):
    def test_native_peer(self) -> None:
        import seat_capture
        import test_seat_capture as shared

        peer = shared.Wire()
        self.addCleanup(peer.doCleanups)
        peer.setUp()
        with patch.object(swap, "CAPTURE_MODULE", Path(seat_capture.__file__)):
            helper = swap.load_capture()
        self.assertEqual(helper.CLIENT, ("/usr/libexec/seat-capture",))
        self.enterContext(
            patch.object(
                helper, "CLIENT", shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
            )
        )
        self.enterContext(patch.object(swap, "load_capture", return_value=helper))
        self.enterContext(
            patch.dict(
                os.environ,
                XDG_RUNTIME_DIR=str(peer.runtime),
                GAMESCOPE_WAYLAND_DISPLAY=peer.server.getsockname(),
            )
        )
        log = self.enterContext(redirect_stderr(io.StringIO()))
        check_output = subprocess.check_output

        def decoder(args: list[str], *, input: bytes, timeout: float) -> bytes:
            self.assertEqual(args, [sys.executable, "seat_pixels.py", "full"])
            return check_output(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "from seat_pixels import worker; worker('full')",
                ],
                cwd=Path(__file__).parent,
                input=input,
                timeout=timeout,
            )

        self.enterContext(patch.object(swap.sp, "check_output", decoder))
        observer = swap.Composition()

        def take(case: str, left: int, seconds: float = 5) -> bytes:
            with patch.object(shared, "PNG", bytes(png(left))):
                worker = peer.pool.submit(peer.serve, case)
                try:
                    return observer.capture(time.monotonic() + seconds)
                finally:
                    worker.result(timeout=6)
                    self.assertEqual(list(peer.runtime.iterdir()), [])

        a = take("ok", 100)
        self.assertEqual(score(a, 0, None), (True, -1))
        with self.assertRaises(RuntimeError):
            take("partial", 500)
        self.assertEqual(score(take("ok", 500), 1, a), (True, 120000))
        with self.assertRaises(TimeoutError):
            take("wrong", 500, 1)
        with self.assertRaisesRegex(RuntimeError, "unresolved"):
            observer.capture(time.monotonic() + 5)
        self.assertEqual(len(peer.paths), 4)
        text = log.getvalue()
        self.assertEqual(text.count("typed-transfer ok"), 2)
        self.assertIn("typed-transfer failed", text)
        self.assertIn("completion None", text)
        self.assertIn("forced True", text)
        self.assertNotIn("frame.png", text)
