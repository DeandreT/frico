# SPDX-License-Identifier: MIT
"""One generated control connection and one anonymous output per trial."""

from contextlib import redirect_stdout
from errno import ELOOP
import io
import json
import os
from pathlib import Path
import shlex
import signal
import socket
from threading import Event
import time
import unittest
from unittest.mock import patch

import seat_capture as client
import seat_progress as evidence
import seat_settled as settled
import seat_welcome as visual
import test_seat_capture as wire


@unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply native client")
class LateSave(unittest.TestCase):
    def setUp(self) -> None:
        self.peer = wire.Wire()
        self.addCleanup(self.peer.doCleanups)
        self.peer.setUp()
        self.enterContext(
            patch.object(
                client, "CLIENT", shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
            )
        )
        self.enterContext(patch.object(visual, "RUNTIME", self.peer.runtime))
        self.enterContext(patch.object(visual, "pending", False))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.done = Event()
        self.records = []
        self.frozen = []

        def receive(path: Path, info: dict) -> None:
            self.records.append((path, info))
            self.done.set()

        self.late = client.Late(receive)
        self.enterContext(patch.object(visual, "progress", receive))
        self.enterContext(patch.object(visual, "late", self.late))
        self.addCleanup(self.late.stop)

    def timeout(self, case: str) -> Path:
        self.worker = self.peer.pool.submit(self.peer.serve, case)
        capture = client.capture

        def call(
            runtime: Path, *, timeout: float, report: object, **kwargs: object
        ) -> bytes:
            self.assertEqual(timeout, 22)
            assert callable(report)

            def freeze(info: dict) -> None:
                self.frozen.append(info)
                report(info)

            return capture(
                runtime, timeout if case == "backstop" else 0.6, report=freeze, **kwargs
            )

        with (
            patch.object(client, "capture", side_effect=call),
            patch.object(visual, "png", side_effect=AssertionError),
            self.assertRaises(TimeoutError),
        ):
            settled.composition()
        (receipt,) = self.frozen
        self.assertEqual(receipt["outcome"], "timeout")
        self.assertTrue(receipt["deferred"] and visual.pending)
        self.assertIsNone(receipt["completion"])
        self.assertIsNone(receipt["cleanup"])
        (path,) = self.peer.paths
        self.assertTrue(path.is_symlink())
        self.pid = int(path.readlink().parts[2])
        self.assertEqual(path.stat().st_size, 0)
        return path

    def finish(self) -> dict:
        self.late.stop()
        self.worker.result(timeout=4)
        self.assertFalse(self.late.thread.is_alive())
        self.assertEqual(list(self.peer.runtime.iterdir()), [])
        with self.assertRaises(ChildProcessError):
            os.waitpid(self.pid, os.WNOHANG)
        with self.assertRaisesRegex(RuntimeError, "composition-unresolved"):
            visual.request()
        self.assertEqual(self.frozen[0]["outcome"], "timeout")
        self.assertEqual(self.frozen[0]["bytes"], 0)
        self.assertIsNone(self.frozen[0]["completion"])
        self.assertNotIn("frame.png", self.output.getvalue())
        ((path, info),) = self.records
        self.assertEqual(path, self.peer.paths[0])
        times = [
            info[k]
            for k in (
                "submitted",
                "synced",
                "sampled",
                "cutoff",
                "retiring",
                "retired",
                "exit",
                "size_at",
                "cleanup",
            )
        ]
        self.assertEqual(times, sorted(times))
        return info

    def test_after_cutoff(self) -> None:
        path = self.timeout("callback")
        path.write_bytes(wire.PNG)
        self.peer.synced.set()
        self.assertTrue(self.done.wait(3))
        info = self.finish()
        self.assertGreater(info["completion"], info["cutoff"])
        self.assertEqual(info["bytes"], len(wire.PNG))
        self.assertIsNone(info["teardown"])

    def test_live_open_failure(self) -> None:
        path = self.timeout("no-write")
        # Deliberately refuse the symlink in this generated writer only.
        with self.assertRaises(OSError) as failed:
            os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        self.assertEqual(failed.exception.errno, ELOOP)
        self.assertEqual(path.stat().st_size, 0)
        received = time.monotonic_ns() // 1000
        info = self.finish()
        self.assertIsNone(info["completion"])
        self.assertEqual(info["bytes"], 0)
        self.assertEqual(info["returncode"], -signal.SIGKILL)
        self.assertLessEqual(info["teardown"], info["retiring"])
        fake = Path("/run/user/1000/tmpabcdefgh/live/frame.png")
        reader, writer = socket.socketpair(type=socket.SOCK_DGRAM)
        with (
            reader,
            writer,
            patch.dict(os.environ, SEAT_PROGRESS_FD=str(writer.fileno())),
        ):
            evidence.record(fake, info)
            records = evidence.receipts(reader)
        self.assertEqual(records[0][1]["bytes"], 0)
        rows = [
            json.dumps(
                {
                    "MESSAGE": f"Failed to save screenshot to {fake}",
                    "__MONOTONIC_TIMESTAMP": str(us),
                }
            )
            for us in (received, int(info["retired"] * 1e6) + 2)
        ]
        evidence.classify("\n".join(rows).encode(), records, info["cleanup"] + 1)
        text = self.output.getvalue()
        self.assertIn("save-failed after-cutoff-before-retirement", text)
        self.assertIn("save-failed after request", text)
        self.assertNotIn(str(fake), text)

    def test_held_and_retired(self) -> None:
        path = self.timeout("no-write")
        with path.open("wb", buffering=0) as writer:
            writer.write(b"partial")
            info = self.finish()
            self.assertEqual(info["bytes"], 7)
            self.assertEqual(writer.write(wire.PNG), len(wire.PNG))
            with self.assertRaises(FileNotFoundError):
                path.write_bytes(wire.PNG)
        self.assertEqual(list(self.peer.runtime.iterdir()), [])

    def test_backstop(self) -> None:
        self.timeout("backstop")
        self.assertTrue(self.done.wait(25))
        info = self.finish()
        self.assertIsNone(info["completion"])
        self.assertIsNone(info["teardown"])
        self.assertEqual(info["returncode"], -signal.SIGALRM)
        self.assertAlmostEqual(info["cutoff"] - info["request"], 22, delta=1)
        self.assertGreater(info["exit"] - info["synced"], 37)

    def test_stop_race(self) -> None:
        path = self.timeout("stop-race")
        path.write_bytes(wire.PNG)
        self.peer.synced.set()
        info = self.finish()
        self.assertEqual(info["bytes"], len(wire.PNG))
        self.assertTrue(info["completion"] is not None or info["teardown"] is not None)
        self.assertEqual(len(self.records), 1)

    def test_ordinary_success(self) -> None:
        worker = self.peer.pool.submit(self.peer.serve, "ok")
        self.assertEqual(visual.request(), wire.PNG)
        worker.result(timeout=4)
        self.assertFalse(visual.pending)
        self.assertIsNone(self.late.thread)
        self.assertNotIn("cutoff", self.records[0][1])
        self.assertEqual(list(self.peer.runtime.iterdir()), [])
