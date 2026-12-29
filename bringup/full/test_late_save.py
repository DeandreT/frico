# SPDX-License-Identifier: MIT
"""One generated control connection and one anonymous output per trial."""

from contextlib import redirect_stdout
import ctypes
from errno import ELOOP
import io
import json
import os
from pathlib import Path
import select
import shlex
import signal
import socket
import subprocess
import sys
from threading import Event
import time
from typing import Any, Unpack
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

        def receive(path: Path, info: dict[str, Any]) -> None:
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
            runtime: Path,
            *,
            timeout: float,
            report: object,
            **kwargs: "Unpack[visual.CaptureOptions]",
        ) -> bytes:
            self.assertEqual(timeout, 22)
            assert callable(report)

            def freeze(info: dict[str, Any]) -> None:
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

    def finish(self) -> dict[str, Any]:
        self.late.stop()
        self.worker.result(timeout=4)
        assert self.late.thread is not None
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

    def test_worker_death(self) -> None:
        # Reap the generated orphan here instead of relying on the host's PID 1.
        libc = ctypes.CDLL(None)
        prior = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(prior), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        self.addCleanup(libc.prctl, 36, prior.value, 0, 0, 0)
        reader, writer = socket.socketpair(type=socket.SOCK_DGRAM)
        with reader, writer:
            trial = evidence.Journal(reader, late=True)
            outer = self.peer.runtime
            (setting,) = trial.prepare(outer, os.getuid())
            self.addCleanup(trial.retire)
            self.peer.runtime = Path(setting.split("=", 1)[1])
            peer = self.peer.pool.submit(self.peer.serve, "no-write")
            program = """
import os, shlex, signal, sys
from pathlib import Path
import seat_capture as client, seat_welcome as visual, seat_progress as evidence
client.CLIENT = shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
visual.RUNTIME = Path(sys.argv[1])
visual.progress = evidence.record
visual.late = client.Late(evidence.record)
original = client.capture
def short(runtime, *, timeout, **kwargs):
    assert timeout == 22
    return original(runtime, 0.6, **kwargs)
client.capture = short
try:
    visual.request()
except TimeoutError:
    assert visual.pending
    os.kill(os.getpid(), signal.SIGALRM)
"""
            worker = subprocess.run(
                [sys.executable, "-Bu", "-c", program, self.peer.runtime],
                cwd=Path(__file__).parent,
                env=dict(os.environ, SEAT_PROGRESS_FD=str(writer.fileno())),
                pass_fds=(writer.fileno(),),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(worker.returncode, -signal.SIGALRM)
            self.assertIn("typed-transfer timeout", worker.stdout)
            for line in worker.stdout.splitlines():
                trial.expect(line)
            trial.interrupted = True
            (path,) = self.peer.paths
            pid = int(path.readlink().parts[2])
            pin = os.pidfd_open(pid)
            try:
                self.assertTrue(select.select([pin], [], [], 2)[0])
                self.assertEqual(
                    os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), -signal.SIGKILL
                )
            finally:
                os.close(pin)
            peer.result(timeout=4)
            trial.finish()
            self.assertEqual(list(outer.iterdir()), [])
            text = self.output.getvalue()
            self.assertIn("progress-directory removed", text)
            self.assertIn("progress-coverage incomplete deferred-cleanup", text)
            self.assertNotIn(str(outer), text)

    def test_retired_after_directory_pin(self) -> None:
        reader, writer = socket.socketpair(type=socket.SOCK_DGRAM)
        with reader, writer:
            trial = evidence.Journal(reader, late=True)
            (setting,) = trial.prepare(self.peer.runtime, os.getuid())
            self.addCleanup(trial.retire)
            parent = Path(setting.split("=", 1)[1])
            retired = parent / "tmp12345678" / "retired"
            retired.mkdir(parents=True)
            (retired / "frame.png").symlink_to("absent")
            trial.finish()
            self.assertFalse(parent.exists())
            self.assertIn("progress-directory removed", self.output.getvalue())
            self.assertIn("progress-coverage incomplete", self.output.getvalue())

    def test_failed_cleanup(self) -> None:
        self.timeout("no-write")
        with patch.object(Path, "rename", side_effect=OSError("private")):
            self.late.stop()
        self.worker.result(timeout=4)
        self.assertTrue(self.late.incomplete)
        self.assertEqual(list(self.peer.runtime.iterdir()), [])
        self.assertEqual(self.frozen[0]["outcome"], "timeout")
        self.assertTrue(visual.pending)
        with self.assertRaises(ChildProcessError):
            os.waitpid(self.pid, os.WNOHANG)
        self.assert_missing()

    def test_failed_delivery(self) -> None:
        self.late.progress = evidence.record
        with patch.dict(os.environ, SEAT_PROGRESS_FD="-1"):
            self.timeout("no-write")
            self.late.stop()
        self.worker.result(timeout=4)
        self.assertTrue(self.late.incomplete)
        self.assertTrue(visual.pending)
        self.assertEqual(list(self.peer.runtime.iterdir()), [])
        self.assert_missing()

    def test_failed_observation(self) -> None:
        with patch.object(client, "select") as selector:
            selector.select.side_effect = OSError("private")
            # The reader may retire before the timed-out caller resumes.
            self.worker = self.peer.pool.submit(self.peer.serve, "no-write")
            with self.assertRaises(TimeoutError):
                client.capture(
                    self.peer.runtime,
                    0.6,
                    report=self.frozen.append,
                    progress=self.late.progress,
                    late=self.late,
                )
            self.late.stop()
        self.worker.result(timeout=4)
        self.assertTrue(self.late.incomplete)
        self.assertEqual(self.frozen[0]["outcome"], "timeout")
        self.assertEqual(list(self.peer.runtime.iterdir()), [])
        self.assertFalse(self.records)

    def assert_missing(self) -> None:
        reader, writer = socket.socketpair(type=socket.SOCK_DGRAM)
        with reader, writer:
            journal = evidence.Journal(reader, late=True)
            for row in self.output.getvalue().splitlines():
                journal.expect(row)
            journal.finish()
        self.assertIn("typed-transfer timeout", self.output.getvalue())
        self.assertIn(
            "progress-coverage incomplete deferred-cleanup", self.output.getvalue()
        )
        self.assertNotIn("private", self.output.getvalue())

    def test_oversized(self) -> None:
        info = dict.fromkeys(evidence.FIELDS)
        with self.assertRaises(OSError):
            evidence.record(Path("x" * 512), info)
        reader, writer = socket.socketpair(type=socket.SOCK_DGRAM)
        with reader, writer:
            writer.send(b"x" * 513)
            journal = evidence.Journal(reader, late=True)
            journal.expect("VIS 1 progress-coverage lost")
            journal.finish()
        self.assertIn("progress-coverage incomplete malformed", self.output.getvalue())
        self.assertNotIn("xxx", self.output.getvalue())
