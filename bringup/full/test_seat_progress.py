# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import select
import shlex
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

import seat_capture as client
import seat_progress as evidence
import seat_settled as settled
import seat_welcome as visual
import test_seat_capture as wire


class Progress(unittest.TestCase):
    def setUp(self) -> None:
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    @unittest.skipUnless(os.getenv("SEAT_CAPTURE_CLIENT"), "supply native client")
    def test_native(self) -> None:
        peer = wire.Wire()
        self.addCleanup(peer.doCleanups)
        peer.setUp()
        self.enterContext(
            patch.object(
                client, "CLIENT", shlex.split(os.environ["SEAT_CAPTURE_CLIENT"])
            )
        )
        self.enterContext(patch.object(visual, "RUNTIME", peer.runtime))
        self.enterContext(patch.object(visual, "pending", False))
        reports = []
        self.enterContext(
            patch.object(visual, "progress", lambda path, info: reports.append(info))
        )
        for case in ("ok", "unsynced", "no-write"):
            with self.subTest(case=case):
                worker = peer.pool.submit(peer.serve, case)
                if case == "ok":
                    self.assertEqual(visual.request(), wire.PNG)
                else:
                    with self.assertRaises(TimeoutError):
                        client.capture(peer.runtime, 1, progress=visual.progress)
                worker.result(timeout=6)
                info = reports.pop()
                self.assertEqual(list(peer.runtime.iterdir()), [])
                times = [
                    info[k]
                    for k in (
                        "request",
                        "entered",
                        "validated",
                        "bound",
                        "linked",
                        "submitted",
                        "retiring",
                        "retired",
                        "exit",
                        "cleanup",
                    )
                ]
                self.assertEqual(times, sorted(times))
                self.assertEqual(info["synced"] is None, case == "unsynced")
                if case == "ok":
                    self.assertLessEqual(info["completion"], info["synced"])
                else:
                    self.assertIsNone(info["completion"])
                    self.assertIsNone(info["first"])
                    self.assertEqual(info["bytes"], 0)
                    self.assertEqual(info["returncode"], -9)
        self.assertNotIn("frame.png", self.output.getvalue())

        # Release the peer only after reading the real post-roundtrip stamp.
        with (
            os.fdopen(os.memfd_create("generated"), "wb") as fd,
            tempfile.TemporaryDirectory(dir=peer.runtime) as folder,
        ):
            os.fchmod(fd.fileno(), 0o600)
            live = Path(folder) / "live"
            live.mkdir(mode=0o700)
            worker = peer.pool.submit(peer.serve, "after")
            with subprocess.Popen(
                [*client.CLIENT, live / "frame.png", "--progress"],
                stdin=fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as child:
                try:
                    assert child.stderr is not None
                    raw = b""
                    while b"R " not in raw:
                        self.assertTrue(select.select([child.stderr], [], [], 3)[0])
                        part = os.read(child.stderr.fileno(), 160)
                        self.assertTrue(part)
                        raw += part
                    peer.synced.set()
                    stamp, _ = child.communicate(timeout=3)
                    self.assertEqual(child.returncode, 0)
                    synced = client.milestones(raw, 0, 1e12)["synced"]
                    assert synced is not None
                    self.assertLessEqual(synced, int(stamp) / 1e9)
                finally:
                    if child.poll() is None:
                        child.kill()
            worker.result(timeout=6)

    def test_missing(self) -> None:
        self.assertFalse(any(client.milestones(b"", 1, 5).values()))
        raw = b"E 1000000000\nprivate\nS 3000000000\nR 9000000000\n"
        marks = client.milestones(raw, 1, 5)
        self.assertEqual(marks["submitted"], 3)
        self.assertIsNone(marks["bound"])
        self.assertIsNone(marks["synced"])

    def test_unresolved(self) -> None:
        with (
            patch.object(visual, "pending", False),
            patch.object(visual, "progress", side_effect=OSError("secret")),
            patch.object(client, "capture", wraps=client.capture) as call,
            patch.object(client, "_capture", side_effect=self.timeout),
        ):
            with self.assertRaises(TimeoutError):
                settled.composition()
            with self.assertRaisesRegex(RuntimeError, "unresolved"):
                settled.composition()
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.kwargs["timeout"], 22)
        self.assertIn("progress-coverage lost", self.output.getvalue())
        self.assertNotIn("secret", self.output.getvalue())

    def timeout(
        self, runtime: Path, deadline: float, info: dict[str, Any], diagnostic: bool
    ) -> None:
        self.assertTrue(diagnostic)
        info.update(request=1.0, _path=runtime, bytes=0)
        raise TimeoutError

    def test_snapshot(self) -> None:
        path = Path("/run/user/1000/tmpabcdefgh/live/frame.png")
        invocation = "a" * 32
        trial = settled.Passive()
        trial.original = ("", "", (1, ""), (123, ""), invocation, ())
        info = dict.fromkeys(evidence.FIELDS)
        info.update(request=1.0, retiring=2.0, retired=2.1)

        def fake_run(current: settled.Passive, marker: str) -> int:
            journal = current.journal
            assert journal is not None
            with patch.dict(os.environ, SEAT_PROGRESS_FD=str(current.evidence_fd)):
                evidence.record(path, info)
            with patch.object(
                evidence.Trial,
                "stop",
                side_effect=lambda: journal.start(invocation, 123),
            ):
                current.stop()
            return 1

        def row(us: int, message: str) -> bytes:
            return json.dumps(
                {"MESSAGE": message, "__MONOTONIC_TIMESTAMP": str(us)}
            ).encode()

        saved = f"Screenshot saved to {path}"
        failed = f"Failed to save screenshot to {path}"
        raw = b"\n".join(
            [
                row(900000, saved),
                row(1100000, saved + ".private"),
                row(1200000, "private " + saved),
                row(1300000, saved.replace("tmp", "\x1b[0mtmp")),
                row(
                    1400000,
                    "[gamescope] [\x1b[0;34mInfo\x1b[0m]  \x1b[0;37mxwm:\x1b[0m "
                    + saved,
                ),
                row(2050000, failed),
                row(2200000, failed),
                row(2300000, "vulkan_screenshot failed"),
                b"private",
            ]
        )
        with (
            patch.object(evidence, "run", fake_run),
            patch.object(evidence.sp, "Popen") as journal,
        ):

            def spawn(*args: object, stdout: int, **kwargs: object) -> object:
                os.write(stdout, raw)
                return journal.return_value

            journal.side_effect = spawn
            journal.return_value.poll.return_value = 0
            journal.return_value.returncode = 0
            self.assertEqual(evidence.observe(trial, "generated"), 1)
            argv = journal.call_args.args[0]
            self.assertEqual(argv[: len(evidence.USER)], evidence.USER)
            for part in (
                "-b",
                "_PID=123",
                "_UID=1000",
                "_SYSTEMD_INVOCATION_ID=" + invocation,
                "_SYSTEMD_USER_UNIT=gamescope-session.service",
            ):
                self.assertIn(part, argv)
            journal.side_effect = OSError("private")
            self.assertEqual(evidence.observe(trial, "generated"), 1)
        text = self.output.getvalue()
        self.assertEqual(text.count("journal-received"), 3)
        for label in (
            "saved before",
            "save-failed uncertain",
            "save-failed after",
            "journal-context",
            "malformed",
            "unavailable",
        ):
            self.assertIn(label, text)
        for hidden in ("private", "frame.png", invocation, "Screenshot", "_PID="):
            self.assertNotIn(hidden, text)

    def test_reused(self) -> None:
        records = [("private", {"request": stamp}) for stamp in (1.0, 2.0)]
        evidence.classify(
            b'{"MESSAGE":"Screenshot saved to private","__MONOTONIC_TIMESTAMP":"3000000"}',
            records,
            4.0,
        )
        self.assertIn("ambiguous-path", self.output.getvalue())
        self.assertNotIn("journal-received", self.output.getvalue())
        self.assertNotIn("private", self.output.getvalue())

    def test_failed_sink(self) -> None:
        with (
            patch.object(visual, "pending", False),
            patch.object(visual, "progress", side_effect=OSError),
            patch.object(visual, "log", side_effect=BrokenPipeError),
            patch.object(client, "_capture", side_effect=self.timeout),
        ):
            with self.assertRaises(TimeoutError):
                visual.request()
            self.assertTrue(visual.pending)
            with self.assertRaisesRegex(RuntimeError, "unresolved"):
                visual.request()

    def test_slow_collection(self) -> None:
        trial = settled.Passive()
        with subprocess.Popen(
            [sys.executable, "-IBc", "import signal; signal.alarm(5); signal.pause()"]
        ) as slow:

            def fake_run(current: settled.Passive, marker: str) -> int:
                journal = current.journal
                assert journal is not None
                with patch.object(
                    evidence.Trial,
                    "stop",
                    side_effect=lambda: journal.start("a" * 32, 123),
                ):
                    current.stop()
                self.assertEqual(slow.returncode, -9)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(slow.pid, os.WNOHANG)
                with self.assertRaises(OSError):
                    os.fstat(journal.fd)
                return 0

            with (
                patch.object(evidence, "run", fake_run),
                patch.object(evidence, "snapshot", return_value=slow),
            ):
                self.assertEqual(evidence.observe(trial, "generated"), 0)
        self.assertIn("journal-coverage incomplete", self.output.getvalue())

    def test_failed_fallback(self) -> None:
        trial = settled.Passive()

        def fake_run(current: settled.Passive, marker: str) -> int:
            with patch.object(
                evidence.Trial, "stop", side_effect=RuntimeError("original")
            ):
                current.stop()
            return 0

        with (
            patch.object(evidence, "run", fake_run),
            patch.object(visual, "log", side_effect=BrokenPipeError),
            patch.object(evidence, "receipts", side_effect=OSError),
            self.assertRaisesRegex(RuntimeError, "original"),
        ):
            evidence.observe(trial, "generated")
        with (
            patch.object(evidence.socket, "socketpair", side_effect=OSError),
            patch.object(visual, "log", side_effect=BrokenPipeError),
            patch.object(evidence, "run", return_value=1),
        ):
            self.assertEqual(evidence.observe(trial, "generated"), 1)
