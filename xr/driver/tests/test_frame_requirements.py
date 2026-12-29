# SPDX-License-Identifier: MIT
"""Generated process and command observations; no live runtime."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import frame_requirements as req
import frame_selection as selection


class RequirementsTests(unittest.TestCase):
    def test_dispatch_spends_only_remainder_of_window(self) -> None:
        for code, live, expected in ((0, True, 1), (0, False, 0), (255, True, 0)):
            observe = Mock()
            with (
                self.subTest(code=code, live=live),
                patch.object(selection, "child_snapshot", return_value=live),
                patch.object(
                    selection.runpy, "run_path", return_value={"observe": observe}
                ),
                patch.object(
                    selection.time,
                    "monotonic_ns",
                    side_effect=[0, 6 * 10**9, 15 * 10**9],
                ),
                patch.object(selection.time, "sleep") as sleep,
                redirect_stdout(StringIO()),
            ):
                selection.observe_return(code, prestop=True, original={}, probe=True)
                self.assertEqual(observe.call_count, expected)
                sleep.assert_called_once_with(9)

    def test_connection_and_cutoff(self) -> None:
        pair = {"vrserver": ("41", "1"), "vrcompositor": ("42", "2")}
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp)
            for name, pid, body in (
                ("vrserver", 41, "Starting vrcompositor process: private"),
                ("vrcompositor", 42, "Startup Complete"),
                (
                    "vrclient_vrreq",
                    43,
                    (
                        "Received success response from vrserver connect\n"
                        "time - Received success response from vrcompositor connect"
                    ),
                ),
            ):
                (logs / f"{name}.txt").write_text(
                    f"time - {name} 1.0 startup with PID={pid}, private\ntime - {body}\n"
                )
            for blocked, live in ((False, True), (True, True), (False, False)):
                with (
                    patch.object(req, "driver_mapped", return_value=True),
                    patch.object(req.subprocess, "Popen") as spawn,
                    patch.object(req.time, "monotonic_ns", return_value=10**9),
                    redirect_stdout(StringIO()) as out,
                ):
                    child = spawn.return_value
                    child.pid = 43
                    child.returncode = -9 if blocked else 0
                    if blocked:
                        child.wait.side_effect = [
                            subprocess.TimeoutExpired("query", 13),
                            -9,
                        ]
                    req.observe(
                        Path("vrreq"), logs, pair, Mock(side_effect=[True, live]), 0
                    )
                    self.assertEqual("REQ-MATCH" in out.getvalue(), live)
                    self.assertEqual("REQ-TIMEOUT" in out.getvalue(), blocked)
                    self.assertNotIn("private", out.getvalue())
                    self.assertEqual(child.kill.call_count, int(blocked))
                    self.assertEqual(child.wait.call_count, 1 + int(blocked))
            with self.assertRaises(ValueError):
                req.messages(logs, "vrclient_vrreq", "44")

    def test_independent_result(self) -> None:
        rows = [
            b"FRAME-WINDOW 100 0",
            b"REQ-LAUNCH 110",
            b"REQ 111 IVRCompositor_028-return 0 1 1",
            b"REQ 112 required 0 0 2",
            b"REQ 112 required 0 2 3",
            b"REQ 112 unadvertised-count 0 2 4",
            b"REQ 112 eligible 1 0 5",
            b"REQ 112 queries-return 0 0 6",
            b"REQ 113 shutdown-enter 0 0 7",
            b"REQ 114 shutdown-return 0 0 8",
            b"REQ-EXIT 115 0",
            b"REQ-MATCH original",
            b"BOOT-EVENT vrcompositor runtime startup-complete 85 90",
        ]
        with redirect_stdout(StringIO()) as out:
            self.assertTrue(req.report(rows))
            for i, row in enumerate(rows):
                self.assertFalse(req.report(rows[:i] + rows[i + 1 :]), row)
            self.assertFalse(req.report([*rows, b"REQ-TIMEOUT 118"]))
            self.assertFalse(req.report([*rows[:-1], rows[-1].replace(b"90", b"120")]))
            self.assertFalse(req.report([*rows[:3], b"REQ 112 fill-enter 12 1 2"]))
            self.assertIn("fill-enter", out.getvalue())
