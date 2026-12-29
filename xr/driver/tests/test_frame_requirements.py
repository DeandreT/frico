# SPDX-License-Identifier: MIT
"""Generated process and command observations; no live runtime."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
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
                (
                    "vrserver",
                    41,
                    "Starting vrcompositor process: private\ntime - VRMsg_StartVRCompositor from 43: private",
                ),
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
            for blocked, live in (
                (False, True),
                (True, True),
                (False, False),
                (True, False),
            ):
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
                    self.assertIn(
                        "REQ-CLIENT connections vrserver vrcompositor", out.getvalue()
                    )
                    self.assertIn("REQ-CLIENT startup-requests 1", out.getvalue())
                    self.assertEqual("REQ-PAIR detached live" in out.getvalue(), live)
                    self.assertEqual(
                        "REQ-MATCH" in out.getvalue(), live and not blocked
                    )
                    self.assertEqual("REQ-TIMEOUT" in out.getvalue(), blocked)
                    self.assertNotIn("private", out.getvalue())
                    self.assertEqual(child.kill.call_count, int(blocked))
                    self.assertEqual(child.wait.call_count, 1 + int(blocked))
            with self.assertRaises(ValueError):
                req.messages(logs, "vrclient_vrreq", "44")
            client = logs / "vrclient_vrreq.txt"
            server = logs / "vrserver.txt"
            header, first, second = client.read_text().splitlines()
            for body, expected in (
                ([header, first], "vrserver"),
                ([header, second, first], "vrcompositor vrserver"),
                ([header.replace("43", "44"), first, second], "unknown"),
            ):
                client.write_text("\n".join(body) + "\n")
                with redirect_stdout(StringIO()) as out:
                    self.assertFalse(req.connection_evidence(logs, 43, "41"))
                self.assertIn(f"REQ-CLIENT connections {expected}\n", out.getvalue())
                self.assertIn("REQ-CLIENT startup-requests 1", out.getvalue())
            client.unlink()
            with redirect_stdout(StringIO()) as out:
                self.assertFalse(req.connection_evidence(logs, 43, "41"))
            self.assertIn("connections unknown", out.getvalue())
            self.assertIn("startup-requests 1", out.getvalue())
            client.write_text(f"{header}\n{first}\n{second}\n")
            server.unlink()
            with redirect_stdout(StringIO()) as out:
                self.assertFalse(req.connection_evidence(logs, 43, "41"))
            self.assertIn("connections vrserver vrcompositor", out.getvalue())
            self.assertIn("startup-requests unknown", out.getvalue())

    def test_independent_result(self) -> None:
        abbreviated = [
            b"REQ 111 IVRCompositor_028-return 0 1 1",
            b"REQ 112 required 0 0 2",
            b"REQ 112 required 0 2 3",
            b"REQ 112 unadvertised-count 0 2 4",
            b"REQ 112 eligible 1 0 5",
            b"REQ 112 queries-return 0 0 6",
            b"REQ 113 shutdown-enter 0 0 7",
            b"REQ 114 shutdown-return 0 0 8",
        ]
        with redirect_stdout(StringIO()) as out:
            self.assertFalse(req.report(receipt(abbreviated, 0)))
            self.assertFalse(
                req.report([*abbreviated[:1], b"REQ 112 fill-enter 12 1 2"])
            )
            self.assertIn("fill-enter", out.getvalue())


def receipt(events: list[bytes], status: int) -> list[bytes]:
    """Supply only the surrounding guest observations."""
    start = int(events[0].split()[1]) - 1
    end = int(events[-1].split()[1]) + 1
    return [
        b"BOOT-EVENT vrcompositor runtime startup-complete 1 2",
        f"FRAME-WINDOW {start} 0".encode(),
        f"REQ-LAUNCH {start}".encode(),
        *events,
        f"REQ-EXIT {end} {status}".encode(),
        b"REQ-PAIR detached live",
        b"REQ-CLIENT connections vrserver vrcompositor",
        b"REQ-CLIENT startup-requests 0",
        b"REQ-MATCH original",
    ]


def check_native(path: Path) -> None:
    """Read complete Background calls from frame_requirements_control."""
    runs: list[list[bytes]] = []
    for row in path.read_bytes().splitlines():
        if row.split()[2] == b"init-enter":
            runs.append([])
        if not runs[-1] or runs[-1][-1].split()[2] != b"shutdown-return":
            runs[-1].append(row)
    case = unittest.TestCase()
    with redirect_stdout(StringIO()):
        for events, status in zip(runs, (0, 6, 7, 7), strict=True):
            case.assertEqual(
                events[-1].split()[2:4], [b"shutdown-return", str(status).encode()]
            )
            case.assertEqual(req.report(receipt(events, status)), status == 0)
        rows = receipt(runs[0], 0)
        for i, row in enumerate(rows):
            case.assertFalse(req.report(rows[:i] + rows[i + 1 :]), row)
        for key in (
            b"init-return",
            b"create-return",
            b"enumerate-return",
            b"lavapipe-mapped",
        ):
            case.assertFalse(req.report([s.replace(key, b"other") for s in rows]), key)
        case.assertFalse(req.report([*rows, b"REQ-TIMEOUT 118"]))
        late = (
            b"BOOT-EVENT vrcompositor runtime startup-complete 1 " + rows[-5].split()[1]
        )
        case.assertFalse(req.report([late, *rows[1:]]))


if __name__ == "__main__":
    check_native(Path(sys.argv[1]))
