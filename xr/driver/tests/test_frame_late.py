# SPDX-License-Identifier: MIT
"""Generated late-launch observations only. No runtime or guest."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import frame_kms_guest
import frame_selection
from frame_trace import report_late
from test_frame_trace import observed


def trial(code: int = 0) -> list[bytes]:
    return [
        *observed()[:-2],
        f"FRAME-STARTUP {code}".encode(),
        b"FRAME-SHUTDOWN 0",
        b"FRAME-SELECTION-END",
        b"FRAME finish 0",
        b"FRAME-CHILD vrserver pid=41",
        f"FRAME-WINDOW 108 {code}".encode(),
        b"FRAME-LIVE begin vrserver live 41 1",
        b"FRAME-LIVE begin vrcompositor live 42 2",
        b"FRAME-LIVE end vrserver live 41 1",
        b"FRAME-LIVE end vrcompositor live 42 2",
        b"BOOT-EVENT vrcompositor runtime startup-complete 107 108",
        b"BOOT-EVENT vrserver runtime launcher-quit 15000000300 15000000301 origin=stop",
        b"BOOT-END",
    ]


def transport(rows: list[bytes], status: int = 0, *, single: bool = False) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "rootfs-A").touch()
        run = root / "board/run"
        run.mkdir(parents=True)
        (run / "frame-prestop").touch()
        (run / "frame-late").touch()
        if single:
            (run / "frame-first").touch()
            (run / "frame-one-worker").touch()
        with (
            patch.object(frame_kms_guest, "initramfs"),
            patch.object(frame_kms_guest.subprocess, "Popen") as process,
        ):
            guest = process.return_value.__enter__.return_value
            guest.stdout = [row + b"\n" for row in rows]
            guest.wait.return_value = status
            frame_kms_guest.boot(root, root, False, root / "serial", "pico-trace")


class LateTests(unittest.TestCase):
    def test_observation_branch(self) -> None:
        for code, marked, live, delay in (
            (0, False, True, True),
            (255, False, True, False),
            (0, True, True, True),
            (255, True, True, True),
            (255, True, False, False),
            (124, True, True, False),
        ):
            with (
                self.subTest(code=code, marked=marked, live=live),
                patch.object(frame_selection, "child_snapshot", return_value=live),
                patch.object(frame_selection.time, "sleep") as sleep,
                redirect_stdout(StringIO()) as out,
            ):
                frame_selection.observe_return(
                    code, prestop=True, original={} if marked else None
                )
                self.assertEqual("FRAME-PRESTOP" in out.getvalue(), delay)
                if delay:
                    sleep.assert_called_once_with(15)
                else:
                    sleep.assert_not_called()
        with patch.object(frame_selection.time, "sleep") as sleep:
            frame_selection.observe_return(0, prestop=False, original=None)
            sleep.assert_not_called()

    def test_lifetime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as out:
            root = Path(tmp)
            first = {}
            self.assertFalse(frame_selection.child_snapshot(first, "begin", root))
            for pid, name in enumerate(frame_selection.CHILDREN, 41):
                path = root / str(pid)
                path.mkdir()
                (path / "exe").symlink_to("/opt/steamvr/bin/linuxarm64/" + name)
                (path / "stat").write_text(f"{pid} (comm ) x) S " + "0 " * 18 + "1")
            self.assertTrue(frame_selection.child_snapshot(first, "begin", root))
            for state in ("Z", "X", "x"):
                (root / "42/stat").write_text(
                    f"42 (comm ) x) {state} " + "0 " * 18 + "1"
                )
                self.assertTrue((root / "42/exe").is_symlink())
                self.assertFalse(frame_selection.child_snapshot(first, "end", root))
            (root / "42/stat").write_text("42 (vrcompositor) S " + "0 " * 18 + "2")
            self.assertFalse(frame_selection.child_snapshot(first, "end", root))
            (root / "42/exe").unlink()
            self.assertFalse(frame_selection.child_snapshot(first, "end", root))
            for state in ("absent", "replaced", "gone"):
                self.assertIn(state, out.getvalue())

    def test_host_verdict(self) -> None:
        with redirect_stdout(StringIO()):
            transport(trial())
        rows = trial(255)
        rows.insert(-1, b"BOOT-EVENT vrstartup start ipc-307 105 106")
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "startup 255"),
        ):
            transport(rows)
        self.assertIn("matched cycles: 2", out.getvalue())
        self.assertIn("ipc-307", out.getvalue())
        self.assertIn("FRAME finish 0", out.getvalue())
        self.assertIn("FRAME-SELECTION-END\n", out.getvalue())

    def test_boot_evidence(self) -> None:
        failed = b"BOOT-EVENT vrclient_vrstartup start response-read-failed 105 106"
        for ending, reason in (
            ([], "BOOT-END"),
            ([b"BOOT-END", b"BOOT-END"], "BOOT-END"),
            ([failed, b"BOOT-END"], "IPC failure"),
        ):
            with (
                self.subTest(ending=ending),
                redirect_stdout(StringIO()) as out,
                self.assertRaisesRegex(ValueError, reason),
            ):
                transport(trial()[:-1] + ending)
            self.assertIn("matched cycles: 2", out.getvalue())

    def test_missing_guest_outcomes(self) -> None:
        rows = [
            s
            for s in trial(255)
            if s not in (b"FRAME finish 0", b"FRAME-SELECTION-END")
        ]
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "startup 255"),
        ):
            transport(rows)
        self.assertIn("FRAME finish missing", out.getvalue())
        self.assertIn("FRAME-SELECTION-END missing", out.getvalue())

    def test_missing_marker_and_transport_failure(self) -> None:
        with redirect_stdout(StringIO()) as out, self.assertRaises(RuntimeError):
            transport(trial(), 124)
        self.assertIn("matched cycles: 2", out.getvalue())
        rows = [s for s in trial(255) if not s.startswith(b"FRAME-PRESTOP ")]
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "FRAME-PRESTOP"),
        ):
            transport(rows)
        self.assertIn("FRAME-STARTUP 255", out.getvalue())
        with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, "No live"):
            transport([*rows, b"FRAME-SKIP 255"])

    def test_early_quit_and_lost_child(self) -> None:
        for old, new in (
            (b"origin=stop", b"origin=start"),
            (b"15800000000", b"12000000000"),
            (b"end vrserver live", b"end vrserver gone"),
            (b"end vrcompositor live 42", b"end vrcompositor live 43"),
            (b"FRAME-WINDOW 108", b"FRAME-WINDOW 109"),
            (b"startup-complete 107 108", b"startup-complete 107 15000000201"),
            (b"FRAME-REAP vrserver code=1", b"FRAME-REAP vrserver code=2"),
        ):
            with (
                self.subTest(old=old),
                redirect_stdout(StringIO()),
                self.assertRaises(ValueError),
            ):
                report_late([r.replace(old, new) for r in trial()])
        rows = [
            r
            for r in trial(255)
            if not r.startswith(
                (
                    b"FRAME-SHUTDOWN",
                    b"BOOT-CLOCK shutdown",
                    b"BOOT-CLOCK stopped",
                    b"BOOT-EVENT vrserver",
                )
            )
        ]
        rows.insert(
            -1, b"BOOT-EVENT vrserver runtime launcher-quit 200 210 origin=start"
        )
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "early or unattributed quit"),
        ):
            transport(rows)
        self.assertIn("origin=start", out.getvalue())

    def test_no_calls_and_outstanding(self) -> None:
        for n, expected in (
            (8, "acquire entries before stop: 0"),
            (11, "present entries before stop: 1 open at boundary: [11]"),
        ):
            rows = trial(255)
            rows[3] = rows[3].replace(b"SLOTS 18", f"SLOTS {n}".encode())
            rows[4 + n : 23] = [f"TRACE-END {n}".encode()]
            with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
                transport(rows)
            self.assertIn(expected, out.getvalue())

    def test_saturated(self) -> None:
        rows = trial(255)
        rows[3] = rows[3].replace(b"SLOTS 18", b"SLOTS 129")
        rows[22:23] = [
            *(
                f"TRACE-SLOT {i} {5 if i % 2 else 6} {100 + i} 42 1 {i if i % 2 else i - 1} "
                f"{'4 0 0' if i % 2 else '0 0 1'}".encode()
                for i in range(19, 129)
            ),
            b"TRACE-END 129",
        ]
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "overflow"),
        ):
            transport(rows)
        self.assertIn("prefix 128 ", out.getvalue())
        self.assertIn("FRAME finish 0", out.getvalue())
        self.assertIn("FRAME-SELECTION-END\n", out.getvalue())
        self.assertIn("FRAME-STARTUP 255", out.getvalue())
        self.assertNotIn("matched cycles", out.getvalue())
