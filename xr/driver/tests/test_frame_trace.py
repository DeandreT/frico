# SPDX-License-Identifier: MIT
"""Anonymous guest trace controls, independent of the SteamVR image."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import frame_kms_guest
from frame_trace import check_prestop, decode, report


def sample() -> list[bytes]:
    # kind, call ordinal, x, y, VkResult
    rows = [
        (1, 1, 4, 2, 0),
        (2, 1, 4, 0, 0),
        (3, 3, 0, 0, 0),
        (4, 3, 4, 0, 0),
        (3, 5, 1, 2, 0),
        (4, 5, 2, 0, 5),
        (3, 7, 1, 4, 0),
        (4, 7, 4, 0, 0),
        (5, 9, 4, 0, 0),
        (6, 9, 1, 3, 0),
        (7, 11, 3, 0, 0),
        (8, 11, 0, 0, 0),
        (9, 11, 0, 0, -4),
    ]
    return [
        b"FRAME-EDID absent",
        b"FRAME-CHILD vrcompositor pid=42",
        b"TRACE-START 100 200",
        b"TRACE-SLOTS 13 130 230",
        *[
            f"TRACE-SLOT {i} {kind} {100 + i} 42 1 {call} {x} {y} {result}".encode()
            for i, (kind, call, x, y, result) in enumerate(rows, 1)
        ],
        b"TRACE-END 13",
    ]


def observed() -> list[bytes]:
    rows = sample()[:-1]
    rows[3] = b"TRACE-SLOTS 18 21000000000 21000000100"
    rows[-1] = rows[-1].replace(b"-4", b"0")
    return [
        *rows,
        b"TRACE-SLOT 14 5 114 42 1 14 4 0 0",
        b"TRACE-SLOT 15 6 115 42 1 14 1 0 0",
        b"TRACE-SLOT 16 7 116 42 1 16 0 0 0",
        b"TRACE-SLOT 17 8 117 42 1 16 0 0 0",
        b"TRACE-SLOT 18 9 118 42 1 16 0 0 0",
        b"TRACE-END 18",
        b"BOOT-CLOCK launch 100 200 100",
        b"BOOT-CLOCK returned 108 208 108",
        b"FRAME-PRESTOP 15000000108",
        b"BOOT-CLOCK shutdown 15000000200 15000000300 15000000201",
        b"BOOT-CLOCK stopped 16000000000 16000000100 16000000000",
        b"BOOT-CLOCK snapshot 20000000000 20000000100 20000000000",
        b"BOOT-REAP vrserver 15900000000",
        b"BOOT-REAP vrcompositor 15800000000",
        b"FRAME-REAP vrserver code=1 status=0",
        b"FRAME-REAP vrcompositor code=1 status=0",
        b"FRAME-PACKAGE selected tools executable; cv absent or empty; settings false",
        b"MOTION-VALUE before false",
        b"MOTION-VALUE after false",
        b"FRAME-STARTUP 0",
        b"FRAME-SHUTDOWN 0",
    ]


class TraceTests(unittest.TestCase):
    def test_mode_survives_marker_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rootfs-A").touch()
            marker = root / "board/run/frame-prestop"
            marker.parent.mkdir(parents=True)
            marker.touch()
            rows = [*observed(), b"FRAME finish 0", b"FRAME-SELECTION-END"]
            rows[21] = rows[21].replace(b"9 118", b"9 15000000202")
            with (
                patch.object(
                    frame_kms_guest, "initramfs", side_effect=lambda *_: marker.unlink()
                ),
                patch.object(frame_kms_guest.subprocess, "Popen") as process,
                self.assertRaisesRegex(ValueError, "pre-stop trial"),
            ):
                guest = process.return_value.__enter__.return_value
                guest.stdout = [line + b"\n" for line in rows]
                guest.wait.return_value = 0
                frame_kms_guest.boot(root, root, False, root / "serial", "pico-trace")

    def test_single_chain(self) -> None:
        rows = [s.replace(b"42 1 16 ", b"42 1 11 ") for s in observed()]
        decode(rows)
        with self.assertRaisesRegex(ValueError, "ordinal"):
            check_prestop(rows)
        for old, new in (
            (b"14 5 114 42 1 14 4", b"14 5 114 42 1 14 5"),
            (b"21000000000", b"19999999999"),
        ):
            with self.assertRaises(ValueError):
                check_prestop([s.replace(old, new) for s in observed()])
        check_prestop([s.replace(b"21000000000", b"20000000000") for s in observed()])

    def test_empty_polls(self) -> None:
        for result in (1, 2, -4):
            rows = observed()
            rows[3] = rows[3].replace(b"SLOTS 18", b"SLOTS 20")
            rows[22:23] = [
                b"TRACE-SLOT 19 5 119 42 1 19 4 0 0",
                f"TRACE-SLOT 20 6 120 42 1 19 0 0 {result}".encode(),
                b"TRACE-END 20",
            ]
            if result < 0:
                with self.assertRaises(ValueError):
                    check_prestop(rows)
            else:
                with redirect_stdout(StringIO()) as out:
                    check_prestop(rows)
                self.assertIn("successes: 2 2 matched cycles: 2", out.getvalue())
                with self.assertRaisesRegex(ValueError, "Empty poll"):
                    check_prestop([s.replace(b"1 19 0 0", b"1 19 1 0") for s in rows])

    def test_pre_stop(self) -> None:
        check_prestop(observed())
        for old, new in (
            (b"PRESTOP 15000000108", b"PRESTOP 15000000107"),
            (b"18 9 118", b"18 9 15000000200"),
            (b"18 9 118", b"18 9 15000000202"),
            (b"17 8 117", b"17 8 119"),
            (b"16 0 0 0", b"16 0 0 -4"),
            (b"16 7 116 42 1 16 0", b"16 7 116 42 1 16 2"),
            (b"vrcompositor code=1 status=0", b"vrcompositor code=2 status=6"),
            (b"15800000000", b"14000000000"),
            (b"after false", b"after true"),
            (b"15000000300", b"17000000300"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                check_prestop([line.replace(old, new) for line in observed()])

    def test_incomplete_even_after_two_cycles(self) -> None:
        for kind in (5, 7):
            rows = observed()
            rows[3] = rows[3].replace(b"SLOTS 18", b"SLOTS 19")
            rows[22:23] = [
                f"TRACE-SLOT 19 {kind} 119 42 1 19 0 0 0".encode(),
                b"TRACE-END 19",
            ]
            with self.assertRaises(ValueError):
                check_prestop(rows)

    def test_enumeration_retry_and_distinct_results(self) -> None:
        rows = decode(sample())
        self.assertEqual(
            [(e.x, e.y) for e in rows if e.kind == 3], [(0, 0), (1, 2), (1, 4)]
        )
        self.assertEqual(
            [(e.x, e.result) for e in rows if e.kind == 4], [(4, 0), (2, 5), (4, 0)]
        )
        self.assertEqual(rows[9].y, 3)
        self.assertEqual([e.result for e in rows[-2:]], [0, -4])

    def test_reject_loss_or_wrong_writer(self) -> None:
        lines = sample()
        for case in (
            lines[:-1],
            lines[:5] + lines[6:],
            lines + [lines[1]],
            [s.replace(b"pid=42", b"pid=43") for s in lines],
            [s.replace(b"SLOT 1 1 ", b"SLOT 1 0 ") for s in lines],
            [
                s.replace(b"SLOTS 13", b"SLOTS 129").replace(b"END 13", b"END 129")
                for s in lines
            ],
            lines + [b"startup.log DIRECT-WSI trace unavailable"],
        ):
            with self.assertRaises(ValueError):
                decode(case)

    def test_missing_entry_and_unreturned_call(self) -> None:
        for n, msg in [
            (2, "No observed entry: present"),
            (12, "No observed return 1 11"),
        ]:
            lines = sample()[: 4 + n] + [f"TRACE-END {n}".encode()]
            lines[3] = f"TRACE-SLOTS {n} 130 230".encode()
            with redirect_stdout(StringIO()) as out:
                report(lines)
            self.assertIn(msg, out.getvalue())
