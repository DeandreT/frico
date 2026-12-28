# SPDX-License-Identifier: MIT
"""Anonymous guest trace controls, independent of the SteamVR image."""

from contextlib import redirect_stdout
from io import StringIO
import unittest

from frame_trace import decode, report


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


class TraceTests(unittest.TestCase):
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
