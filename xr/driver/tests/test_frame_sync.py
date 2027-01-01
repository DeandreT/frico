# SPDX-License-Identifier: MIT
"""Generated single-queue trace, including a pending wait with no return."""

from contextlib import redirect_stdout
from io import StringIO
import unittest

from frame_first import sync_relation
from frame_trace import decode, report_late
from test_frame_first import prefix


def stalled(early_wait: bool, result: int) -> list[bytes]:
    # First eight records include acquisition and a snapshot of serial 8.
    job = [(k, 6, 83, int(k in (40, 44))) for k in range(40, 45)]
    call = 10 if early_wait else 14
    wait = [(7, call, 0, 0), (12, call, 3, 1), (13, call, 0, 1), (15, call, 0, 0)]
    rows = job[:1] + wait + job[1:] if early_wait else job + wait
    rows.append((32, call, 83, result))
    return prefix(
        8,
        tuple(
            f"TRACE-SLOT {i} {k} {103 + i} 42 1 {anchor} {3 if k == 7 else 1} {y} {r}".encode()
            for i, (k, anchor, y, r) in enumerate(rows, 9)
        ),
    )


class SyncTests(unittest.TestCase):
    def test_both_orders_still_fail(self) -> None:
        for early in (False, True):
            for result, label in enumerate(("different", "same")):
                with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
                    report_late(stalled(early, result), first=True)
                self.assertIn(
                    f"Live binary sync: {label} (queue 1, serial 83)", out.getvalue()
                )
                self.assertIn("matched cycles: 0", out.getvalue())

    def test_exclusive_worker_history(self) -> None:
        for early in (False, True):
            events = decode(stalled(early, 0), first=True)
            execute = next(e for e in events if e.kind == 44)
            index = events.index(execute)
            tail = [e._replace(slot=e.slot + 1) for e in events[index:]]
            for kind in range(41, 48):
                other = execute._replace(kind=kind, y=84)
                rows = events[:index] + [other] + tail
                self.assertEqual(sync_relation(rows), "unknown")
            for kind in range(40, 45):
                repeat = execute._replace(kind=kind, slot=19)
                self.assertEqual(sync_relation([*events, repeat]), "unknown")
            enqueue = execute._replace(kind=40, y=84)
            rows = events[:index] + [enqueue] + tail
            for kind in (45, 46, 47):
                self.assertEqual(sync_relation(rows), "different (queue 1, serial 83)")
                rows.append(execute._replace(kind=kind, slot=len(rows) + 1))
            rows.append(enqueue._replace(kind=41, slot=len(rows) + 1))
            self.assertEqual(sync_relation(rows), "different (queue 1, serial 83)")

    def test_unknown(self) -> None:
        events = decode(stalled(False, 1), first=True)
        sample = events[-1]
        for change in (
            {"call": 12},
            {"x": 2},
            {"y": 8},
            {"y": 84},
            {"result": 2},
            {"slot": 12},
            {"ns": 104},
            {"chain": 2},
        ):
            self.assertEqual(
                sync_relation(events[:-1] + [sample._replace(**change)]), "unknown"
            )
        for rows in (
            events[:-1],
            events + [sample],
            events + [sample._replace(kind=50)],
            events + [sample._replace(kind=16)],
            events[:12] + events[13:],
            events[:-1] + [sample._replace(kind=45, slot=17), sample],
        ):
            self.assertEqual(sync_relation(rows), "unknown")
