# SPDX-License-Identifier: MIT
"""Generated first-image records. No client, guest, driver or display required."""

from contextlib import redirect_stdout
from io import StringIO
import unittest

from frame_trace import decode, report_late
from test_frame_late import trial


def records() -> list[bytes]:
    # Use physical reservations, including interleaved worker and display rows.
    base = trial()
    slots = []

    def emit(kind: int, call: int, x: int = 0, y: int = 0, result: int = 0) -> None:
        i = len(slots) + 1
        slots.append(
            f"TRACE-SLOT {i} {kind} {100 + i} 42 1 {call or i} {x} {y} {result}".encode()
        )

    emit(1, 0, 4, 2)
    emit(2, 1, 4)
    emit(10, 1, 1, 1)
    emit(3, 0, 1, 4)
    emit(4, 4, 4)
    emit(5, 0, 4)
    emit(6, 6, 1, 3)
    emit(11, 6, 1, 8, 44)
    emit(11, 6, 2)
    emit(48, 6, 1, 8, 256)
    emit(40, 6, 2, 9, 1)
    emit(7, 0, 3)
    emit(12, 12, 1, 3, 1)
    emit(13, 12, 1, 0, 1)
    emit(15, 12, 1)
    emit(47, 6, 1, 8)
    emit(16, 12, 1)
    emit(17, 12, 1, 9)
    emit(14, 12, 1)
    emit(18, 12, 1, 3)
    for k in (40, 41, 42, 43, 44, 46, 47):
        emit(k, 6, 1, 9)
    emit(19, 12, 1, 3)
    emit(20, 12, 3, 1)
    emit(21, 12, 3, 2160)
    emit(22, 12, 3, 2160)
    emit(23, 12, 3)
    for k in (24, 25, 26):
        emit(k, 12, 3, 1)
    emit(29, 12, 1, 3)
    emit(8, 12)
    emit(9, 12)
    emit(27, 12, 3, 1)
    emit(5, 0, 4)
    emit(6, 40, 1, 0)
    emit(7, 0)
    emit(8, 42)
    emit(9, 42)
    emit(28, 12, 3, 1)
    return [
        *base[:3],
        b"TRACE-SLOTS 45 21000000000 21000000100",
        *slots,
        b"TRACE-END 45",
        *base[23:],
    ]


def prefix(n: int, extra: tuple[bytes, ...] = ()) -> list[bytes]:
    rows = records()
    count = n + len(extra)
    rows[3] = rows[3].replace(b"SLOTS 45", f"SLOTS {count}".encode())
    rows[n + 4 : 50] = [*extra, f"TRACE-END {count}".encode()]
    return rows


class FirstTests(unittest.TestCase):
    def test_correlated(self) -> None:
        with self.assertRaises(ValueError):
            decode(records())
        with redirect_stdout(StringIO()) as out:
            report_late(records(), first=True)
        for text in (
            "earlier-submit 1 8 bin",
            "other-queue 2 9 enqueue",
            "present-submit 1 9 dispatch",
            "matched cycles: 2",
            "old-image-idle",
        ):
            self.assertIn(text, out.getvalue())
        self.assertNotIn("present-submit 2", out.getvalue())

    def test_partial(self) -> None:
        for n, text in (
            (15, "open pending: 0"),
            (20, "software-fence"),
            (30, "copy 3"),
            (34, "open atomic: True"),
            (36, "No observed return"),
        ):
            with (
                self.subTest(n=n),
                redirect_stdout(StringIO()) as out,
                self.assertRaises(ValueError),
            ):
                report_late(prefix(n), first=True)
            self.assertIn(text, out.getvalue())
            self.assertIn("matched cycles: 0", out.getvalue())

    def test_misattribution(self) -> None:
        for slot, field, value in (
            (3, 7, 0),
            (3, 8, 0),
            (10, 7, 7),
            (18, 7, 2),
            (28, 9, -4),
            (34, 6, 1),
            (34, 8, 2),
            (35, 9, -13),
            (39, 7, 0),
            (45, 6, 42),
        ):
            rows = records()
            parts = rows[slot + 3].split()
            parts[field] = str(value).encode()
            rows[slot + 3] = b" ".join(parts)
            with (
                self.subTest(slot=slot),
                redirect_stdout(StringIO()),
                self.assertRaises(ValueError),
            ):
                report_late(rows, first=True)

    def test_release_and_non_present(self) -> None:
        with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
            report_late(prefix(11, (b"TRACE-SLOT 12 30 112 42 1 6 3 0 0",)), first=True)
        self.assertIn("explicit-release", out.getvalue())
        self.assertIn("unpresented indices: []", out.getvalue())
        for call in (0, 1):
            with (
                redirect_stdout(StringIO()),
                self.assertRaisesRegex(ValueError, "Unmatched first present"),
            ):
                report_late(
                    prefix(11, (f"TRACE-SLOT 12 25 112 42 1 {call} 3 1 0".encode(),)),
                    first=True,
                )

    def test_cut_and_overflow(self) -> None:
        # Ten worker and eighteen path events in the base. Extend with
        # context and a cutoff, independently of the 128-slot recorder.
        extra = tuple(
            f"TRACE-SLOT {i} 48 {100 + i} 42 1 6 1 8 1".encode() for i in range(46, 53)
        )
        rows = prefix(45, (*extra, b"TRACE-SLOT 53 50 153 42 1 6 48 0 0"))
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "diagnostic cutoff"),
        ):
            report_late(rows, first=True)
        self.assertIn("matched cycles: 2", out.getvalue())
        self.assertIn("worker-cut", out.getvalue())
        rows[3] = rows[3].replace(b"SLOTS 53", b"SLOTS 129")
        with (
            redirect_stdout(StringIO()) as out,
            self.assertRaisesRegex(ValueError, "Trace overflow"),
        ):
            report_late(rows, first=True)
        self.assertNotIn("matched cycles", out.getvalue())
