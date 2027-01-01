# SPDX-License-Identifier: MIT
"""Generated first-image records. No client, guest, driver or display required."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest

from frame_kms_guest import one_worker
from frame_selection import launch_env, renderer_one_worker
from frame_trace import decode, report_late
from test_frame_late import transport, trial


def records() -> list[bytes]:
    # Use physical reservations, including interleaved worker and display rows.
    base = trial()
    slots = []

    def emit(kind: int, call: int, x: int = 0, y: int = 0, result: int = 0) -> None:
        i = len(slots) + 1
        slots.append(
            f"TRACE-SLOT {i} {kind} {103 + i} 42 1 {call or i} {x} {y} {result}".encode()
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


def deferred(*outcomes: int | None) -> list[bytes]:
    """Move the real commit after both WSI returns; optionally retry EACCES."""
    rows = records()
    events = [s.split() for s in rows[4:49]]
    attempt, result = events[33:35]
    del events[33:35]
    # Drop asynchronous flip/idle: successful commit alone need not have a
    # callback by snapshot. Preserve both complete acquisition/present pairs.
    events = [e for e in events if e[2] not in (b"27", b"28")]
    for outcome in outcomes:
        events.append(attempt.copy())
        if outcome is not None:
            events.append([*result[:-1], str(outcome).encode()])
    ids = {
        e[1]: str(i).encode()
        for i, e in enumerate(events, 1)
        if e[2] in (b"1", b"3", b"5", b"7")
    }
    for i, e in enumerate(events, 1):
        e[1], e[3], e[6] = str(i).encode(), str(103 + i).encode(), ids[e[6]]
    return prefix(0, tuple(b" ".join(e) for e in events))


class FirstTests(unittest.TestCase):
    def test_worker_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "frame-one-worker"
            self.assertFalse(one_worker(marker, first=True))
            marker.touch()
            self.assertTrue(one_worker(marker, first=True))
            with self.assertRaises(ValueError):
                one_worker(marker, first=False)
            marker.write_text("2")
            with self.assertRaises(ValueError):
                one_worker(marker, first=True)
            marker.unlink()
            marker.symlink_to("missing")
            with self.assertRaises(ValueError):
                one_worker(marker, first=True)
        base = launch_env(False)
        self.assertEqual(base["LP_NUM_THREADS"], "2")
        self.assertEqual(launch_env(True), dict(base, LP_NUM_THREADS="1"))

    def test_original_renderer_setting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "42"
            proc.mkdir()
            exe = proc / "exe"
            original = {"vrcompositor": ("42", "2")}
            (proc / "stat").write_text("42 (vrcompositor) S " + "0 " * 18 + "2")
            maps = b"00-01 r-xp 0 00:00 1 /usr/lib/libvulkan_lvp.so\n"
            key = b"LP_NUM_THREADS=1\0"
            for setting in (b"", b"LP_NUM_THREADS=2\0", key * 2):
                (proc / "environ").write_bytes(setting)
                self.assertFalse(renderer_one_worker(exe, original, maps))
            (proc / "environ").write_bytes(b"A=B\0" + key)
            self.assertTrue(renderer_one_worker(exe, original, maps))
            self.assertFalse(renderer_one_worker(exe, original, b""))
            original["vrcompositor"] = ("42", "3")
            self.assertFalse(renderer_one_worker(exe, original, maps))

    def test_worker_evidence_does_not_replace_presentation(self) -> None:
        ok = b"FRAME-LVP vrcompositor LP_NUM_THREADS=1"
        with redirect_stdout(StringIO()):
            transport([ok, *records()], single=True)
            for evidence in ([], [ok, ok], [b"FRAME-LVP vrcompositor unverified"]):
                with self.assertRaisesRegex(RuntimeError, "Unverified one-worker"):
                    transport([*evidence, *records()], single=True)
        with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
            transport([ok, *prefix(15)], single=True)
        self.assertIn("open pending: 0", out.getvalue())
        self.assertIn("matched cycles: 0", out.getvalue())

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

    def test_early_acquisition(self) -> None:
        rows = records()
        rows[9] = rows[9].replace(b"5 109 ", b"5 107 ")
        with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
            report_late(rows, first=True)
        self.assertIn("matched cycles: 1", out.getvalue())

    def test_push_provenance(self) -> None:
        for slot, field, value in (
            (18, 8, 8),  # same serial as the pre-present raster work
            (18, 8, 0),
            (18, 6, 6),
            (18, 7, 2),
            (8, 8, 10),  # snapshot has already reached a later serial
            (10, 8, 10),  # newer activity on the same queue
        ):
            rows = records()
            fields = rows[slot + 3].split()
            fields[field] = str(value).encode()
            rows[slot + 3] = b" ".join(fields)
            with (
                self.subTest(slot=slot, value=value),
                redirect_stdout(StringIO()) as out,
                self.assertRaises(ValueError),
            ):
                report_late(rows, first=True)
            self.assertNotIn("present-submit", out.getvalue())
            self.assertIn("matched cycles: 2", out.getvalue())

    def test_deferred_atomic(self) -> None:
        for outcomes in ((), (0,), (-13, 0)):
            with self.subTest(outcomes=outcomes), redirect_stdout(StringIO()) as out:
                report_late(deferred(*outcomes), first=True)
            self.assertIn("matched cycles: 2", out.getvalue())
            self.assertNotIn(" flip ", out.getvalue())
        for outcomes, reason in (
            ((None,), "missing atomic result"),
            ((-13,), "unrecovered atomic error"),
            ((-13, None), "missing atomic result"),
            ((-5, 0), "Unpaired atomic"),
        ):
            with (
                self.subTest(outcomes=outcomes),
                redirect_stdout(StringIO()) as out,
                self.assertRaisesRegex(ValueError, reason),
            ):
                report_late(deferred(*outcomes), first=True)
            self.assertIn("matched cycles: 2", out.getvalue())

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
            report_late(prefix(11, (b"TRACE-SLOT 12 30 115 42 1 6 3 0 0",)), first=True)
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
        # Ten worker records in the base. Extend with
        # context and a cutoff, independently of the 128-slot recorder.
        extra = tuple(
            f"TRACE-SLOT {i} 48 {103 + i} 42 1 6 1 8 1".encode() for i in range(46, 53)
        )
        rows = prefix(45, (*extra, b"TRACE-SLOT 53 50 156 42 1 6 48 0 0"))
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

    def test_path_cut_during_retry(self) -> None:
        # 16 path records through QUEUED. Two EACCES returns and a third
        # attempt fill the budget; its result is explicitly unavailable.
        extra = tuple(
            f"TRACE-SLOT {i} {25 if i % 2 == 0 else 26} {103 + i} 42 1 12 3 1 {0 if i % 2 == 0 else -13}".encode()
            for i in range(34, 39)
        )
        rows = prefix(33, (*extra, b"TRACE-SLOT 39 31 142 42 1 12 26 0 0"))
        with redirect_stdout(StringIO()) as out, self.assertRaises(ValueError):
            report_late(rows, first=True)
        self.assertIn("path-cut first omitted kind 26", out.getvalue())
