# SPDX-License-Identifier: MIT
"""Synthetic single-command-buffer execution and independent raster completions."""

from contextlib import redirect_stdout
from io import StringIO
import unittest

from frame_first import scene_progress
from frame_trace import decode, report_late
from test_frame_first import prefix
from test_frame_sync import stalled


def trace(
    *rows: tuple[int, int, int], same: bool = True, early: bool = True
) -> list[bytes]:
    lines = stalled(early, int(same))
    extra = [
        f"TRACE-SLOT {i} {kind} {103 + i} 42 1 {call} 1 83 {value}".encode()
        for i, (kind, call, value) in enumerate(rows, 19)
    ]
    return prefix(8, tuple(lines[12:22] + extra))


def progress(*rows: tuple[int, int, int], same: bool = True) -> str:
    return scene_progress(decode(trace(*rows, same=same), first=True))


CURSOR = (51, 6, 16 * 12 + 11)
ISSUE = (52, 1, 16 * 8 + 5)
RANK = (53, 1, 16 * 8 + 6)
RETURN = (51, 6, 16 * 12 + 14)
DONE = (54, 6, 12)


class SceneTests(unittest.TestCase):
    def test_progress_and_strict_failure(self) -> None:
        lines = trace(CURSOR, ISSUE, RANK)
        out = StringIO()
        with redirect_stdout(out), self.assertRaises(ValueError):
            report_late(lines, first=True)
        self.assertIn("tail fence_finish; scene 1 reached rank", out.getvalue())
        self.assertIn("later commands observed", out.getvalue())
        with self.assertRaises(ValueError):
            decode(lines)

    def test_last_scene_and_late_publication(self) -> None:
        second = (52, 2, 16 * 12 + 10)
        self.assertIn("completion unknown", progress(CURSOR, ISSUE, RANK, second))
        self.assertIn("completion unknown", progress(CURSOR, ISSUE, (49, 6, 1160)))
        self.assertIn(
            "no later ordinal",
            progress(CURSOR, ISSUE, second, (53, 2, CURSOR[2]), RANK),
        )
        self.assertIn(
            "command buffer returned", progress(RETURN, ISSUE, DONE, RANK, (45, 6, 0))
        )

    def test_dispatch_after_published_rank(self) -> None:
        tail = (53, 1, 203)
        for rows in (
            (CURSOR, ISSUE, tail, (52, 2, 149), (53, 2, 150)),
            (CURSOR, ISSUE, tail, (52, 2, 202), (53, 2, 203)),
            (CURSOR, ISSUE, (52, 2, 149), (53, 2, 203), RANK, (52, 3, 165)),
        ):
            with self.subTest(rows=rows):
                self.assertEqual(progress(*rows), "unknown")
        self.assertIn(
            "scene 2 reached rank",
            progress(CURSOR, ISSUE, (53, 1, 201), (52, 2, 202), (53, 2, 203)),
        )

    def test_ambiguous_or_impossible(self) -> None:
        for rows in (
            (CURSOR, RANK),
            (CURSOR, ISSUE, RANK, RANK),
            (CURSOR, CURSOR),
            (CURSOR, ISSUE, ISSUE),
            (CURSOR, ISSUE, (55, 5, 133)),
            (CURSOR, ISSUE, (53, 1, 16 * 7 + 6)),
            (CURSOR, ISSUE, (53, 1, 16 * 13 + 6)),
            (CURSOR, (52, 1, 16 * 12 + 10), RANK),
            (CURSOR, DONE),
            (RETURN, ISSUE),
            (RETURN, DONE, DONE),
            (RETURN, DONE, ISSUE),
            (CURSOR, (45, 6, 0)),
            ((51, 6, 0), ISSUE),
            ((51, 7, CURSOR[2]), ISSUE),
            (CURSOR, ISSUE, RANK, (44, 6, 1)),
        ):
            with self.subTest(rows=rows):
                self.assertEqual(progress(*rows), "unknown")
        self.assertEqual(progress(CURSOR, ISSUE, RANK, same=False), "unknown")

    def test_foreign_completion(self) -> None:
        events = decode(trace(CURSOR, ISSUE, RANK), first=True)
        for change in ({"x": 2}, {"y": 84}, {"chain": 2}, {"ns": 110}):
            self.assertEqual(
                scene_progress([*events[:-1], events[-1]._replace(**change)]), "unknown"
            )
