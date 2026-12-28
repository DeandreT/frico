# SPDX-License-Identifier: MIT
"""In-memory coverage controls, independent of the guest and its runtime."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


class NativePoseTest(unittest.TestCase):
    def score(self, second_fix: int, gap: bool = False) -> str:
        score = runpy.run_path(str(Path(__file__).with_name("native_pose.py")))["score"]
        ms = 1_000_000
        # Two accepted images. Delay the second arrival in the negative case.
        rows = {
            "fusion_slam.csv": [[0, 100 * ms, 1], [1000 * ms, second_fix * ms, 4]],
            "imu.txt": [],
            "fusion_pose.csv": [],
            "native.txt": [],
        }
        for t in range(0, 13001, 10):
            ns = t * ms
            ticks = t * 19200
            rows["imu.txt"].append([ns, ticks, ns, ticks])
            tracked = 100 <= t < 500 or second_fix <= t < 1500
            if not gap or not 1200 <= t <= 1240:
                rows["fusion_pose.csv"].append(
                    [ns, ns + ms, *([0] * 7), 0x33 if tracked else 0x13]
                )
        for t in (0, 300, 800, 1250, 1800, 12500):
            rows["native.txt"].append([t * ms, t * ms + ms, 1, 1, 1, 200, *([0] * 18)])
        output = io.StringIO()
        with (
            patch.dict(
                score.__globals__,
                rows=lambda path: rows[path.name],
                check_frames=lambda: None,
            ),
            redirect_stdout(output),
        ):
            score(True)
        return output.getvalue()

    def test_two_interior_pairs(self) -> None:
        self.assertIn("paired epochs 2", self.score(1100))

    def test_transition_is_not_a_pair(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "insufficient tracked"):
            self.score(1200)

    def test_missing_pose_span_is_not_a_pair(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "insufficient tracked"):
            self.score(1100, gap=True)
