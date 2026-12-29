# SPDX-License-Identifier: MIT
"""Synthetic position scoring only; no guest or capture files."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camera_time import xrt_report


def score(*samples: tuple[int, int, str]) -> str:
    rows = [
        f"{ms * 1_000_000},0,-0.04,{y},-0.052,0,0,0,1,{flags}".split(",")
        for ms, flags, y in samples
    ]
    output = StringIO()
    with redirect_stdout(output):
        xrt_report(rows, 0, 0.0)
    return output.getvalue()


class PositionScoring(unittest.TestCase):
    def test_startup_held_and_tracked(self) -> None:
        text = score(
            (0, 25, "3.8719968e21"),
            (100, 63, "-0.025"),
            (200, 31, "-0.015"),
            (300, 63, "-0.025"),
            (11041, 63, "999"),
        )
        self.assertIn("total=4 invalid=1 valid-but-untracked=1 tracked=2", text)
        self.assertIn("availability valid=3/4 tracked=2/4", text)
        self.assertIn("position-valid gap ms min/median/max 100.0 100.0 100.0", text)
        self.assertIn("tracked gap ms min/median/max 200.0 200.0 200.0", text)
        valid, tracked = text.split("XRT tracked gap")
        self.assertIn("3D median/max mm=0.00/10.00", valid)
        self.assertIn("3D median/max mm=0.00/0.00", tracked)

    def test_no_valid_position_even_with_tracked_bit(self) -> None:
        text = score((0, 25, "nan"), (100, 57, ""))
        self.assertIn("total=2 invalid=2 valid-but-untracked=0 tracked=0", text)
        self.assertIn("availability valid=0/2 tracked=0/2", text)
        self.assertEqual(text.count("gap unavailable"), 2)
        self.assertNotIn("3D median/max", text)
        self.assertIn("availability unavailable", score())


if __name__ == "__main__":
    unittest.main()
