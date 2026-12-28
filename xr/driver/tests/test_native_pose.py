# SPDX-License-Identifier: MIT
"""In-memory coverage controls, independent of the guest and its runtime."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


class NativePoseTest(unittest.TestCase):
    def test_rotation_inputs(self) -> None:
        check = runpy.run_path(str(Path(__file__).with_name("native_pose.py")))[
            "rotation_inputs"
        ]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for camera in range(4):
                with self.assertRaisesRegex(
                    RuntimeError, "missing rotation calibration"
                ):
                    check(root)
                path = (
                    root
                    / f"usr/share/qcom/pico4/calibration/pvr/mav0/cam{camera}/sensor.yaml"
                )
                path.parent.mkdir(parents=True)
                path.write_text("placeholder")
            check(root)
            (root / "views").touch()
            with self.assertRaisesRegex(RuntimeError, "camera input"):
                check(root)

    def rotation(
        self,
        states: list[tuple[int, int]],
        *,
        skip: range = range(0),
        delay: int = 0,
        fault: str | None = None,
    ) -> str:
        score = runpy.run_path(str(Path(__file__).with_name("native_pose.py")))["score"]
        ms = 1_000_000
        imu = []
        for t in range(5, 13001, 5):
            if t in skip:
                continue
            a = (t + delay) * ms
            prev = imu[-1][2] + 20000 if imu else 0
            imu.append([a, (t + delay) * 19200, a, t * 19200, prev + 10000, prev])
        if fault == "drift":
            imu[10][1] -= 2 * 19200
        if fault == "order":
            imu[199][3] = imu[198][3]
        if fault == "return":
            imu[200][5] = imu[200][4] + 1
        native = []
        for i, (t, valid) in enumerate(states):
            native.append(
                [
                    t * ms,
                    t * ms + ms,
                    1,
                    1,
                    valid,
                    200 if valid else 201,
                    0,
                    0,
                    i / 10,
                    *([0] * 15),
                ]
            )
        output = io.StringIO()
        with (
            patch.dict(
                score.__globals__, rows=lambda p: imu if p.name == "imu.txt" else native
            ),
            redirect_stdout(output),
        ):
            score(False)
        return output.getvalue()

    def test_rotation_episodes(self) -> None:
        report = self.rotation(
            [(300, 0), (310, 0), (1000, 0), (1010, 1), (1020, 0), (1030, 1), (12500, 0)]
        )
        self.assertIn("invalid initial 3", report)
        self.assertEqual(report.count("invalid later 1"), 2)
        self.assertIn("('ambiguous', 201): 1", report)
        self.assertIn("fresh recovery True", report)
        self.assertIn("fresh recovery False", report)
        self.assertIn("startup fresh overlap True", report)

    def test_rotation_coverage(self) -> None:
        states = [(300, 0), (1200, 1), (12500, 1)]
        report = self.rotation(states, skip=range(280, 320, 5))
        self.assertIn("startup fresh overlap False", report)
        self.assertIn("IMU coverage", report)
        late = self.rotation([(1100, 1), (1120, 1), (13100, 1)])
        self.assertIn("startup fresh overlap False", late)
        self.assertNotIn("NATIVE invalid", late)
        with self.assertRaisesRegex(RuntimeError, "no native rotation"):
            self.rotation(states, delay=26)

    def test_rotation_clocks(self) -> None:
        for fault in ("drift", "order", "return"):
            with (
                self.subTest(fault=fault),
                self.assertRaisesRegex(RuntimeError, "clock drift|gyro order"),
            ):
                self.rotation([(300, 0), (1200, 1), (12500, 1)], fault=fault)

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

    def test_measurement_episodes(self) -> None:
        check = runpy.run_path(str(Path(__file__).with_name("native_pose.py")))[
            "verify_episodes"
        ]
        fixes = [
            [str(t * 1000000), str((t + 40) * 1000000), str(result)]
            for t, result in ((5000, 2), (6500, 4), (8500, 2), (10000, 4))
        ]
        coverage = {
            ("tracked", i): [(t + 160) * 1000000, (t + 180) * 1000000]
            for i, t in enumerate((5000, 6500, 8500, 10000), 1)
        }
        coverage["held", 1] = [5700000000, 5800000000]
        coverage["held", 3] = [9200000000, 9300000000]
        with redirect_stdout(io.StringIO()):
            check(0, fixes, coverage)
            unpaired = coverage.copy()
            unpaired["held", 2] = unpaired.pop(("held", 1))
            with self.assertRaisesRegex(RuntimeError, "missing episode"):
                check(0, fixes, unpaired)
            with self.assertRaisesRegex(RuntimeError, "missing episode"):
                check(0, fixes, {**coverage, ("tracked", 4): []})
            fixes[-1][2] = "2"
            with self.assertRaisesRegex(RuntimeError, "missing stale recovery"):
                check(0, fixes, coverage)

    def test_measurement_timestamps(self) -> None:
        check = runpy.run_path(str(Path(__file__).with_name("native_pose.py")))[
            "verify_schedule"
        ]
        output = io.StringIO()
        with redirect_stdout(output):
            runpy.run_path(
                str(Path(__file__).with_name("measurement_input.py")),
                run_name="__main__",
            )
        trace = [["create", 0], ["start", 1], ["epoch", 2, 0]]
        fixes = []
        for row in output.getvalue().splitlines():
            fields = row.split()
            t = int(fields[0])
            trace.append(["pop", t + 40000000, t, t + 40000000])
            fixes.append([t, t + 41000000, 2, 0, 0, 0, 0, -float(fields[2])])
        trace.extend([["stop", 13000000000, len(fixes), 96], ["destroy", 13000000001]])
        with (
            patch.dict(check.__globals__, rows=lambda _: trace),
            redirect_stdout(io.StringIO()),
        ):
            check(fixes)
            with self.assertRaisesRegex(RuntimeError, "measurement count"):
                check(fixes[:-1])
            timestamp = trace[3][-1]
            assert isinstance(timestamp, int)
            trace[3][-1] = timestamp - 1
            with self.assertRaisesRegex(RuntimeError, "scheduled timestamp"):
                check(fixes)
