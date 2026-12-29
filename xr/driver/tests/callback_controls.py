# SPDX-License-Identifier: MIT
"""Preflight the guest scorer beside the pinned #745 hand_score.py."""

import contextlib
import io
import math
from pathlib import Path
import runpy
import unittest

score = runpy.run_path(str(Path(__file__).with_name("callback_score.py")))
sample = score["SAMPLE"]
header = score["HEADER"]
turns = {(1, 3): 31.25, (2, 4): -31.25, (1, 5): -31.25, (2, 5): 31.25}
rates = {
    role: {t: turns.get((role, t // 2000), 0) for t in range(4000, end, 4)}
    for role, end in ((1, 12000), (2, 14000))
}


def callbacks(fault: str = "") -> bytes:
    result = bytearray()
    # Deliberately asynchronous and with controller registration order reversed.
    for role in (0, 2, 1):
        data = bytearray()
        for t in range(3 + 4 * role, 18000, 20):
            phase = t // 2000
            if role == 1 and fault == "gap" and 6000 < t < 6300:
                continue
            if role == 2 and fault == "missing" and phase == 7:
                continue
            on = role == 0 or 2000 <= t < 16000
            valid = role == 0 or 4000 <= t < (12000 if role == 1 else 14000)
            if role == 1 and fault == "expiry" and phase == 6:
                valid = True
            if role == 2 and fault == "disconnect" and phase == 8:
                on = True
            speed = turns.get((role, phase), 0)
            if role == 1 and fault == "reversed":
                speed *= -1
            if not role and fault == "moving":
                speed = 10
            half = math.radians(speed * (t % 2000) / 1000) / 2
            p = [0.0] * 34
            p[1] = p[8] = 1
            p[24], p[26] = math.cos(half), math.sin(half)
            p[29] = math.radians(speed) if fault != "velocity" else 0
            if fault == "nonfinite" and role == 1 and phase == 2:
                p[15] = math.nan
            data.extend(
                sample.pack(t * 1000000, *p, 200 if valid else 201, valid, 0, 0, on)
            )
        n = len(data) // sample.size
        hint = 1 if role == 2 and fault == "role" else role
        result.extend(header.pack(hint, n + (fault == "drop"), n, fault == "late"))
        result.extend(data)
    return bytes(result)


class CallbackTest(unittest.TestCase):
    def trial(self, data: bytes) -> list[str]:
        with contextlib.redirect_stdout(io.StringIO()):
            failures: list[str] = score["score_streams"](io.BytesIO(data), 0, rates)
            return failures

    def test_asynchronous_motion(self) -> None:
        self.assertEqual(self.trial(callbacks()), [])

    def test_coverage_status_motion(self) -> None:
        for fault, reason in (
            ("gap", "full-window coverage"),
            ("missing", "callback coverage"),
            ("expiry", "status"),
            ("disconnect", "status"),
            ("reversed", "signed motion"),
            ("moving", "stationary cross-talk"),
            ("velocity", "angular velocity"),
            ("nonfinite", "nonfinite pose"),
        ):
            with self.subTest(fault=fault):
                self.assertIn(reason, str(self.trial(callbacks(fault))))

    def test_integrity(self) -> None:
        for fault in ("role", "late", "drop"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.trial(callbacks(fault))
        with self.assertRaisesRegex(ValueError, "truncated"):
            self.trial(callbacks()[:-1])


if __name__ == "__main__":
    unittest.main()
