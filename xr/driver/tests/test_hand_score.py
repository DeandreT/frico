# SPDX-License-Identifier: MIT
import contextlib
import io
import math
from pathlib import Path
import runpy
import struct
import unittest

score = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))


def pose(degrees: float = 0, speed: float = 0) -> list[float]:
    c, s = math.cos(math.radians(degrees)), math.sin(math.radians(degrees))
    return [c, 0, s, 0, 0, 1, 0, 0, -s, 0, c, 0, 0, 0, 0, 0, math.radians(speed), 0]


class HandTest(unittest.TestCase):
    def trial(
        self, swap: bool = False, leak: bool = False, reverse: bool = False
    ) -> None:
        group = []
        for t in range(6500, 7801, 20):
            left = pose((t - 6500) * (-1 if reverse else 1) / 32, 31.25)
            right = left if leak else pose()
            group.append(
                (
                    t,
                    1,
                    (2, 1) if swap else (1, 2),
                    {
                        0: ((1, 0, 1, 1, 200), pose()),
                        1: ((2, 1, 1, 1, 200), left),
                        2: ((2, 2, 1, 1, 200), right),
                    },
                )
            )
        with contextlib.redirect_stdout(io.StringIO()):
            score["phase_check"](
                3, group, (1, 2), {1: dict.fromkeys(range(6000, 8000, 4), 31.25)}
            )

    def test_isolated(self) -> None:
        self.trial()

    def test_swapped(self) -> None:
        with self.assertRaisesRegex(ValueError, "role"):
            self.trial(swap=True)

    def test_leak(self) -> None:
        with self.assertRaisesRegex(ValueError, "cross-talk"):
            self.trial(leak=True)

    def test_direction(self) -> None:
        with self.assertRaisesRegex(ValueError, "signed motion"):
            self.trial(reverse=True)

    def test_transport(self) -> None:
        radio = []
        data = []
        for ms in range(0, 18000, 4):
            if ms % 20 == 0:
                radio.extend(
                    f"{ms * 19200} {r} {int(2000 <= ms < 16000)}" for r in (1, 2)
                )
            line = f"{(ms + 2) * 19200} {(ms + 2) * 1000000} {(ms + 2) * 19200}"
            if 4000 <= ms < 14000:
                body = b""
                for role in [1, 2] if ms < 12000 else [2]:
                    z = (
                        [0, 0, 0, -256, 0, 256, 0]
                        if role == 1
                        else [0, 0, 0, 0, 256, -256, 0]
                    )[ms // 2000]
                    body += struct.pack(
                        "<BBB H 7h H",
                        21,
                        0,
                        128 + role,
                        1000,
                        0,
                        0,
                        z,
                        0,
                        0,
                        -1024,
                        0,
                        (ms - 4000) // 4,
                    )
                raw = struct.pack("<B3xQB", 90, (ms + 1) * 1000, len(body)) + body
                line += f" {(ms + 1) * 19200}:{raw.hex()}"
            data.append(line)
        with contextlib.redirect_stdout(io.StringIO()):
            check = score["check_input"]
            check(0, 0, radio, data)
            with self.assertRaisesRegex(ValueError, "absent"):
                check(0, 0, radio, data[:1000])
            delayed = data[1000].split()
            data[1000] = " ".join(
                [str(4030 * 19200), "4030000000", str(4030 * 19200), delayed[-1]]
            )
            with self.assertRaisesRegex(ValueError, "stale"):
                check(0, 0, radio, data)
