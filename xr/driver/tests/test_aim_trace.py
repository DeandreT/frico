# SPDX-License-Identifier: MIT
from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import struct
import unittest

t = runpy.run_path(str(Path(__file__).with_name("aim_trace.py")))
MS = 19200


def packet(index: int, skew: int = 0, wrong: bool = False) -> str:
    tick = (4001 + 4 * index) * MS
    raw = bytearray(13)
    raw[0:2] = b"\x5a\x01"
    raw[4:12] = (tick * 10 // 192).to_bytes(8, "little")
    for hand in [1, 2] if index < 2000 else [2]:
        z = 0
        if hand == 1:
            z = -256 if 500 <= index < 1000 else 256 if index >= 1500 else 0
        elif index < 2000:
            z = 256 if 1000 <= index < 1500 else -256 if index >= 1500 else 0
        raw.extend(
            struct.pack(
                "<BBBH7hH",
                21,
                0,
                128 + hand,
                1000,
                0,
                0,
                z + int(wrong),
                0,
                0,
                -1024,
                0,
                index,
            )
        )
    raw[12] = len(raw) - 13
    return f"{tick} {tick * 10000 // 192 + skew} {tick} {tick}:{raw.hex()}\n"


class AimTraceTest(unittest.TestCase):
    def test_right_continues(self) -> None:
        with redirect_stdout(io.StringIO()):
            left, right = t["packets"]((packet(i) for i in range(2101)), 0)
        self.assertEqual(t["latest"](left, 12200 * MS), (204, False, -256))
        self.assertEqual(t["latest"](right, 12200 * MS), (4, True, 0))
        self.assertEqual(t["latest"](right, 12600 * MS), (200, False, 0))
        self.assertEqual(t["latest"](right, 11001 * MS), (1, True, 256))

    def test_clock_and_malformed(self) -> None:
        for row in (
            packet(1, 3000000),
            packet(1, wrong=True),
            packet(1)[:-1],
            packet(2),
        ):
            with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
                t["packets"]([packet(0), row], 0)

    def test_distinct_gates(self) -> None:
        self.assertTrue(t["crossed"](0, 11999 * MS, 12000 * MS))
        self.assertFalse(t["crossed"](0, 11998 * MS, 11999 * MS))

        def gate(now: int, dual: int) -> list[str]:
            reasons: list[str] = t["gates"](
                0, [0, 0, now * MS, dual * MS, now * MS, 1, 0, 0]
            )
            return reasons

        self.assertEqual(gate(11000, 10950), [])
        self.assertEqual(gate(11000, 10949), ["stale-dual"])
        self.assertEqual(gate(12000, 11997), ["outside-turn"])
        self.assertEqual(gate(12200, 11997), ["stale-dual", "outside-turn"])

    def test_raw_and_ordinal(self) -> None:
        self.assertTrue(t["restriction"](0, [1, 0]))
        self.assertTrue(t["restriction"](1, [0, 0]))
        self.assertFalse(t["restriction"](0, [0, 0]))
        self.assertEqual(
            t["raw_reasons"](1, [1, 1, 2, 1, 0, 1, 201, 0], False),
            ["invalid", "result"],
        )
        self.assertEqual(
            t["raw_reasons"](2, [3, 2, -1, 1, 1, 1, 200, 0], False), ["changed"]
        )

    def test_early_quit(self) -> None:
        with redirect_stdout(io.StringIO()):
            self.assertFalse(
                t["report"](
                    0, [("quit", 1, 2, [0] * 8), ("shutdown", 3, 4, [0] * 8)], ([], [])
                )
            )
            with self.assertRaises(ValueError):
                t["report"](0, [("update", 2, 1, [0] * 8)], None)

    def test_right_first_brackets(self) -> None:
        events = []

        def baseline(at: int, mask: int) -> None:
            dual = min(at, 11997 * MS)
            events.append(("base", at, at, [at, at, at, dual, at, 1, mask, 0]))
            for slot in range(3):
                good = bool(mask & (1 << slot))
                events.append(
                    (
                        "raw",
                        at,
                        at,
                        [
                            slot,
                            slot,
                            2 if slot else 1,
                            1,
                            int(good),
                            1,
                            200 if good else 201,
                            0,
                        ],
                    )
                )

        for i in range(6):
            at = (10001 + i * 40) * MS
            events.append(("update", at, at, [0] * 8))
            baseline(at, 15)
        events.append(("aim", 10202 * MS, 12201 * MS, [1, 0, 0, 1, 1, 1, 1, 200]))
        baseline(12201 * MS, 5)
        events.append(("origin", 12202 * MS, 12203 * MS, [0, 0, 1, 0, 0, 0, 0, 0]))
        events.append(("quit", 12204 * MS, 12205 * MS, [0] * 8))
        out = io.StringIO()
        with redirect_stdout(out):
            history = t["packets"]((packet(i) for i in range(2101)), 0)
            self.assertFalse(t["report"](0, events, history))
        for text in (
            "crossed-turn",
            "outside-turn",
            "stale-dual",
            "invalid",
            "'origin': 1",
            "'post': 1",
        ):
            self.assertIn(text, out.getvalue())
