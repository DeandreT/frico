# SPDX-License-Identifier: MIT
import contextlib
import io
import math
from pathlib import Path
import runpy
import struct
import unittest

score = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))
guest = runpy.run_path(str(Path(__file__).with_name("hand_guest.py")))


def pose(degrees: float = 0, speed: float = 0) -> list[float]:
    c, s = math.cos(math.radians(degrees)), math.sin(math.radians(degrees))
    return [c, 0, s, 0, 0, 1, 0, 0, -s, 0, c, 0, 0, 0, 0, 0, math.radians(speed), 0]


class HandTest(unittest.TestCase):
    def test_partial_and_missing_are_distinct(self) -> None:
        fields = " ".join(["0"] * 18)
        line = "100 200 1 2" + "".join(
            f" | {i} 2 {i} 1 1 200 {fields}" for i in range(3)
        )
        short = line.rsplit(" | ", 1)[0]
        failures: list[str] = []
        with contextlib.redirect_stdout(io.StringIO()):
            accepted = score["complete_queries"](
                [line + "\n", short + "\n", line[:-2] + "\n", short], 0, failures
            )
        self.assertEqual(len(accepted), 1)
        self.assertCountEqual(
            failures, ["missing slot", "malformed record", "unterminated record"]
        )

    def test_quit_labels(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            labels = guest["markers"](
                "runtime",
                "Shutting down server after 20 seconds waiting for a foreground app\nSending Quit event to secret\nKilling process secret\n",
            )
        self.assertEqual(
            set(labels),
            {"idle-shutdown", "foreground-wait", "sent-quit", "force-termination"},
        )
        self.assertNotIn("secret", out.getvalue())

    def test_pulse_labels(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            labels = guest["markers"](
                "stdio",
                "Assertion '!e->dead' failed at private/pulse/mainloop.c:42, function mainloop_defer_enable(). Aborting.\n"
                "Assertion 'other' failed at private/pulse/mainloop.c:2, function mainloop_defer_enable().\n"
                "Assertion '!e->dead' failed at private/other.c:2\n",
            )
            runtime = guest["markers"](
                "runtime",
                "AUDIO: Initializing Pulse Audio\nAUDIO: Pulse context ready\nUninitializing Pulse Audio\nFinished cleaning up audio defaults",
            )
        self.assertEqual(
            labels, {"pulse-defer-dead": 1, "pulse-mainloop-assert": 1, "assertion": 1}
        )
        self.assertEqual(
            list(runtime), ["pulse-init", "pulse-ready", "pulse-uninit", "audio-clean"]
        )
        self.assertNotIn("private", out.getvalue())

    def test_attribution(self) -> None:
        confirm = guest["confirmed"]
        self.assertTrue(confirm(50, 50, True))
        self.assertFalse(confirm(50, 51, True))
        self.assertFalse(confirm(50, None, False))
        self.assertFalse(confirm(50, 50, False))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            guest["markers"](
                "stdio",
                "FIXTURE SSC close\nsensitive: double free detected in tcache 2\nSIGABRT",
            )
        self.assertIn("['ssc-close', 'double-free', 'signal']", output.getvalue())
        self.assertNotIn("sensitive", output.getvalue())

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

    def transport(self) -> tuple[list[str], list[str]]:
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
        return radio, data

    def test_bracket_preserves_diagnostics(self) -> None:
        radio, data = self.transport()
        # A single 3 ms bracket, without changing the measurement timestamps.
        fields = data[1600].split()
        fields[2] = str(int(fields[0]) + 57600)
        data[1600] = " ".join(fields)

        def diagnostic() -> None:
            failures: list[str] = []
            rates = score["check_input"](0, 0, radio, data, failures)
            group = [
                (
                    t,
                    1,
                    (1, 2),
                    {
                        0: ((1, 0, 1, 1, 200), pose()),
                        1: ((2, 1, 1, 1, 200), pose((t - 6500) / 32, 31.25)),
                        2: ((2, 2, 1, 1, 200), pose()),
                    },
                )
                for t in range(6500, 7801, 20)
            ]
            score["phase_check"](3, group, (1, 2), rates)
            score["require"](not failures, str(failures))

        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            guest["finish"](True, diagnostic)
        text = output.getvalue()
        self.assertIn("violations 1 first ms 6402", text)
        self.assertIn("40.625 40.625", text)
        self.assertIn("UNQUALIFIED scoring False lifecycle True", text)

    def test_transport(self) -> None:
        radio, data = self.transport()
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
