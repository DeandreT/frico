# SPDX-License-Identifier: MIT
from collections.abc import Sequence
import subprocess as sp
import unittest
from unittest.mock import patch

from evidence import NAME, WSI, Pair, Trace
from pixels import expected
from seat import JSON_PIN, SO_PIN, inventory, launch

INSERT = f'INFO | LAYER: Insert instance layer "{NAME}" (/lib/test)'
SURFACE = WSI + "Made gamescope surface for xid: 0x2a"
CREATE = WSI + "Creating swapchain for xid: 0x2a - oldSwapchain: (nil) - flip: true"
DONE = WSI + "Created swapchain for xid: 0x2a swapchain: 0x123 - imageCount: 3"
REFRESH = WSI + "Swapchain received new refresh cycle: 16.67ms"
CHAIN = "PROBE chain 42 llvmpipe 1"
EVENTS = ["PROBE xid 42", INSERT, SURFACE, CREATE, DONE, CHAIN]


def start(events: Sequence[str] = EVENTS) -> Trace:
    trace = Trace(300)
    for line in events:
        trace.feed(line)
    return trace


def finish(trace: Trace, timings: Sequence[str] = ()) -> str:
    for index in range(2):
        tag = 300 + index
        if trace.feed(f"PROBE frame 42 {index + 1} {tag} 0"):
            trace.acknowledged += 1
        if index < len(timings):
            trace.feed(f"PROBE timing {tag} {timings[index]}")
    return trace.route()


def images(phase: int) -> dict[str, bytes]:
    frame = expected(phase)
    return {"window": b"42 1\n" + frame, "pixmap": b"42 1\n" + frame, "full": frame}


class Evidence(unittest.TestCase):
    def test_namespace(self) -> None:
        trace = Trace(300)
        path = "/overrides/share/vulkan/implicit_layer.d/0-gamescope_wsi.json"
        original = (
            '{"layer":{"name":"' + NAME + '","library_path":"/usr/lib/f.so",'
            '"enable_environment":{"ENABLE_GAMESCOPE_WSI":"1"}}}'
        )
        runtime = original.replace("/usr/lib", "/overrides/lib")
        with (
            patch("seat.digest", side_effect=[JSON_PIN, SO_PIN]),
            patch("seat.Path.read_bytes", return_value=original.encode()),
        ):
            self.assertIsNone(inventory(trace))
        trace.feed(f"INFO: Found manifest file {path} (file version 1.0.0)")
        for pin, content in [
            (SO_PIN, runtime),
            ("bad", runtime),
            (SO_PIN, runtime.replace('"1"', '"0"')),
        ]:
            with (
                patch("seat.digest", side_effect=[JSON_PIN, SO_PIN, pin]),
                patch(
                    "seat.Path.read_bytes",
                    side_effect=[original.encode(), content.encode()],
                ),
            ):
                if pin == SO_PIN and content == runtime:
                    self.assertEqual(str(inventory(trace)), "/overrides/lib/f.so")
                else:
                    with self.assertRaises(ValueError):
                        inventory(trace)

    def test_discrimination(self) -> None:
        self.assertEqual(finish(start([EVENTS[0], CHAIN])), "xcb")
        self.assertEqual(
            finish(start([s.replace("true", "false") for s in EVENTS])), "fallback"
        )
        trace = start()
        trace.feed(REFRESH)
        self.assertTrue(trace.refresh)
        self.assertEqual(finish(trace), "override-requested")
        self.assertEqual(finish(start(), ["300 1"]), "override-requested")
        self.assertEqual(finish(start(), ["300 1", "301 1"]), "override-confirmed")

    def test_missing_or_mismatched(self) -> None:
        for i in range(len(EVENTS)):
            for replacement in (
                "",
                EVENTS[i].replace("0x2a", "0x2b").replace("42", "43"),
            ):
                if replacement == EVENTS[i]:
                    continue
                with self.subTest(i=i, line=replacement), self.assertRaises(ValueError):
                    finish(start([*EVENTS[:i], replacement, *EVENTS[i + 1 :]]))

    def test_failed_creation_and_wrong_fence(self) -> None:
        for line in (
            WSI + "Refusing to make swapchain (unsupported VkFormat)",
            "PROBE error 123",
            REFRESH,
            CHAIN,
        ):
            with self.assertRaises(ValueError):
                start(EVENTS[:4] + [line])
        for line in (
            "PROBE frame 42 1 300 1",
            "PROBE frame 42 1 299 0",
            "PROBE frame 43 1 300 0",
            "PROBE frame 42 2 301 0",
        ):
            with self.assertRaises(ValueError):
                start().feed(line)

    def test_timing(self) -> None:
        for records in (["300 0"], ["299 1"], ["301 1", "300 1"], ["300 1", "300 1"]):
            with self.assertRaises(ValueError):
                finish(start(), records)
        with self.assertRaises(ValueError):
            start().feed("PROBE timing 300 300 1")

    def test_pair(self) -> None:
        for stale in (
            set(),
            {"window"},
            {"pixmap"},
            {"full"},
            {"window", "pixmap", "full"},
        ):
            pair = Pair(300)
            first, second = images(0), images(1)
            pair.capture(300, 42, first)
            for mode in stale:
                second[mode] = first[mode]
            result = pair.capture(301, 42, second)
            self.assertEqual({m for m in result if not result[m]}, stale)
            self.assertEqual(pair.verdict(), ("full" not in stale, not stale))
        for header in (b"43 1\n", b"42 0\n", b""):
            pair = Pair(300)
            pair.capture(300, 42, {**images(0), "pixmap": header + expected(0)})
            pair.capture(301, 42, images(1))
            self.assertEqual(pair.verdict(), (True, False))
        with self.assertRaises(ValueError):
            Pair(302).capture(300, 42, images(0))

    def test_real_pipe_boundary(self) -> None:
        # A disposable process simulates only the sanitized runtime channel.
        real = sp.Popen
        fixture = """
import sys
for phase in (1, 2):
    print('FRAME', sys.argv[1], phase, 42, 9, 1, 1, 'true', flush=True)
    assert input() == '300:' + str(phase)
print('END 300 override-confirmed 1 2 1')
"""

        def run(tag: int, stale: str) -> bool:
            def sample(mode: str) -> bytes:
                if mode == "id":
                    return b"42"
                index = counts[mode]
                counts[mode] += 1
                return images(0 if mode == stale else index)[mode]

            counts: dict[str, int] = {"window": 0, "pixmap": 0, "full": 0}

            def fake(*args: object, **kwargs: object) -> sp.Popen[str]:
                return real(
                    ["python3", "-B", "-c", fixture, str(tag)],
                    text=True,
                    stdin=sp.PIPE,
                    stdout=sp.PIPE,
                    stderr=sp.DEVNULL,
                )

            choice = {
                "GAMESCOPE_WAYLAND_DISPLAY": "gamescope-0",
                "ENABLE_GAMESCOPE_WSI": "1",
            }
            with (
                patch("seat.manager", return_value=choice),
                patch("seat.identity", return_value="1:2"),
                patch("seat.Path.is_socket", return_value=True),
                patch("seat.sp.Popen", fake),
                patch("seat.time.sleep"),
                patch("seat.sample", sample),
            ):
                return launch(300, "inherited", "test", choice, "1:2")

        self.assertTrue(run(300, ""))
        self.assertFalse(run(300, "pixmap"))
        self.assertFalse(run(300, "full"))
        with self.assertRaises(ValueError):
            run(298, "")
