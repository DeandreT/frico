# SPDX-License-Identifier: MIT
"""Exercise the staged helper's event loop with inert input and actions."""

from pathlib import Path
import runpy
import struct
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HELPER = Path(__file__).with_name("powerkey.py")


def event(us: int, value: int, code: int = 116) -> bytes:
    return struct.pack("qqHHi", *divmod(us, 1_000_000), 1, code, value)


class PowerKeyTests(unittest.TestCase):
    def watch(
        self,
        *reads: tuple[float, bytes],
        resume: float | None = None,
        timed: bool = True,
    ) -> list[str]:
        main = runpy.run_path(str(HELPER))["main"]
        actions: list[str] = []
        batches = iter(reads)
        now = 0.0
        data = b""

        def wait(
            readers: list[int], writers: list[int], errors: list[int], delay: float
        ) -> tuple[list[int], list[int], list[int]]:
            nonlocal now, data
            self.assertTrue(0 <= delay <= 1)
            now, data = next(batches)
            return (readers if data else [], [], [])

        def act(action: str, *, dry_run: bool) -> None:
            self.assertTrue(dry_run)
            actions.append(action)

        ioctl = Mock(side_effect=None if timed else OSError())
        with (
            patch.dict(
                main.__globals__,
                key_device=lambda: "fixture",
                act=act,
                slept=lambda: 10 if resume is not None and now >= resume else 0,
                os=SimpleNamespace(open=lambda *_: 7, O_RDONLY=0, read=lambda *_: data),
                fcntl=SimpleNamespace(ioctl=ioctl),
                select=SimpleNamespace(select=wait),
                time=SimpleNamespace(
                    monotonic=lambda: now, CLOCK_MONOTONIC=time.CLOCK_MONOTONIC
                ),
            ),
            self.assertRaises(StopIteration),
        ):
            main(["--dry-run"])
        ioctl.assert_called_once_with(
            7, 0x400445A0, struct.pack("i", time.CLOCK_MONOTONIC)
        )
        return actions

    def test_release_first_and_queued(self) -> None:
        start = 10_123_456
        down = event(start, 1)
        for duration, action in (
            (1_999_999, "suspend"),
            (2_000_000, "poweroff"),
            (2_000_001, "poweroff"),
        ):
            up = event(start + duration, 0)
            with self.subTest(duration=duration):
                self.assertEqual(self.watch((15, down + up)), [action])
                self.assertEqual(self.watch((15, down), (15, up)), [action])
                self.assertEqual(self.watch((10.2, down), (15, up)), [action])

    def test_timeout_first_and_repeat(self) -> None:
        self.assertEqual(
            self.watch((10, event(10_000_000, 1)), (12, b""), (12, b"")),
            ["poweroff"],
        )
        self.assertEqual(
            self.watch(
                (10, event(10_000_000, 1)),
                (11, event(11_000_000, 2)),
                (12, b""),
                (12, b""),
                (14, event(14_000_000, 0)),
            ),
            ["poweroff"],
        )

    def test_ignore_other_keys_and_unmatched_release(self) -> None:
        self.assertEqual(
            self.watch((10, event(9_000_000, 1, 115) + event(10_000_000, 0))), []
        )

    def test_resume_cancels_hold_and_suppresses_queued_wake(self) -> None:
        self.assertEqual(
            self.watch((10, event(10_000_000, 1)), (12, b""), (12, b""), resume=12),
            [],
        )
        self.assertEqual(
            self.watch(
                (10, event(10_000_000, 1)),
                (11, b""),
                (14, event(11_100_000, 1) + event(11_300_000, 0)),
                (15, event(15_000_000, 1) + event(15_100_000, 0)),
                resume=11,
            ),
            ["suspend"],
        )

    def test_clock_unavailable_ignores_wall_time(self) -> None:
        self.assertEqual(
            self.watch(
                (10, event(1_800_000_000_000_000, 1)),
                (10.3, event(1_800_000_010_000_000, 0)),
                timed=False,
            ),
            ["suspend"],
        )


if __name__ == "__main__" and len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
    HELPER = Path(sys.argv.pop(1))

if __name__ == "__main__":
    unittest.main()
