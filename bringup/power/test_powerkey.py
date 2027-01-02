# SPDX-License-Identifier: MIT
"""Exercise the staged helper's event loop with inert input and actions."""

from __future__ import annotations

from collections.abc import Callable
from configparser import ConfigParser
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HELPER = Path(__file__).with_name("powerkey.py")


def event(us: int, value: int, code: int = 116) -> bytes:
    return struct.pack("qqHHi", *divmod(us, 1_000_000), 1, code, value)


class _FakeStats:
    def __init__(self, reader: Callable[[], tuple[int, int] | None]) -> None:
        self._reader = reader

    def read(self) -> tuple[int, int] | None:
        return self._reader()


class PowerKeyTests(unittest.TestCase):
    def watch(
        self,
        *reads: tuple[float, bytes],
        resume: float | None = None,
        timed: bool = True,
        slept_at: Callable[[float], float] | None = None,
        counts_at: Callable[[float], tuple[int, int] | None] | None = None,
        suspending_at: Callable[[float], bool] = lambda _: False,
        on_act: Callable[[str, dict[str, object]], None] | None = None,
    ) -> list[str]:
        main = runpy.run_path(str(HELPER))["main"]
        actions: list[str] = []
        batches = iter(reads)
        state: dict[str, object] = {
            "now": 0.0,
            "data": b"",
            "asleep": 0.0,
        }

        def current_now() -> float:
            value = state["now"]
            assert isinstance(value, float)
            return value

        def wait(
            readers: list[int], writers: list[int], errors: list[int], delay: float
        ) -> tuple[list[int], list[int], list[int]]:
            self.assertTrue(0 <= delay <= 1)
            now, data = next(batches)
            state["now"] = float(now)
            state["data"] = data
            return (readers if data else [], [], [])

        def act(action: str, *, dry_run: bool) -> None:
            self.assertTrue(dry_run)
            actions.append(action)
            if on_act is not None:
                on_act(action, state)

        def read_slept() -> float:
            if slept_at is not None:
                return slept_at(current_now())
            if resume is not None and current_now() >= resume:
                return 10.0
            asleep = state["asleep"]
            assert isinstance(asleep, float)
            return asleep

        def read_counts() -> tuple[int, int] | None:
            if counts_at is not None:
                return counts_at(current_now())
            return None

        ioctl = Mock(side_effect=None if timed else OSError())
        with (
            patch.dict(
                main.__globals__,
                key_device=lambda: "fixture",
                act=act,
                slept=read_slept,
                SuspendStats=lambda: _FakeStats(read_counts),
                SUSPENDING=SimpleNamespace(is_dir=lambda: suspending_at(current_now())),
                os=SimpleNamespace(
                    open=lambda *_: 7,
                    O_RDONLY=0,
                    read=lambda *_: state["data"],
                ),
                fcntl=SimpleNamespace(ioctl=ioctl),
                select=SimpleNamespace(select=wait),
                time=SimpleNamespace(
                    monotonic=current_now, CLOCK_MONOTONIC=time.CLOCK_MONOTONIC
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
        # A genuine tap at monotonic 0.0 must not be treated as stale.
        self.assertEqual(
            self.watch((0.1, event(0, 1) + event(100_000, 0))),
            ["suspend"],
        )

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

    def test_same_batch_double_tap_and_trailing_press(self) -> None:
        double_tap = (
            event(10_000_000, 1)
            + event(10_100_000, 0)
            + event(10_200_000, 1)
            + event(10_300_000, 0)
        )
        trailing_press = (
            event(10_000_000, 1) + event(10_100_000, 0) + event(10_200_000, 1)
        )
        hold_then_tap = (
            event(10_000_000, 1)
            + event(12_000_000, 0)
            + event(12_100_000, 1)
            + event(12_200_000, 0)
        )

        def async_queue(action: str, state: dict[str, object]) -> None:
            if action == "suspend":
                now = state["now"]
                assert isinstance(now, float)
                state["now"] = now + 0.02

        def sync_resume(action: str, state: dict[str, object]) -> None:
            if action == "suspend":
                now = state["now"]
                asleep = state["asleep"]
                assert isinstance(now, float) and isinstance(asleep, float)
                state["now"] = now + 1.2
                state["asleep"] = asleep + 10.0

        def sync_abort(action: str, state: dict[str, object]) -> None:
            if action == "suspend":
                now = state["now"]
                assert isinstance(now, float)
                state["now"] = now + 2.5

        self.assertEqual(
            self.watch((10.3, double_tap), on_act=async_queue), ["suspend"]
        )
        self.assertEqual(
            self.watch((10.3, double_tap), on_act=sync_resume), ["suspend"]
        )
        self.assertEqual(
            self.watch(
                (10.2, trailing_press),
                (12.7, b""),
                (12.7, b""),
                on_act=sync_abort,
            ),
            ["suspend"],
        )
        # An orphaned release for the discarded trailing press is also ignored.
        self.assertEqual(
            self.watch(
                (10.2, trailing_press),
                (10.4, event(10_350_000, 0)),
                on_act=async_queue,
            ),
            ["suspend"],
        )
        self.assertEqual(self.watch((12.2, hold_then_tap)), ["poweroff"])

    def test_counter_only_resume_and_aborted_suspend(self) -> None:
        for label, slept_delta, resumed_counts in (
            ("s2idle_zero_delta", 0.0, (1, 0)),
            ("short_sleep", 0.35, (1, 0)),
            ("aborted_suspend", 0.0, (0, 1)),
        ):
            with self.subTest(label=label):
                # Wake press queued right after resume is suppressed; fresh tap works.
                self.assertEqual(
                    self.watch(
                        (10.0, event(10_000_000, 1)),
                        (11.0, event(11_020_000, 1) + event(11_100_000, 0)),
                        (12.1, event(12_100_000, 1) + event(12_200_000, 0)),
                        slept_at=lambda now, d=slept_delta: d if now >= 11.0 else 0.0,
                        counts_at=lambda now, c=resumed_counts: (
                            c if now >= 11.0 else (0, 0)
                        ),
                    ),
                    ["suspend"],
                )
                # Old release arriving after counter-only resume cancels prior press.
                self.assertEqual(
                    self.watch(
                        (10.0, event(10_000_000, 1)),
                        (11.0, b""),
                        (12.5, event(12_500_000, 0)),
                        slept_at=lambda now, d=slept_delta: d if now >= 11.0 else 0.0,
                        counts_at=lambda now, c=resumed_counts: (
                            c if now >= 11.0 else (0, 0)
                        ),
                    ),
                    [],
                )

                # Wake press whose down arrives just before counter update is cancelled at release.
                self.assertEqual(
                    self.watch(
                        (11.0, event(11_000_000, 1)),
                        (11.1, event(11_100_000, 0)),
                        slept_at=lambda now, d=slept_delta: d if now >= 11.0 else 0.0,
                        counts_at=lambda now, c=resumed_counts: (
                            c if now >= 11.1 else (0, 0)
                        ),
                    ),
                    [],
                )

        # Counter-detected long sleep syncs clock baseline so next poll does not re-quiet.
        self.assertEqual(
            self.watch(
                (11.0, b""),
                (12.1, event(12_100_000, 1) + event(12_200_000, 0)),
                slept_at=lambda now: 10.0 if now >= 11.0 else 0.0,
                counts_at=lambda now: (1, 0) if now >= 11.0 else (0, 0),
            ),
            ["suspend"],
        )

    def test_async_suspend_return_does_not_assume_resumed(self) -> None:
        def async_queue(action: str, state: dict[str, object]) -> None:
            if action == "suspend":
                now = state["now"]
                assert isinstance(now, float)
                state["now"] = now + 0.02

        # If systemctl suspend returns asynchronously without suspending yet,
        # stale pre-return queued events are dropped while fresh taps and holds work.
        self.assertEqual(
            self.watch(
                (10.1, event(10_000_000, 1) + event(10_100_000, 0)),
                (10.2, event(10_050_000, 1) + event(10_110_000, 0)),
                (10.5, event(10_400_000, 1) + event(10_500_000, 0)),
                counts_at=lambda _: (0, 0),
                on_act=async_queue,
            ),
            ["suspend", "suspend"],
        )
        # Fresh 2 s hold immediately after async return (e.g. inhibited suspend) powers off.
        self.assertEqual(
            self.watch(
                (10.1, event(10_000_000, 1) + event(10_100_000, 0)),
                (10.4, event(10_400_000, 1)),
                (12.4, b""),
                (12.4, b""),
                counts_at=lambda _: (0, 0),
                on_act=async_queue,
            ),
            ["suspend", "poweroff"],
        )
        # When async-queued suspend later completes (short sleep), wake press is suppressed.
        self.assertEqual(
            self.watch(
                (10.1, event(10_000_000, 1) + event(10_100_000, 0)),
                (11.1, b""),
                (11.8, event(11_700_000, 1) + event(11_800_000, 0)),
                (13.0, event(13_000_000, 1) + event(13_100_000, 0)),
                slept_at=lambda now: 0.2 if now >= 11.8 else 0.0,
                counts_at=lambda now: (1, 0) if now >= 11.8 else (0, 0),
                on_act=async_queue,
            ),
            ["suspend", "suspend"],
        )

        # Synchronous return without counters still drops queued pre-return wake events.
        def sync_no_delta(action: str, state: dict[str, object]) -> None:
            if action == "suspend":
                now = state["now"]
                assert isinstance(now, float)
                state["now"] = now + 1.1

        self.assertEqual(
            self.watch(
                (10.1, event(10_000_000, 1) + event(10_100_000, 0)),
                (11.2, event(10_500_000, 1) + event(10_600_000, 0)),
                (11.5, event(11_400_000, 1) + event(11_500_000, 0)),
                on_act=sync_no_delta,
            ),
            ["suspend", "suspend"],
        )

    def test_suspend_service_marker(self) -> None:
        unit = ConfigParser()
        unit.read(
            Path(__file__).parent
            / "overlay/usr/lib/systemd/system/systemd-suspend.service.d/50-pico4-powerkey.conf"
        )
        self.assertEqual(
            Path("/run") / unit["Service"]["RuntimeDirectory"],
            runpy.run_path(str(HELPER))["SUSPENDING"],
        )

    def test_thaw_before_counter_publication(self) -> None:
        request = (10.1, event(10_000_000, 1) + event(10_100_000, 0))
        # pm8941_pwrkey_irq can synthesize both edges before userspace thaws.
        irq = (11.0, event(10_999_990, 1) + event(10_999_991, 0))
        for result in ((1, 0), (0, 1), None):
            with self.subTest(result=result):
                self.assertEqual(
                    self.watch(
                        request,
                        irq,
                        (11.01, b""),
                        (12.2, event(12_100_000, 1)),
                        (14.1, b""),
                        (14.1, b""),
                        suspending_at=lambda t: 10.9 <= t < 11.01,
                        counts_at=lambda t, c=result: c if t >= 11.01 else (0, 0),
                    ),
                    ["suspend", "poweroff"],
                )
                # Timer already expired at thaw, including the zero-time poll.
                self.assertEqual(
                    self.watch(
                        request,
                        (10.4, event(10_400_000, 1)),
                        (12.4, b""),
                        (12.401, b""),
                        (12.41, b""),
                        (13.6, event(13_500_000, 1) + event(13_600_000, 0)),
                        suspending_at=lambda t: 12.401 <= t < 12.41,
                        counts_at=lambda t, c=result: c if t >= 12.41 else (0, 0),
                    ),
                    ["suspend", "suspend"],
                )

    def test_clock_before_counter_settles_once(self) -> None:
        for duration, action in ((1_999_999, "suspend"), (2_000_000, "poweroff")):
            with self.subTest(duration=duration):
                self.assertEqual(
                    self.watch(
                        (11.0, b""),
                        (12.0, b""),
                        (12.1, event(12_000_000, 1)),
                        (14.1, b""),
                        (14.1, event(12_000_000 + duration, 0)),
                        resume=11.0,
                        suspending_at=lambda t: t == 11.0,
                        counts_at=lambda t: (int(t >= 12.0), 0),
                    ),
                    [action],
                )
        # A second attempt in the same polling interval still cancels input.
        self.assertEqual(
            self.watch(
                (11.0, b""),
                (12.1, event(12_000_000, 1) + event(12_100_000, 0)),
                resume=11.0,
                counts_at=lambda t: (1, 1) if t >= 12 else (0, 0),
            ),
            [],
        )

    def test_failed_request_without_kernel_attempt(self) -> None:
        # Failure before writing /sys/power/state leaves both counts unchanged.
        self.assertEqual(
            self.watch(
                (10.1, event(10_000_000, 1) + event(10_100_000, 0)),
                (10.2, b""),
                (10.4, event(10_300_000, 1) + event(10_400_000, 0)),
                suspending_at=lambda t: t == 10.2,
                counts_at=lambda _: (0, 0),
            ),
            ["suspend", "suspend"],
        )

    def test_suspend_stats_reader_and_clock_fallback(self) -> None:
        mod = runpy.run_path(str(HELPER))
        suspend_stats = mod["SuspendStats"]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing counters disable once without repeated reads or exceptions.
            missing = suspend_stats(root / "absent")
            self.assertIsNone(missing.read())
            with patch.object(Path, "read_text", side_effect=AssertionError("reread")):
                self.assertIsNone(missing.read())

            # Readable counters report updates until malformed/unreadable, then disable.
            (root / "success").write_text("2\n", encoding="ascii")
            (root / "fail").write_text("1\n", encoding="ascii")
            reader = suspend_stats(root)
            self.assertEqual(reader.read(), (2, 1))
            (root / "success").write_text("3\n", encoding="ascii")
            self.assertEqual(reader.read(), (3, 1))
            (root / "fail").write_text("bad\n", encoding="ascii")
            self.assertIsNone(reader.read())
            with patch.object(Path, "read_text", side_effect=AssertionError("reread")):
                self.assertIsNone(reader.read())

            # Real SuspendStats wired through main() suppresses a zero-delta counter resume.
            (root / "success").write_text("0\n", encoding="ascii")
            (root / "fail").write_text("0\n", encoding="ascii")
            main = mod["main"]
            actions: list[str] = []
            steps = iter(
                [
                    (11.0, event(11_020_000, 1) + event(11_100_000, 0), 1),
                    (12.2, event(12_200_000, 1) + event(12_300_000, 0), 1),
                ]
            )
            now = 0.0
            data = b""

            def wait(
                readers: list[int],
                writers: list[int],
                errors: list[int],
                delay: float,
            ) -> tuple[list[int], list[int], list[int]]:
                nonlocal now, data
                self.assertTrue(0 <= delay <= 1)
                now, data, success = next(steps)
                (root / "success").write_text(f"{success}\n", encoding="ascii")
                return (readers if data else [], [], [])

            with (
                patch.dict(
                    main.__globals__,
                    SUSPEND_STATS=root,
                    SUSPENDING=root / "inactive",
                    key_device=lambda: "fixture",
                    act=lambda action, *, dry_run: actions.append(action),
                    slept=lambda: 0.0,
                    os=SimpleNamespace(
                        open=lambda *_: 7, O_RDONLY=0, read=lambda *_: data
                    ),
                    fcntl=SimpleNamespace(ioctl=Mock()),
                    select=SimpleNamespace(select=wait),
                    time=SimpleNamespace(
                        monotonic=lambda: now, CLOCK_MONOTONIC=time.CLOCK_MONOTONIC
                    ),
                ),
                self.assertRaises(StopIteration),
            ):
                main(["--dry-run"])
            self.assertEqual(actions, ["suspend"])

        # Mid-run counter failure falls back to the monotonic/boottime clock delta.
        reads_seen = 0

        def flaky_counts(_: float) -> tuple[int, int] | None:
            nonlocal reads_seen
            reads_seen += 1
            return (0, 0) if reads_seen == 1 else None

        self.assertEqual(
            self.watch(
                (10.0, event(10_000_000, 1)),
                (11.0, event(11_050_000, 1) + event(11_100_000, 0)),
                (12.2, event(12_200_000, 1) + event(12_300_000, 0)),
                resume=11.0,
                counts_at=flaky_counts,
            ),
            ["suspend"],
        )


if __name__ == "__main__" and len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
    HELPER = Path(sys.argv.pop(1))

if __name__ == "__main__":
    unittest.main()
