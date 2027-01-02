#!/usr/bin/python3
# SPDX-License-Identifier: Unlicense
# Adapted from overpressure/packages a78867170d00cbc4cfc6854eb6968813da10eaf3,
# phoenix/pico4-power/powerkey. Frico uses monotonic evdev timestamps.
"""The Phoenix power key.

PICO OS's window manager puts the headset to sleep on a short press (screen off, then the
kernel's suspend) and shuts it down without asking when the key is held 2 s (its resolved
long-press behaviour, factory.long_press_power_off=1). Here a short press suspends
(systemctl suspend: the key wakes the headset again) and a 2 s hold powers off. logind leaves
the key alone (HandlePowerKey=ignore, HandlePowerKeyLongPress=ignore).

    powerkey [--dry-run]
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

KEY_POWER = 116
EV_KEY = 1
EVENT = struct.Struct("qqHHi")  # struct input_event on a 64-bit kernel
EVIOCSCLOCKID = 0x400445A0  # _IOW('E', 0xa0, int) on AArch64
LONG_PRESS_S = 2.0  # PICO OS's config_globalActionsKeyTimeout
SETTLE_S = 1.0  # events this soon after waking belong to the wake-up press
POLL_S = 1.0  # how soon a resume without a key event (the RTC) is noticed
INPUTS = Path("/sys/class/input")
SUSPEND_STATS = Path("/sys/power/suspend_stats")
SUSPENDING = Path("/run/pico4-suspending")  # systemd-suspend.service RuntimeDirectory


def slept() -> float:
    """Return the seconds spent suspended since boot: CLOCK_BOOTTIME counts them, CLOCK_MONOTONIC does not."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()


class SuspendStats:
    """Read kernel suspend success and fail counters; stop reading if unavailable."""

    def __init__(self, root: Path | None = None) -> None:
        """Record ROOT/success and ROOT/fail; probe once on the first read."""
        base = SUSPEND_STATS if root is None else root
        self._paths: tuple[Path, Path] | None = (base / "success", base / "fail")

    def read(self) -> tuple[int, int] | None:
        """Return (success, fail), or None once counters are missing or unreadable."""
        if self._paths is None:
            return None
        try:
            return (
                int(self._paths[0].read_text(encoding="ascii").strip()),
                int(self._paths[1].read_text(encoding="ascii").strip()),
            )
        except (OSError, ValueError):
            self._paths = None
            return None


#: The PMIC's power-on key.
KEY_DEVICE = "pm8941_pwrkey"


def key_device(inputs: Path = INPUTS) -> str | None:
    """Find the PMIC's power-on key among the input devices."""
    for name in sorted(inputs.glob("event*/device/name")):
        if name.read_text(encoding="ascii", errors="replace").strip() == KEY_DEVICE:
            return "/dev/input/" + name.parent.parent.name
    return None


def act(action: str, *, dry_run: bool) -> None:
    """Run systemctl's ACTION (suspend or poweroff), or only report it."""
    print(f"powerkey: {action}", flush=True)
    if not dry_run:
        subprocess.run(["systemctl", action], check=False)


class Key:
    """Turns press/release events into PICO OS's two actions."""

    def __init__(self) -> None:
        """Start with the key released."""
        self.deadline_us: int | None = None

    def event(self, value: int, now: float) -> str | None:
        """Return the action for a key event (1 press, 0 release) at monotonic time now, or None."""
        if value == 1:
            self.deadline_us = round(now * 1_000_000) + int(LONG_PRESS_S * 1_000_000)
        elif value == 0 and self.deadline_us is not None:
            held = round(now * 1_000_000) >= self.deadline_us
            self.deadline_us = None
            return "poweroff" if held else "suspend"
        return None

    def timeout(self, now: float) -> tuple[float | None, str | None]:
        """Return the seconds until a held key becomes a long press (None if not pressed); the action when due."""
        if self.deadline_us is None:
            return None, None
        left = self.deadline_us / 1_000_000 - now
        if left > 0:
            return left, None
        self.deadline_us = None
        return None, "poweroff"


class Waking:
    """The press that woke the headset: key events within SETTLE_S of a resume belong to it.

    A resume is noticed when it happens, also without a key event (the RTC woke it): noticed only
    at the next key event, any later press would count as the wake-up press and be lost.
    """

    def __init__(self, asleep: float, counts: tuple[int, int] | None = None) -> None:
        """Start from ASLEEP (seconds slept since boot) and kernel suspend COUNTS."""
        self.asleep = asleep
        self.counts = counts
        self.awaiting_count = False
        self.quiet_until = 0.0
        self.stale_until = float("-inf")

    def update(
        self,
        now: float,
        asleep: float,
        counts: tuple[int, int] | None = None,
    ) -> bool:
        """Return True when a suspend attempt ended since the last call."""
        attempts = 0
        if counts is not None and self.counts is not None:
            attempts = sum(counts) - sum(self.counts)
        self.counts = counts
        slept_enough = asleep > self.asleep + 0.5
        # timekeeping_resume can precede dpm_save_errno. Consume that one
        # delayed increment without extending quiet or cancelling a fresh hold.
        if attempts > 0 and self.awaiting_count:
            attempts -= 1
            self.awaiting_count = False
        if attempts > 0 or slept_enough:
            self.awaiting_count = counts is not None and attempts == 0
            self.asleep = asleep
            self.quiet_until = max(self.quiet_until, now + SETTLE_S)
            return True
        return False

    def discard_through(self, cutoff: float) -> None:
        """Ignore stale events at or before CUTOFF without assuming suspend resumed."""
        self.stale_until = max(self.stale_until, cutoff)

    def quiet(self, now: float) -> bool:
        """Tell whether key events at NOW are stale or belong to the wake-up press."""
        return now < self.quiet_until or now <= self.stale_until


def main(argv: Sequence[str]) -> int | None:
    """Watch the power key for good."""
    dry_run = "--dry-run" in argv
    path = key_device()
    if path is None:
        print(f"powerkey: no input device {KEY_DEVICE}", file=sys.stderr)
        return 1
    fd = os.open(path, os.O_RDONLY)
    # The default evdev clock is wall time. Never mix that with our timer.
    try:
        fcntl.ioctl(fd, EVIOCSCLOCKID, struct.pack("i", time.CLOCK_MONOTONIC))
        timed = True
    except OSError:
        timed = False
    key = Key()
    stats = SuspendStats()
    waking = Waking(slept(), stats.read())
    while True:
        # Even an expired timer must give a queued short release priority.
        wait = POLL_S
        if key.deadline_us is not None:
            wait = min(wait, max(0.0, key.deadline_us / 1_000_000 - time.monotonic()))
        ready, _, _ = select.select([fd], [], [], wait)
        data = os.read(fd, EVENT.size * 16) if ready else b""
        now = time.monotonic()
        # Sample the oneshot's lifetime BEFORE reading counters. Phoenix can
        # queue both PMIC edges in resume_noirq and thaw us before either
        # counter advances. Once the unit has stopped, publication is complete.
        suspending = SUSPENDING.is_dir()
        if waking.update(now, slept(), stats.read()) or suspending:
            key = Key()
        if suspending:
            continue
        if not ready:
            # A timed wait may have completed before we were scheduled.
            # Only commit after a nonblocking check for a pending release.
            if wait == 0:
                _, action = key.timeout(now)
                if action is not None:
                    act(action, dry_run=dry_run)
            continue
        for i in range(0, len(data) - EVENT.size + 1, EVENT.size):
            sec, usec, etype, code, value = EVENT.unpack_from(data, i)
            if etype != EV_KEY or code != KEY_POWER:
                continue
            stamp = sec + usec / 1_000_000 if timed else now
            if waking.quiet(stamp):
                continue
            action = key.event(value, stamp)
            if action is not None:
                act(action, dry_run=dry_run)
                if action == "suspend":
                    # systemctl suspend queues asynchronously in systemd 257;
                    # discard pre-return events without assuming resume happened.
                    after = time.monotonic()
                    waking.update(after, slept(), stats.read())
                    waking.discard_through(after)
                key = Key()
                break


if __name__ == "__main__":
    sys.exit(main(sys.argv))
