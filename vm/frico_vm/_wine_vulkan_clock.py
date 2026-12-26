# SPDX-License-Identifier: MIT
"""#353 only: monotonic host windows, including launch, boot and server drains."""

from __future__ import annotations

import os
from pathlib import Path
import selectors
import signal
import subprocess
import time
from typing import IO

from . import guest_fex_wine as w
from .guest_gamescope import SmokeError, require

# Never carry unused time into another workload. Failure can enter cleanup
# once, but cannot restart it or extend the 630-second absolute deadline.
WINDOWS = (b"positive", b"missing-ICD", b"missing-bridge", b"shutdown")
SECONDS = (300, 150, 150, 30)
WALL_SECONDS = sum(SECONDS)


class Timeline:
    def __init__(self, start: float, observations: IO[bytes]) -> None:
        self.start = start
        self.observations = observations
        self.index = 0
        self.end = start + SECONDS[0]
        self.failed = False
        self.count = 0
        self.record(start, b"start positive")

    def record(self, now: float, line: bytes) -> None:
        require(self.count < 128 and len(line) <= 256, "timing_limit")
        self.observations.write(
            f"{(now - self.start) * 1000:.3f}ms remaining_ms={max(0, self.end - now) * 1000:.3f} ".encode()
            + line
            + b"\n"
        )
        self.observations.flush()
        self.count += 1

    def observe(self, now: float, line: bytes) -> None:
        require(now < self.end, "phase_timeout")
        if line.startswith(b"window: "):
            target = line.removeprefix(b"window: ")
            if target == b"failure":
                require(self.index < 3, "repeated_cleanup")
                self.failed = True
                self.index = 3
            else:
                require(
                    not self.failed
                    and self.index < 3
                    and target == WINDOWS[self.index + 1],
                    "window_order",
                )
                self.index += 1
            self.end = min(self.start + WALL_SECONDS, now + SECONDS[self.index])
        if line.startswith((b"window: ", b"time: ", b"phase: ", b"PE: failure")):
            self.record(now, line)


def capture(
    guest: Path, evidence: IO[bytes], observations: IO[bytes]
) -> tuple[int, bytes]:
    cmd = w.command(guest)
    timeline = Timeline(time.monotonic(), observations)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    log = bytearray()
    cursor = 0
    assert proc.stdout is not None
    try:
        timeline.observe(time.monotonic(), b"time: host launcher spawned")
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = timeline.end - time.monotonic()
                require(remaining > 0 and selector.select(remaining), "phase_timeout")
                left = w.CONSOLE_LIMIT - len(log)
                chunk = os.read(proc.stdout.fileno(), min(32768, left + 1))
                # Timestamp receipt of the terminating newline, before evidence I/O.
                received = time.monotonic()
                if not chunk:
                    break
                evidence.write(chunk[:left])
                evidence.flush()
                require(len(chunk) <= left, "console_limit")
                log.extend(chunk)
                while (stop := log.find(b"\n", cursor)) >= 0:
                    timeline.observe(received, bytes(log[cursor:stop]).rstrip(b"\r"))
                    cursor = stop + 1
        status = proc.wait(timeout=max(0, timeline.end - time.monotonic()))
        timeline.observe(time.monotonic(), b"time: host launcher reaped")
        require(timeline.index == 3 and not timeline.failed, "guest_phase_failure")
        return status, bytes(log)
    except subprocess.TimeoutExpired as exc:
        raise SmokeError("phase_timeout") from exc
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=3)
        proc.stdout.close()
        timeline.record(
            time.monotonic(),
            f"stop window={WINDOWS[timeline.index].decode()} exit={proc.returncode}".encode(),
        )
