# SPDX-License-Identifier: MIT
"""Generated evidence only. No manager, clock or file access."""

from datetime import datetime, timezone
from enum import Enum
import re
from typing import NamedTuple

from xr.driver.tests.frame_bootstrap import HEADER, LIMIT, RULES, STAMP

SELECTOR = "/usr/share/deckard/select_steamvr.sh"
LAUNCH = (SELECTOR, "bin/linuxarm64/vrstartup")


class Phase(Enum):
    PRE = "ExecStartPre"
    STOP = "ExecStop"


class Response(Enum):
    TIMEOUT = "response-timeout"
    READ_FAILED = "response-read-failed"
    INVALID = "invalid-response"
    SUCCESS = "connected"


class Command(NamedTuple):
    phase: Phase
    path: str
    argv: tuple[str, ...]
    ignore_failure: bool
    start_us: int
    start_mono_us: int
    end_us: int
    end_mono_us: int
    pid: int
    code: int
    status: int


class Generation(NamedTuple):
    boot: bytes
    invocation: bytes


class Clock(NamedTuple):
    # Supplied bounds on realtime minus monotonic over the entire observation.
    zone: str | None
    low_us: int
    high_us: int
    continuous: bool


class Source(NamedTuple):
    # One fresh, complete vrclient_vrstartup.txt, including all header boundaries.
    generation: Generation
    data: bytes
    complete: bool
    stable: bool
    rotated: bool


Result = tuple[tuple[Phase, Response], ...]


def _commands(rows: tuple[Command, ...], clock: Clock) -> dict[int, Command]:
    if len(rows) > 32 or any(not isinstance(r.phase, Phase) for r in rows):
        raise ValueError
    result: dict[int, Command] = {}
    previous = previous_mono = 0
    for phase in Phase:
        if sum(r.phase == phase for r in rows) > 16:
            raise ValueError
        # Other packaged pre-start commands are unrelated.
        (row,) = [
            r
            for r in rows
            if r.phase == phase and (r.path == SELECTOR or r.argv[:1] == (SELECTOR,))
        ]
        args = LAUNCH if phase == Phase.PRE else (*LAUNCH, "-shutdown")
        if row.path != SELECTOR or row.argv != args or row.ignore_failure is not False:
            raise ValueError
        fields = row[4:]
        if any(type(n) is not int or not 0 <= n < 2**64 for n in fields):
            raise ValueError
        if phase == Phase.STOP and not any(fields):
            continue  # Unexecuted stop slot, e.g. after failed preparation.
        if not (
            0 < row.pid < 2**31
            and sum(r.pid == row.pid for r in rows) == 1
            and row.code in (1, 2, 3)
            and (row.status <= 255 if row.code == 1 else 1 <= row.status <= 64)
            and previous < row.start_us < row.end_us
            and previous_mono < row.start_mono_us < row.end_mono_us
            and clock.low_us <= row.start_us - row.start_mono_us <= clock.high_us
            and clock.low_us <= row.end_us - row.end_mono_us <= clock.high_us
        ):
            raise ValueError
        if phase == Phase.STOP:
            pre = next(iter(result.values()))
            if (pre.code, pre.status) != (1, 0):
                raise ValueError
        result[row.pid] = row
        previous, previous_mono = row.end_us, row.end_mono_us
    return result


def _stamp(date: str, fraction: str) -> tuple[int, int]:
    # The generated fixture supports English UTC only, with no local TZ fallback.
    dt = datetime.strptime(date, "%a %b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
    if dt.strftime("%a") != date[:3]:
        raise ValueError
    quantum = {3: 1000, 4: 100, 5: 10, 6: 1}[len(fraction)]
    return int(dt.timestamp()) * 1_000_000 + int(fraction) * quantum, quantum


def classify(
    before: Generation,
    after: Generation,
    rows: tuple[Command, ...],
    clock: Clock | None,
    source: Source,
) -> Result | None:
    """Return ordered classes or unknown. Assumes successful selector exec keeps PID."""
    data = source.data
    if not (
        before == after
        and all(type(v) is bytes and len(v) == 16 and any(v) for v in before)
        and source.generation == before
        and source.complete is True
        and source.stable is True
        and source.rotated is False
        and clock is not None
        and clock.zone == "UTC"
        and clock.continuous is True
        and type(clock.low_us) is type(clock.high_us) is int
        and 0 <= clock.high_us - clock.low_us <= 5000  # #777 fixture spread
        and type(data) is bytes
        and len(data) <= LIMIT
        and data.endswith(b"\n")
        and b"\0" not in data
    ):
        return None
    try:
        commands = _commands(rows, clock)
        current = None
        seen: set[int] = set()
        events: list[tuple[Phase, Response]] = []
        previous = 0
        segment_has_body = False
        for line in data[:-1].decode("ascii").split("\n"):
            if len(line) > 4096 or not line.isprintable():
                return None
            match = STAMP.fullmatch(line)
            if not match:
                return None
            date, fraction, body = match.groups()
            wall, q = _stamp(date, fraction)
            header = HEADER.fullmatch(body)
            if header:
                pid = int(header[2])
                if (
                    header[1] != "vrstartup"
                    or not re.fullmatch(r"\d+(?:\.\d+)*", body.split()[1])
                    or pid in seen
                    or pid not in commands
                    or (current is not None and not segment_has_body)
                ):
                    return None
                current = commands[pid]
                seen.add(pid)
                segment_has_body = False
            elif not body or "startup with PID=" in body:
                return None
            else:
                segment_has_body = True
            if not current or not (
                previous <= wall
                and current.start_us < wall - q
                and wall + q < current.end_us
                and current.start_mono_us < wall - q - clock.high_us
                and wall + q - clock.low_us < current.end_mono_us
            ):
                return None
            previous = wall
            for response in Response:
                if re.fullmatch(RULES["vrclient_vrstartup"][response.value], body):
                    events.append((current.phase, response))
                    if len(events) + len(seen) > 96:
                        return None
        if seen != commands.keys() or not segment_has_body or not events:
            return None
        return tuple(events)
    except (ValueError, OverflowError, OSError):
        return None
