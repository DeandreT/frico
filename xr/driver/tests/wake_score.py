# SPDX-License-Identifier: MIT
"""Check generated stimuli and summarize paired public observations in guest RAM."""

from collections import Counter
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from itertools import pairwise
import math
from pathlib import Path
import runpy
import struct

# The guest runs under python -I. Keep the original raw slot decoder.
decode = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))["decode"]
HZ = 19_200_000
MS = 1_000_000
PHASES = [
    "away",
    "no-imu",
    "warm",
    "fresh",
    "hold",
    "silent",
    "release",
    "neutral-wake",
    "press",
    "omit-silent",
    "omit-wake",
    "held-silent",
    "held-wake",
    "travel",
    "bit",
    "pre-drop",
    "drop",
    "reconnect",
]


class Rejected(ValueError):
    """Only fixed local reason codes may cross the guest reporting boundary."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise Rejected(reason)


class Evidence:
    def __init__(self) -> None:
        self.failures: Counter[tuple[str, str]] = Counter()

    @contextmanager
    def check(self, stage: str) -> Generator[None]:
        try:
            yield
        except Rejected as exc:
            self.failures[stage, exc.args[0]] += 1
        except (ValueError, IndexError, OverflowError, struct.error):
            self.failures[stage, "malformed"] += 1
        except OSError:
            self.failures[stage, "unreadable"] += 1

    def rows(self, stage: str, path: Path) -> list[bytes]:
        # Only LF commits a writer row. Do not repair a partial line or let
        # splitlines() turn a stray control byte into a row boundary.
        with self.check(stage):
            data = path.read_bytes()
            require(bool(data), "empty")
            rows = data.split(b"\n")
            if rows.pop():
                self.failures[stage, "partial"] += 1
            for i, row in enumerate(rows):
                if not row.isascii() or not row.decode().isprintable() or b"_" in row:
                    # Keep its position, but never parse embedded separators.
                    rows[i] = b""
            return rows
        return []

    def status(self, stage: str, count: int) -> None:
        reasons = {r: n for (s, r), n in self.failures.items() if s == stage}
        state = "unavailable" if not count else "unqualified" if reasons else "observed"
        print("WAKE", stage, state, count, reasons)


def payload(i: int) -> bytes:
    """Independent wire expectation, including absence of key records."""
    cycle, phase = divmod(i // 125, 18)
    if phase in (0, 16, 17):
        return b""
    data = b""
    for role in (1, 2):
        target = role == cycle + 1
        if phase >= 2 and (not target or phase not in (5, 6, 9, 11)):
            z = 0 if phase == 2 else (-128 if role == 1 else 128)
            data += struct.pack(
                "<BBBH7hH", 21, 0, 128 + role, 1000, 0, 0, z, 0, 0, -1024, 0, i
            )
        if target and phase in (9, 10):
            continue
        pressed = phase in (1, 4, 5, 8, 11, 15) if target else phase == 5
        pulse = target and i % 125 < 90
        pressed |= pulse and phase == 12
        travel = 255 if pressed or (pulse and phase == 13) else 0
        bit = 128 if pressed or (pulse and phase == 14) else 0
        data += bytes([9, 1, role, travel, 128, 128, 0, bit, 0])
    return data


def coverage(ev: Evidence, stage: str, times: list[int]) -> None:
    with ev.check(stage):
        require(bool(times), "missing")
        require(times[0] <= HZ // 20, "leading-gap")
        require(all(0 <= b - a <= HZ // 20 for a, b in pairwise(times)), "interior-gap")
        require(18 * HZ - times[-1] <= HZ // 20, "terminal-gap")


def stimuli(ev: Evidence, run: Path, start: int, origin: int | None) -> None:
    times: list[list[int]] = [[], [], []]
    for row in ev.rows("radio", run / "radio"):
        with ev.check("radio"):
            tick, role, on = map(int, row.split())
            dt = tick - start
            require(0 <= dt < 18 * HZ, "window")
            phase = dt // (HZ // 2) % 18
            require(role in (1, 2) and on == (phase not in (0, 16)), "state")
            times[role].append(dt)
    for role in (1, 2):
        coverage(ev, "radio", times[role])
        print("WAKE radio polls", role, len(times[role]))
    ev.status("radio", len(times[1]) + len(times[2]))
    events = {
        start + (4 * i + 1) * (HZ // 1000): p for i in range(4500) if (p := payload(i))
    }
    previous = start
    count = 0
    if origin is None:
        ev.failures["transport", "clock-unavailable"] += 1
    for row in ev.rows("transport", run / "transport"):
        with ev.check("transport"):
            a, ns, b, *packets = row.split()
            t, end, stamp_ns = int(a), int(b), int(ns)
            require(0 <= t - start < 18 * HZ, "window")
            times[0].append(t - start)
            with ev.check("transport"):
                require(0 <= end - t <= HZ // 500, "bracket")
                if origin is not None:
                    require(
                        abs((stamp_ns - origin) * 12 - (t - start) * 625) <= 24 * MS,
                        "clock",
                    )
            for packet in packets:
                with ev.check("transport"):
                    stamp, raw = packet.split(b":")
                    tick = int(stamp)
                    require(tick > previous and tick in events, "cadence")
                    previous = tick
                    expected = events.pop(tick)
                    require(tick <= t and end - tick <= 24 * (HZ // 1000), "delivery")
                    header = struct.pack(
                        "<BB2xQB", 90, 1, tick * 10 // 192, len(expected)
                    )
                    require(raw == (header + expected).hex().encode(), "payload")
                    count += 1
    if events:
        ev.failures["transport", "missing stimulus"] += len(events)
    coverage(ev, "transport", times[0])
    ev.status("transport", count)


@dataclass(frozen=True)
class Sample:
    begin: int  # ns from epoch
    end: int
    state: tuple[int, ...]
    line: int

    @property
    def period(self) -> int:
        first = self.begin // (500 * MS)
        if first != self.end // (500 * MS) or first >= 36:
            return -1
        # Short pulses also have a release boundary inside the phase.
        release = (first * 500 + 360) * MS
        if first % 18 in (12, 13, 14) and self.begin < release <= self.end:
            return -1
        return first

    def report(self) -> tuple[float, float, tuple[int, ...]]:
        return self.begin / MS, self.end / MS, self.state


Streams = list[list[Sample]]


def settled_window(period: int) -> tuple[int, int]:
    lo, hi = (150, 330) if period % 18 in (12, 13, 14) else (300, 470)
    return (period * 500 + lo) * MS, (period * 500 + hi) * MS


@dataclass(frozen=True)
class Entry:
    returned: int
    slots: tuple[int | None, int | None]


def raw_samples(
    ev: Evidence, rows: list[bytes], origin: int, poses: Streams
) -> dict[int, Entry]:
    entries: dict[int, Entry] = {}
    ids: tuple[int, int] | None = None
    last = origin
    for line, data in enumerate(rows):
        with ev.check("raw"):
            row = data.decode("ascii")
            entry, returned = map(int, row.split()[:2])
            require(
                origin <= entry < origin + 18000 * MS
                and last <= entry <= returned <= entry + 25 * MS,
                "time",
            )
            require(entry not in entries, "duplicate")
            last = returned
            _, _, roles, devices = decode(row, origin)
            require(
                len(devices) == row.count("|")
                and all(
                    0 <= k < 64 and len(s) == 5 and len(p) == 18
                    for k, (s, p) in devices.items()
                )
                and {0, 1, 2, *(i for i in roles if i < 64)}.issubset(devices),
                "raw slots",
            )
            require(
                all(i == 0xFFFFFFFF or 0 < i < 64 for i in roles)
                and (roles[0] != roles[1] or roles[0] == 0xFFFFFFFF),
                "roles",
            )
            hmd, transform = devices[0]
            require(
                hmd[2:] == (1, 1, 200) and all(map(math.isfinite, transform)), "HMD"
            )
            period, offset = divmod(entry - origin, 500 * MS)
            phase = period % 18
            left, right = settled_window(period)
            # Check every counted bracket and retain the post-release identity check.
            settled = left <= entry - origin <= returned - origin < right or (
                300 * MS <= offset and offset + returned - entry < 470 * MS
            )
            lock = ids is None and phase == 1 and settled
            slots: list[int | None] = [None, None]
            states: list[tuple[int, ...]] = []
            for hand, role in enumerate(roles):
                slot = ids[hand] if ids else role
                if slot == 0xFFFFFFFF:
                    require(not (settled and phase), "roles")
                    states.append((-1, -1, -1))
                    continue
                require(slot in devices, "missing hand")
                (cls, reverse, on, valid, result), pose = devices[slot]
                require(
                    on in (0, 1)
                    and valid in (0, 1)
                    and (
                        result in (1, 100, 101, 200, 201, 300)
                        or (not on and not valid and result == 0)
                    ),
                    "status",
                )
                require(not valid or all(map(math.isfinite, pose)), "pose")
                if role == slot and on and (cls, reverse) == (2, hand + 1):
                    slots[hand] = slot
                if ids is None and slots[hand] is None:
                    require(not (settled and phase), "identity")
                    states.append((-1, -1, -1))
                    continue
                if settled and phase == 16:
                    require(not on and not valid, "disconnect")
                elif settled and phase:
                    require(slots[hand] is not None, "identity")
                states.append((on, valid, result))
            if lock:
                ids = roles
            entries[entry] = Entry(returned, (slots[0], slots[1]))
            for hand, state in enumerate(states):
                poses[hand].append(
                    Sample(entry - origin, returned - origin, state, line)
                )
    if not ids:
        ev.failures["raw", "roles"] += 1
    return entries


def digital_samples(
    ev: Evidence,
    rows: list[bytes],
    origin: int,
    entries: dict[int, Entry],
    actions: Streams,
) -> int:
    last = origin
    joined = 0
    for line, row in enumerate(rows):
        with ev.check("digital"):
            start, before, cycle, update, *data, end = map(int, row.split())
            require(len(data) == 14, "update")
            require(
                origin <= start < origin + 18000 * MS
                and last <= start <= before <= end <= start + 25 * MS,
                "time",
            )
            require(cycle == int(before - origin >= 9000 * MS), "set")
            if end - last > 50 * MS:
                ev.failures["pair", "gap"] += 1
            last = end
            entry = entries.pop(start, None)
            if entry is None or entry.returned > before:
                ev.failures["pair", "unmatched"] += 1
                entry = None
            else:
                joined += 1
            require(not update, "update")
            for hand in range(2):
                with ev.check("digital"):
                    read, active, down, changed, error, path, index = data[
                        7 * hand : 7 * hand + 7
                    ]
                    require(
                        not read and {active, down, changed, path} <= {0, 1}, "read"
                    )
                    if error:
                        source = 0 if error == -1 else 3
                    elif entry is None:
                        source = 4
                    else:
                        source = 1 if path and index == entry.slots[hand] else 2
                    actions[hand].append(
                        Sample(
                            before - origin,
                            end - origin,
                            (active, down, changed, source),
                            line,
                        )
                    )
    if entries:
        ev.failures["pair", "missing"] += len(entries)
    if origin + 18000 * MS - last > 50 * MS:
        ev.failures["pair", "short trace"] += 1
    return joined


def score(run: Path = Path("/run/user/1000"), home: Path = Path(".")) -> None:
    ev = Evidence()
    raw = ev.rows("raw", home / "hands.txt")
    origin = start = expected = None
    with ev.check("origin"):
        a, tick, b = map(int, raw[0].split())
        require(0 < a <= b <= a + 2 * MS and tick > 0, "bracket")
        origin = (a + b) // 2 + 250 * MS
        expected = tick + HZ // 4
    with ev.check("start"):
        rows = ev.rows("start", run / "start.tick")
        require(len(rows) == 1, "count")
        tick = int(rows[0])
        require(0 < tick < 2**63, "tick")
        start = tick
        require(expected is not None, "origin-unavailable")
        require(start == expected, "epoch-mismatch")
    ev.status("origin", int(origin is not None))
    ev.status("start", int(start is not None))
    if start is not None:
        stimuli(ev, run, start, origin)
    else:
        print("WAKE radio unavailable; transport unavailable")
    if origin is None:
        ev.status("raw", 0)
        print("WAKE digital unavailable; pair unavailable; semantics unavailable")
    else:
        poses: Streams = [[], []]
        actions: Streams = [[], []]
        entries = raw_samples(ev, raw[1:], origin, poses)
        joined = digital_samples(
            ev, ev.rows("digital", home / "wake.txt"), origin, entries, actions
        )
        summarize(ev, poses, actions)
        ev.status("raw", len(poses[0]))
        ev.status("digital", sum(map(len, actions)))
        if any(stage in ("raw", "digital") for stage, _ in ev.failures):
            ev.failures["pair", "incomplete"] += 1
        ev.status("pair", joined)
    if ev.failures:
        print("WAKE paired coverage unqualified")
        raise Rejected(next(iter(ev.failures))[1])
    print("WAKE paired coverage complete")


def summarize(ev: Evidence, poses: Streams, actions: Streams) -> None:
    gaps = set()
    for hand, stream in enumerate(actions):
        for label, records, width in (("raw", poses[hand], 3), ("action", stream, 2)):
            changes = [
                b.report()
                for a, b in pairwise(records)
                if b.line == a.line + 1
                and b.begin - a.end <= 50 * MS
                and -1 not in (a.state[0], b.state[0])
                and a.state[:width] != b.state[:width]
            ]
            ambiguous = [r.report() for r in records if r.period < 0]
            print(
                "WAKE",
                hand + 1,
                label,
                "transitions",
                len(changes),
                changes[:72],
                "unbinned",
                len(ambiguous),
                ambiguous[:40],
            )
        unattributed = Counter()
        for sample in stream:
            changed, source = sample.state[2:]
            if changed == 1 and source != 1:
                reason = (
                    "absent",
                    "matched",
                    "mismatch",
                    "lookup-failed",
                    "unavailable",
                )[source]
                gaps.add((sample.period, hand, "edge-" + reason))
                unattributed[reason] += 1
        print("WAKE unattributed", hand + 1, dict(unattributed))
    for period in range(36):
        cycle, phase = divmod(period, 18)
        for hand in range(2):
            samples = [r for r in actions[hand] if r.period == period]
            left, right = settled_window(period)
            settled = [r.state for r in samples if left <= r.begin <= r.end < right]
            tracking = [
                r.state for r in poses[hand] if left <= r.begin <= r.end < right
            ]
            if len(settled) < 3:
                ev.failures["digital", "sparse"] += 1
            if len(tracking) < 3:
                ev.failures["raw", "sparse"] += 1
            target = hand == cycle
            if phase not in (0, 2, 16):
                fresh = phase not in (1, 17) and not (target and phase in (5, 6, 9, 11))
                if any(r != (1, int(fresh), 200 if fresh else 201) for r in tracking):
                    gaps.add((period, hand, "tracking"))
            edges = [r for r in samples if r.state[2] == 1]
            if phase in (3, 4, 5, 6, 8, 15):
                pressed = phase == 5 or (target and phase in (4, 8, 15))
                if any(r[:2] != (1, int(pressed)) for r in settled):
                    gaps.add((period, hand, "control"))
                expect_edge = phase in ((4, 6, 8) if target else (5, 6))
                if (
                    expect_edge
                    and len(settled) >= 3
                    and not ev.failures
                    and not any(r.state == (1, int(pressed), 1, 1) for r in edges)
                ):
                    gaps.add((period, hand, "edge"))
            if any(r[:2] == (1, 1) and r[3] != 1 for r in settled):
                gaps.add((period, hand, "origin"))
            print(
                "WAKE",
                cycle,
                PHASES[phase],
                hand + 1,
                "raw",
                dict(Counter(tracking)) or "unavailable",
                "action",
                dict(Counter(settled)) or "unavailable",
                "edges",
                len(edges) if samples else "unavailable",
                [r.report() for r in edges[:4]],
            )
    print(
        "WAKE semantic gaps",
        sorted(gaps)[:72],
        "total",
        len(gaps),
        "unqualified" if ev.failures else "observed",
    )
