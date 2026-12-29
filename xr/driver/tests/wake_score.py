# SPDX-License-Identifier: MIT
"""Check generated stimuli and summarize paired public observations in guest RAM."""

from collections import Counter
from dataclasses import dataclass
from itertools import pairwise
import math
from pathlib import Path
import runpy
import struct

# The guest runs under python -I. Keep the original raw slot decoder.
complete_queries = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))[
    "complete_queries"
]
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


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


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


def stimuli(run: Path, start: int, origin: int) -> None:
    times = {1: [0], 2: [0], 0: [0]}
    for row in lines(run / "radio"):
        tick, role, on = map(int, row.split())
        dt = tick - start
        phase = dt // (HZ // 2) % 18
        require(role in (1, 2) and on == (phase not in (0, 16)), "radio")
        times[role].append(dt)
    events = ((i, p) for i in range(4500) if (p := payload(i)))
    for row in lines(run / "transport"):
        a, ns, b, *packets = row.split()
        t, end = int(a), int(b)
        times[0].append(t - start)
        require(0 <= end - t <= HZ // 500, "bracket")
        require(abs(int(ns) - origin - (t - start) * 1e9 / HZ) <= 2 * MS, "clock")
        for packet in packets:
            stamp, raw = packet.split(":")
            tick = int(stamp)
            i, expected = next(events)
            require(tick == start + (4 * i + 1) * (HZ // 1000), "cadence")
            require(tick <= t and end - tick <= 24 * (HZ // 1000), "delivery")
            header = struct.pack("<BB2xQB", 90, 1, tick * 10 // 192, len(expected))
            require(bytes.fromhex(raw) == header + expected, "payload")
    require(next(events, None) is None, "missing stimulus")
    for stream in times.values():
        require(
            all(0 <= b - a <= HZ // 20 for a, b in pairwise([*stream, 18 * HZ])), "gap"
        )


def lines(path: Path) -> list[str]:
    text = path.read_text()
    require(text.endswith("\n"), "partial trace")
    return text.splitlines()


@dataclass(frozen=True)
class Sample:
    begin: int  # ns from epoch
    end: int
    state: tuple[int, ...]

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


def score(run: Path = Path("/run/user/1000"), home: Path = Path(".")) -> None:
    header, *raw = lines(home / "hands.txt")
    a, tick, b = map(int, header.split())
    require(0 <= b - a <= 2 * MS, "origin")
    origin = (a + b) // 2 + 250 * MS
    require(int((run / "start.tick").read_text()) == tick + HZ // 4, "start")
    stimuli(run, tick + HZ // 4, origin)
    digital = lines(home / "wake.txt")
    failures: list[str] = []
    queries = complete_queries([line + "\n" for line in raw], origin, failures)
    require(not failures, "raw slots")
    poses: list[list[Sample]] = [[], []]
    actions: list[list[Sample]] = [[], []]
    errors: Counter[tuple[int, int, int, int]] = Counter()
    last = origin
    ids: tuple[int, int] | None = None
    for row, query, action in zip(raw, queries, digital, strict=True):
        start, before, cycle, update, *data, end = map(int, action.split())
        entry, returned = map(int, row.split()[:2])
        period = (start - origin) // (500 * MS)
        require(0 <= period < 36 and cycle == int(before - origin >= 9000 * MS), "set")
        require(last <= start == entry <= returned <= before <= end, "pair order")
        require(end - last <= 50 * MS and end - start <= 25 * MS, "pair gap")
        last = end
        require(len(data) == 14, "update")
        _, _, roles, devices = query
        hmd, transform = devices[0]
        require(
            hmd[2:] == (1, 1, 200)
            and len(transform) == 18
            and all(map(math.isfinite, transform)),
            "HMD",
        )
        offset = (start - origin) // MS % 500
        phase = period % 18
        if phase == 1 and offset >= 300 and ids is None:
            ids = roles
            require(0 < ids[0] < 64 and 0 < ids[1] < 64 and ids[0] != ids[1], "roles")
        for hand in range(2):
            read, active, down, changed, error, path, index = data[
                7 * hand : 7 * hand + 7
            ]
            require({active, down, changed, path} <= {0, 1}, "read")
            if update or read:
                errors[
                    Sample(before - origin, end - origin, ()).period,
                    hand + 1,
                    update,
                    read,
                ] += 1
                active = down = changed = -1  # unavailable, never a release
            slot = ids[hand] if ids else roles[hand]
            if ids is None and slot == 0xFFFFFFFF:
                # Before role assignment no raw slot can be attributed to this hand.
                cls = reverse = on = valid = result = -1
            else:
                require(0 < slot < 64 and slot in devices, "missing hand")
                (cls, reverse, on, valid, result), pose = devices[slot]
                if valid:
                    require(all(map(math.isfinite, pose)), "pose")
            if 300 <= offset < 470 and phase:
                if phase == 16:
                    require(slot in devices and not on and not valid, "disconnect")
                else:
                    require(
                        roles[hand] == slot and (cls, reverse, on) == (2, hand + 1, 1),
                        "identity",
                    )
            # 0 absent, 1 path and current role match, 2 mismatch, 3 lookup error.
            source = (
                (0 if error == -1 else 3)
                if error
                else (
                    1
                    if path
                    and index == roles[hand] == slot
                    and on == 1
                    and (cls, reverse) == (2, hand + 1)
                    else 2
                )
            )
            poses[hand].append(
                Sample(entry - origin, returned - origin, (on, valid, result))
            )
            actions[hand].append(
                Sample(before - origin, end - origin, (active, down, changed, source))
            )
    require(origin + 18_000 * MS - last <= 50 * MS, "short trace")
    print("WAKE action errors", dict(errors))
    summarize(poses, actions)
    require(not errors, "action errors")
    print("WAKE paired coverage complete")


def summarize(poses: list[list[Sample]], actions: list[list[Sample]]) -> None:
    gaps = set()
    for hand, stream in enumerate(actions):
        for label, records, width in (("raw", poses[hand], 3), ("action", stream, 2)):
            changes = [
                b.report()
                for a, b in pairwise(records)
                if a.state[:width] != b.state[:width]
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
        for sample in stream:
            changed, source = sample.state[2:]
            if changed == 1 and source != 1:
                reason = ("absent", "matched", "mismatch", "lookup-failed")[source]
                gaps.add((sample.period, hand, "edge-" + reason))
                print("WAKE unattributed", hand + 1, reason, sample.report())
    for period in range(36):
        cycle, phase = divmod(period, 18)
        for hand in range(2):
            samples = [r for r in actions[hand] if r.period == period]
            lo, hi = (150, 330) if phase in (12, 13, 14) else (300, 470)
            left, right = (period * 500 + lo) * MS, (period * 500 + hi) * MS
            settled = [r.state for r in samples if left <= r.begin <= r.end < right]
            tracking = [
                r.state for r in poses[hand] if left <= r.begin <= r.end < right
            ]
            require(min(len(settled), len(tracking)) >= 3, "sparse phase")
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
                if expect_edge and not any(
                    r.state == (1, int(pressed), 1, 1) for r in edges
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
                dict(Counter(tracking)),
                "action",
                dict(Counter(settled)),
                "edges",
                len(edges),
                [r.report() for r in edges[:4]],
            )
    print("WAKE semantic gaps", sorted(gaps))
