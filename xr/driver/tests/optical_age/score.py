# SPDX-License-Identifier: MIT
"""Reject incomplete correspondence before comparing any motion."""

from collections import Counter
from itertools import pairwise
import math
from pathlib import Path
import re
import statistics
import struct
import subprocess
import sys

MS = 1_000_000
WIRE = struct.Struct("<6q8i20d")


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def row(data: bytes, origin: int, previous: list[int]) -> tuple[int, ...]:
    (
        q,
        s,
        p,
        enter,
        leave,
        overhead,
        role,
        hand,
        flags,
        valid,
        placed,
        three,
        optical,
        status,
        *values,
    ) = WIRE.unpack(data)
    require(hand in (0, 1) and role == hand + 1, "role")
    require(status in range(6) and optical in (0, 1, 2), "invalid state")
    require(
        previous[hand] < q <= enter <= leave and 0 <= overhead <= leave - enter, "clock"
    )
    previous[hand] = q
    require(all(math.isfinite(x) for x in values), "nonfinite")
    if valid and placed:
        require(flags == (31 if three else 63), "visibility")
        require(abs(math.hypot(*values[16:]) - 1) <= 1e-5, "rotation")
        require(abs(math.hypot(*values[3:7]) - 1) <= 1e-5, "model rotation")
    else:
        require(flags == 0, "fallback")
    if valid:
        require(s >= origin - 2 * MS and s <= enter and p >= s, "sample")
    decoded: tuple[int, int, int, int, int, int, int, int] = (
        hand,
        q - origin,
        q - s,
        p - s,
        flags,
        optical,
        overhead,
        leave - enter,
    )
    return decoded


def counts(n: int, complete: int, matched: int, saved: int, end: int) -> None:
    require(
        0 < n <= 32768 and n == complete == matched == saved == end, "correspondence"
    )


def controls() -> None:
    x = [20, 10, 51, 21, 24, 1, 1, 0, 63, 1, 1, 0, 1, 1] + [0.0] * 20
    x[17] = x[30] = 1.0
    data = WIRE.pack(*x)
    require(row(data, 0, [0, 0])[:4] == (0, 20, 10, 41), "positive")
    for index, value in ((6, 2), (0, 22), (1, 25), (8, 31), (30, 0)):
        bad = x.copy()
        bad[index] = value
        try:
            row(WIRE.pack(*bad), 0, [0, 0])
        except ValueError:
            continue
        raise ValueError("accepted corrupt observation")
    for args in [(2, 2, 1, 2, 2), (1, 1, 1, 0, 1), (1, 1, 2, 1, 1), (32769,) * 5]:
        try:
            counts(*args)
        except ValueError:
            continue
        raise ValueError("accepted incomplete trace")
    print("Source controls passed")


def score(path: str, models: str) -> None:
    text = Path(path).read_text(errors="replace").replace("\r", "")

    def fields(label: str) -> list[int]:
        found = re.findall(r"^AGE " + label + r" ([0-9 ]+)$", text, re.MULTILINE)
        require(len(found) == 1, label)
        return list(map(int, found[0].split()))

    lifecycle = (
        "AGE lifecycle passed" in text
        and "FIXTURE station close" in text
        and "FIXTURE SSC close" in text
    )
    roles = re.findall(r"^AGE role (\d+) (\d+) (\d+) (\d+)$", text, re.MULTILINE)
    require(
        sorted(r for r, *_ in roles) == ["0", "1", "2"]
        and all(a == b and late == "0" for _, a, b, late in roles),
        "roles",
    )
    sets, views, sent, cam, radio = fields("inputs")
    origin, n, complete, matched, heads, images, packets, skew, led, imu = fields(
        "capture"
    )
    lines = re.findall(r"^Q ([0-9a-f]+)$", text, re.MULTILINE)
    counts(n, complete, matched, len(lines), *fields("end"))
    require(
        sets in (25, 350)
        and views == sets * 8
        and images == sets
        and heads >= sets
        and sent == packets == sets * 10,
        "input coverage",
    )
    delivered = re.findall(
        r"Controller tracking: (\d+) LED frame sets, (\d+) solved, (\d+) replaced while waiting, (\d+) without a head pose, (\d+) solved without all IMU samples; IMU samples (\d+) left, (\d+) right",
        text,
    )
    require(len(delivered) == 1, "runner summary")
    totals = list(map(int, delivered[0]))
    print("Runner sets/solves/replaced/no-head/timeouts/IMU", totals)
    print("Peak ns camera/radio/skew/LED/IMU", cam, radio, skew, led, imu)
    print("ABI bytes, direct and observed control mean ns", fields("abi"))
    previous = [0, 0]
    coverage = [[], []]
    excluded = [Counter(), Counter()]
    ages = [[], []]
    leads = [Counter(), Counter()]
    adjust = [[], []]
    costs, durations = [], []
    selected: list[list[int]] = [[], []]
    stamps: list[list[int]] = [[], []]
    samples: list[set[int]] = [set(), set()]
    replay = bytearray(struct.pack("<q", origin))
    for line in lines:
        data = bytes.fromhex(line)
        h, t, age, lead, flags, optical, cost, duration = row(data, origin, previous)
        costs.append(cost)
        durations.append(duration)
        if 0 <= t < sets * 40 * MS and flags == 63:
            selected[h].append(age)
            stamps[h].append(lead)
            samples[h].add(t - age)
        if not 0 <= t < sets * 40 * MS:
            reason = "outside"
        elif not flags:
            reason = "unplaced"
        elif flags == 31:
            reason = "hold"
        elif not 0 <= age <= 25 * MS:
            reason = "stale" if age > 0 else "future"
        elif h == 0 and 8000 * MS <= t < 12000 * MS:
            reason = "dark"
        elif optical == 2:
            reason = "lost"
        elif t < 320 * MS or (h == 0 and 12000 * MS <= t < 12320 * MS):
            reason = "acquisition"
        else:
            coverage[h].append(t)
            ages[h].append(age)
            leads[h][lead] += 1
            adjust[h].append(age - lead)
            replay.extend(data)
            continue
        excluded[h][reason] += 1
    print(
        "Paired",
        n,
        "median ns capture/lookup",
        statistics.median(costs),
        statistics.median(durations),
    )
    gaps = []
    for h in (0, 1):
        print("Hand", h, "eligible", len(coverage[h]), "excluded", dict(excluded[h]))
        if selected[h]:
            grid = max(abs(t - round(t / (4 * MS)) * 4 * MS) for t in samples[h])
            print(
                "Selected samples, max grid skew ns, leads ns",
                len(samples[h]),
                grid,
                dict(Counter(stamps[h])),
            )
            require(grid <= 2 * MS, "sample grid")
            print(
                "Tracked sample age ns (diagnostic, including stale)",
                len(selected[h]),
                min(selected[h]),
                statistics.median(selected[h]),
                max(selected[h]),
            )
        intervals = (
            [(320, 8000), (12320, 14000)]
            if sets == 350 and h == 0
            else [(320, sets * 40)]
        )
        for lo, hi in intervals:
            times = [
                lo * MS,
                *(v for v in coverage[h] if lo * MS <= v < hi * MS),
                hi * MS,
            ]
            gaps.append(max(b - a for a, b in pairwise(times)))
    print("Largest eligible gaps ns", gaps)
    gates = {
        "teardown": lifecycle,
        "runner delivery": totals == [sets, sets, 0, 0, 0, sent, sent],
        "synchronization": skew <= 2 * MS
        and max(imu, radio) <= 25 * MS
        and max(led, cam) <= 40 * MS,
        "tracking coverage": max(gaps) <= 100 * MS,
    }
    require(all(gates.values()), ", ".join(k for k, v in gates.items() if not v))
    for h in (0, 1):
        for label, span in (("sample age", ages[h]), ("signed adjustment", adjust[h])):
            print(
                h,
                label,
                "ns min/median/max",
                min(span),
                statistics.median(span),
                max(span),
            )
        print(h, "lead ns", dict(leads[h]))
    subprocess.run(["./native", models, "0"], input=replay, check=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        controls()
    else:
        score(*sys.argv[1:])
