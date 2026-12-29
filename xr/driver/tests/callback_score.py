# SPDX-License-Identifier: MIT
"""Score asynchronous DriverPose_t streams in guest RAM. No client queries."""

from collections import Counter
from itertools import pairwise
import math
from pathlib import Path
import runpy
import struct
from typing import BinaryIO

shared = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))
require = shared["require"]
MS = 1_000_000
HZ = 19_200_000
SAMPLE = struct.Struct("<q34di4B")
HEADER = struct.Struct("<4I")
EPOCH = struct.Struct("<4q")
Row = tuple[float, tuple[int, int, int], tuple[float, ...]]


def pose(p: tuple[float, ...]) -> list[float]:
    # qRotation is driver-space orientation (w,x,y,z). No client prediction.
    require(all(map(math.isfinite, p)), "nonfinite pose")
    w, x, y, z = p[24:28]
    norm = math.hypot(w, x, y, z)
    require(abs(norm - 1) <= 0.001, "nonunit orientation")
    w, x, y, z = (v / norm for v in (w, x, y, z))
    return [
        1 - 2 * (y * y + z * z),
        2 * (x * y - w * z),
        2 * (x * z + w * y),
        p[15],
        2 * (x * y + w * z),
        1 - 2 * (x * x + z * z),
        2 * (y * z - w * x),
        p[16],
        2 * (x * z - w * y),
        2 * (y * z + w * x),
        1 - 2 * (x * x + y * y),
        p[17],
        *p[18:21],
        *p[28:31],
    ]


def phase_check(
    role: int, phase: int, rows: list[Row], rates: dict[int, float]
) -> list[str]:
    interior = [r for r in rows if 500 <= r[0] - phase * 2000 <= 1800]
    times = [r[0] for r in interior]
    span = times[-1] - times[0] if times else 0
    gap = max((b - a for a, b in pairwise(times)), default=0)
    print(
        "DRIVER role/phase",
        role,
        phase,
        "total/scored/span/gap",
        len(rows),
        len(times),
        round(span, 3),
        round(gap, 3),
        "status",
        dict(Counter(r[1] for r in rows)),
    )
    failures = []
    if len(times) < 40 or span < 1000 or gap > 100:
        failures.append("callback coverage")
    connected = not role or 1 <= phase <= 7
    fresh = not role or 2 <= phase < 5 + role
    if any(
        (on, valid) != (connected, fresh)
        or (connected and result != (200 if fresh else 201))
        for _, (on, valid, result), _ in interior
    ):
        failures.append("status")
    if fresh and len(times) >= 2:
        if role and not rates:
            failures.append("no input reference")
        elif all(r[1] == (1, 1, 200) for r in interior):
            try:
                shared["motion"](times, [pose(r[2]) for r in interior], rates)
            except ValueError as exc:
                failures.append(str(exc))
    return failures


def score_streams(
    f: BinaryIO, start: int, rates: dict[int, dict[int, float]]
) -> list[str]:
    failures = []
    seen = set()
    for index in range(3):
        role, count, saved, late = HEADER.unpack(f.read(HEADER.size))
        require(
            role in (0, 1, 2) and role not in seen and (role == 0) == (index == 0),
            "role",
        )
        seen.add(role)
        require(count == saved <= 32768 and not late, "drops or late callback")
        data = f.read(saved * SAMPLE.size)
        require(len(data) == saved * SAMPLE.size, "truncated callbacks")
        rows: list[Row] = []
        prev = -1
        bad_pose = False
        for ns, *values in SAMPLE.iter_unpack(data):
            require(ns > prev, "callback order")
            prev = ns
            t = (ns - start) / MS
            p = tuple(values[:34])
            result, valid, _, _, connected = values[34:]
            if valid:
                try:
                    pose(p)
                except ValueError:
                    bad_pose = True
            if not math.isfinite(p[0]):
                bad_pose = True
            if 0 <= t < 18000:
                rows.append((t, (connected, valid, result), p))
        if bad_pose:
            failures.append(f"{role}: invalid numeric pose")
        gaps = [b - a for a, b in pairwise([0, *(r[0] for r in rows), 18000])]
        if max(gaps) > 100:
            failures.append(f"{role}: full-window coverage")
        offsets = [p[0] * 1000 for _, _, p in rows]
        print(
            "DRIVER role",
            role,
            "window/outside/max gap/offset range ms",
            len(rows),
            count - len(rows),
            round(max(gaps), 3),
            min(offsets, default=None),
            max(offsets, default=None),
        )
        stream = rates.get(role, {})
        if stream:
            last = max(stream)
            tail = [(t - last, s) for t, s, _ in rows if last <= t < 16000]
            print(
                "DRIVER expiry role/last valid/first expired ms since last sample",
                role,
                max((t for t, s in tail if s == (1, 1, 200)), default=None),
                min((t for t, s in tail if s == (1, 0, 201)), default=None),
            )
        for phase in range(9):
            group = [r for r in rows if int(r[0] // 2000) == phase]
            for reason in phase_check(role, phase, group, stream):
                failures.append(f"{role}/{phase}: {reason}")
    require(not f.read(1), "extra callback data")
    return failures


def lines(name: str) -> list[str]:
    text = Path(name).read_text()
    require(text.endswith("\n"), "truncated transport")
    return text.splitlines()


def score() -> None:
    with Path("callbacks").open("rb") as f:
        a, tick, b, finish = EPOCH.unpack(f.read(EPOCH.size))
        origin = (a + b) // 2 + 250 * MS
        start = tick + HZ // 4
        timing: list[str] = []
        print(
            "DRIVER epoch bracket ms",
            (b - a) / MS,
            "elapsed ms",
            (finish - origin) / MS,
        )
        if not (0 <= b - a <= 2 * MS and int(Path("start.tick").read_text()) == start):
            timing.append("epoch")
        if finish < origin + 18000 * MS:
            timing.append("incomplete window")
        rates = shared["check_input"](
            start, origin, lines("radio"), lines("transport"), timing
        )
        print("DRIVER transport failures", timing)
        failures = score_streams(f, origin, rates)
        print("DRIVER callback failures", failures)
        if timing or failures:
            raise SystemExit(1)


if __name__ == "__main__":
    score()
