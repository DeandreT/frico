# SPDX-License-Identifier: MIT
"""Read guest-only traces. Emit status distributions and motion aggregates."""

from collections import Counter
from itertools import pairwise
import math
from pathlib import Path
from statistics import median
import struct

MS = 1_000_000
HZ = 19_200_000
RUN = Path("/run/user/1000")


Device = tuple[tuple[int, ...], list[float]]
Query = tuple[float, float, tuple[int, int], dict[int, Device]]
Rates = dict[int, dict[int, float]]


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def check_input(start: int, mono: int, radio: list[str], transport: list[str]) -> Rates:
    station = {1: [0], 2: [0]}
    for line in radio:
        t, role, on = map(int, line.split())
        dt = t - start
        require(on == (2 * HZ <= dt < 16 * HZ), "station state")
        station[role].append(dt)
    delivery = [0]
    ages, errors = [], []
    rates: Rates = {1: {}, 2: {}}
    for line in transport:
        a, ns, b, *events = line.split()
        t, end = int(a), int(b)
        delivery.append(t - start)
        expected = mono + (t - start) * 1e9 / HZ
        errors.append(abs(int(ns) - expected))
        require(0 <= end - t <= HZ // 500, "clock bracket")
        for event in events:
            stamp, raw = event.split(":")
            stamp = int(stamp)
            ages.append((end - stamp + HZ // 1000) * 1000 / HZ)
            p = bytes.fromhex(raw)
            require(
                stamp <= t
                and p[0] == 90
                and len(p) == 13 + p[12]
                and int.from_bytes(p[4:12], "little") == stamp * 10 // 192,
                "packet clock",
            )
            for i in range(13, len(p), 21):
                length, kind, device, offset, x, y, z, ax, ay, az, temp, index = (
                    struct.unpack_from("<BBB H 7h H", p, i)
                )
                role = device & 63
                require(
                    (length, kind, device, offset, x, y, ax, ay, az, temp)
                    == (21, 0, 128 + role, 1000, 0, 0, 0, 0, -1024, 0),
                    "record",
                )
                dt = stamp - start - offset * HZ // 1_000_000
                require(
                    index == len(rates[role]) and dt == 4 * HZ + index * (HZ // 250),
                    "cadence",
                )
                phase = dt // (2 * HZ)
                target = {(1, 3): 256, (2, 4): -256, (1, 5): -256, (2, 5): 256}.get(
                    (role, phase), 0
                )
                require(-z == target, "axis or direction")
                rates[role][dt // (HZ // 1000)] = -z / 8.192
    sizes = [len(rates[r]) for r in (1, 2)]
    require(sizes == [2000, 2500], "absent or incomplete input")
    gaps = [
        max(b - a for a, b in pairwise(times + [18 * HZ])) * 1000 / HZ
        for times in [delivery, *station.values()]
    ]
    print(
        "HANDS input",
        sizes,
        "max gaps ms H/L/R",
        gaps,
        "age ms",
        max(ages),
        "skew ms",
        max(errors) / MS,
    )
    require(max(gaps) <= 50 and max(errors) <= 2 * MS, "input coverage or skew")
    require(0 <= min(ages) and max(ages) <= 25, "stale input")
    return rates


def motion(
    times: list[float], poses: list[list[float]], rates: dict[int, float]
) -> None:
    # Times in ms. Integrate the independently decoded sample stream.
    target = sum(
        speed * max(0, min(times[-1], t + 4) - max(times[0], t)) / 1000
        for t, speed in rates.items()
    )
    first = poses[0]
    yaw, angles = [], []
    for p in poses:
        rel = [
            [sum(first[k * 4 + i] * p[k * 4 + j] for k in range(3)) for j in range(3)]
            for i in range(3)
        ]
        yaw.append(math.degrees(math.atan2(rel[0][2], rel[2][2])))
        cosine = (sum(rel[i][i] for i in range(3)) - 1) / 2
        angles.append(math.degrees(math.acos(max(-1, min(1, cosine)))))
    speed = median(p[16] for p in poses)
    peak = max(math.hypot(*p[15:]) for p in poses)
    print(
        "target/yaw/peak deg, median Y/peak rad/s",
        *[round(x, 4) for x in (target, yaw[-1], max(angles), speed, peak)],
    )
    if target:
        require(abs(yaw[-1] - target) <= 5, "signed motion")
        require(
            abs(speed - math.radians(target * 1000 / (times[-1] - times[0]))) <= 0.10,
            "angular velocity",
        )
    else:
        require(max(angles) <= 3 and peak <= 0.08, "stationary cross-talk")


def decode(line: str, start: int) -> Query:
    head, *slots = line.split("|")
    a, b, l, r = map(int, head.split())
    devices = {}
    for slot in slots:
        fields = slot.split()
        devices[int(fields[0])] = (
            tuple(map(int, fields[1:6])),
            list(map(float, fields[6:])),
        )
    return (a - start) / MS, (b - a) / MS, (l, r), devices


def phase_check(
    phase: int, group: list[Query], ids: tuple[int, int], rates: Rates
) -> None:
    times = [q[0] for q in group]
    require(
        len(times) >= 40
        and times[-1] - times[0] >= 1000
        and all(0 < b - a <= 100 for a, b in pairwise(times)),
        "query coverage",
    )
    connected = 1 <= phase <= 7
    if connected:
        require(all(q[2] == ids for q in group), "role changed or missing")
    failures = []
    for role, index in enumerate((0, *ids)):
        fresh = role == 0 or 2 <= phase < 5 + role
        samples = []
        try:
            for _, _, _, devices in group:
                require(index in devices, "missing slot")
                (cls, reverse, on, valid, result), p = devices[index]
                if role and not connected:
                    require(not on and not valid, "disconnect")
                    continue
                require(
                    cls == (2 if role else 1) and (not role or reverse == role),
                    "class or reverse role",
                )
                require(
                    (on, valid, result) == (1, int(fresh), 200 if fresh else 201),
                    "pose status",
                )
                if fresh:
                    require(
                        len(p) == 18 and all(map(math.isfinite, p)), "nonfinite pose"
                    )
                    samples.append(p)
            if fresh:
                print("HANDS phase", phase, "role", role, end=" ")
                motion(times, samples, rates.get(role, {}))
        except ValueError as exc:
            failures.append((role, str(exc)))
    require(not failures, str(failures))


def score() -> None:
    header, *lines = Path("hands.txt").read_text().splitlines()
    a, tick, b = map(int, header.split())
    origin = (a + b) // 2 + 250 * MS
    queries = [decode(line, origin) for line in lines]
    groups = []
    for phase in range(9):
        rows = [q for q in queries if int(q[0] // 2000) == phase]
        interior = [q for q in rows if 500 <= q[0] % 2000 <= 1800]
        group = [q for q in interior if 0 <= q[1] <= 10]
        groups.append(group)
        print(
            "HANDS phase",
            phase,
            "total/edge/long/eligible",
            len(rows),
            len(rows) - len(interior),
            len(interior) - len(group),
            len(group),
            "roles",
            dict(Counter(q[2] for q in rows)),
        )
        for i in sorted({i for q in rows for i in q[3]}):
            print(
                "HANDS slot",
                i,
                "class/role/connected/valid/result",
                dict(Counter(q[3][i][0] for q in rows if i in q[3])),
            )
    require(
        0 <= b - a <= 2 * MS
        and int((RUN / "start.tick").read_text()) == tick + HZ // 4,
        "origin",
    )
    rates = check_input(
        tick + HZ // 4,
        origin,
        (RUN / "radio").read_text().splitlines(),
        (RUN / "transport").read_text().splitlines(),
    )
    pairs = Counter(
        q[2]
        for group in groups[1:8]
        for q in group
        if all(0 < i < 64 for i in q[2]) and q[2][0] != q[2][1]
    )
    require(bool(pairs), "unresolved roles")
    ids = pairs.most_common(1)[0][0]
    failures = []
    for phase, group in enumerate(groups):
        try:
            phase_check(phase, group, ids, rates)
        except ValueError as exc:
            failures.append((phase, str(exc)))
    require(not failures, str(failures))
