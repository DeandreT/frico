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


def distribution(name: str, points: list[tuple[float, float]], limit: float) -> bool:
    if not points:
        print("HANDS", name, "unavailable")
        return False
    values = sorted(v for _, v in points)
    bad = [t for t, v in points if not 0 <= v <= limit]
    print(
        "HANDS",
        name,
        "n/min/median/p95/max ms",
        len(values),
        *[
            round(v, 6)
            for v in (
                values[0],
                median(values),
                values[math.ceil(0.95 * len(values)) - 1],
                values[-1],
            )
        ],
        "violations",
        len(bad),
        "first ms",
        round(bad[0], 3) if bad else None,
    )
    return not bad


def check_input(
    start: int,
    mono: int,
    radio: list[str],
    transport: list[str],
    failures: list[str] | None = None,
) -> Rates:
    issues: list[str] = []

    def check(ok: bool, reason: str) -> None:
        if not ok and reason not in issues:
            issues.append(reason)

    station = {1: [0], 2: [0]}
    for line in radio:
        t, role, on = map(int, line.split())
        dt = t - start
        check(on == (2 * HZ <= dt < 16 * HZ), "station state")
        station[role].append(dt)
    delivery = [0]
    ages, errors, brackets = [], [], []
    rates: Rates = {1: {}, 2: {}}
    for line in transport:
        a, ns, b, *events = line.split()
        t, end = int(a), int(b)
        delivery.append(t - start)
        expected = mono + (t - start) * 1e9 / HZ
        when = (t - start) * 1000 / HZ
        errors.append((when, abs(int(ns) - expected) / MS))
        brackets.append((when, (end - t) * 1000 / HZ))
        for event in events:
            stamp, raw = event.split(":")
            stamp = int(stamp)
            ages.append((when, (end - stamp + HZ // 1000) * 1000 / HZ))
            p = bytes.fromhex(raw)
            check(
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
                check(
                    (length, kind, device, offset, x, y, ax, ay, az, temp)
                    == (21, 0, 128 + role, 1000, 0, 0, 0, 0, -1024, 0),
                    "record",
                )
                dt = stamp - start - offset * HZ // 1_000_000
                check(
                    index == len(rates[role]) and dt == 4 * HZ + index * (HZ // 250),
                    "cadence",
                )
                phase = dt // (2 * HZ)
                target = {(1, 3): 256, (2, 4): -256, (1, 5): -256, (2, 5): 256}.get(
                    (role, phase), 0
                )
                check(-z == target, "axis or direction")
                rates[role][dt // (HZ // 1000)] = -z / 8.192
    sizes = [len(rates[r]) for r in (1, 2)]
    check(sizes == [2000, 2500], "absent or incomplete input")
    gaps = [
        max(b - a for a, b in pairwise(times + [18 * HZ])) * 1000 / HZ
        for times in [delivery, *station.values()]
    ]
    print(
        "HANDS input",
        sizes,
        "max gaps ms H/L/R",
        gaps,
    )
    check(max(gaps) <= 50, "input coverage")
    check(distribution("bracket", brackets, 2), "clock bracket")
    check(distribution("skew", errors, 2), "clock skew")
    check(distribution("age", ages, 25), "stale input")
    if failures is None:
        require(not issues, str(issues))
    else:
        failures.extend(issues)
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
        issues = []
        if abs(yaw[-1] - target) > 5:
            issues.append("signed motion")
        if abs(speed - math.radians(target * 1000 / (times[-1] - times[0]))) > 0.10:
            issues.append("angular velocity")
        require(not issues, str(issues))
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
    span = times[-1] - times[0] if times else 0
    gaps = [b - a for a, b in pairwise(times)]
    print(
        "HANDS coverage",
        phase,
        "n/span/max gap ms",
        len(times),
        round(span, 3),
        round(max(gaps, default=0), 3),
    )
    failures = []
    if len(times) < 40 or span < 1000 or not all(0 < g <= 100 for g in gaps):
        failures.append("query coverage")
    connected = 1 <= phase <= 7
    if connected and any(q[2] != ids for q in group):
        failures.append("role changed or missing")
    for role, index in enumerate((0, *ids)):
        fresh = role == 0 or 2 <= phase < 5 + role
        samples, sample_times = [], []
        reasons = set()
        for t, _, _, devices in group:
            try:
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
                    sample_times.append(t)
            except ValueError as exc:
                reasons.add(str(exc))
        if fresh and len(samples) >= 2 and sample_times[-1] > sample_times[0]:
            print("HANDS phase", phase, "role", role, "usable", len(samples), end=" ")
            try:
                motion(sample_times, samples, rates.get(role, {}))
            except ValueError as exc:
                reasons.add(str(exc))
        if reasons:
            failures.append(f"role {role}: {sorted(reasons)}")
    require(not failures, str(failures))


def complete_queries(lines: list[str], origin: int, failures: list[str]) -> list[Query]:
    # A partial last write is not evidence of an absent controller.
    interrupted = malformed = missing = 0
    queries = []
    for line in lines:
        if not line.endswith("\n"):
            interrupted += 1
            continue
        try:
            row = decode(line, origin)
        except ValueError:
            malformed += 1
            continue
        slots = row[3]
        if len(slots) != line.count("|") or any(
            len(status) != 5 or len(pose) != 18 for status, pose in slots.values()
        ):
            malformed += 1
            continue
        # The writer always emits slots 0..2 and every resolved controller.
        if not {0, 1, 2, *(i for i in row[2] if i < 64)}.issubset(slots):
            missing += 1
            continue
        queries.append(row)
    print(
        "HANDS records complete/unterminated/malformed/missing-slot",
        len(queries),
        interrupted,
        malformed,
        missing,
    )
    if interrupted:
        failures.append("unterminated record")
    if malformed:
        failures.append("malformed record")
    if missing:
        failures.append("missing slot")
    return queries


def score(run: Path = RUN, home: Path = Path(".")) -> None:
    header, *lines = (home / "hands.txt").read_text().splitlines(keepends=True)
    require(header.endswith("\n"), "incomplete origin")
    a, tick, b = map(int, header.split())
    origin = (a + b) // 2 + 250 * MS
    print("HANDS scheduled origin ns", origin)
    failures: list[str] = []
    queries = complete_queries(lines, origin, failures)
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
    print("HANDS origin bracket ms", (b - a) / MS)
    if not (
        0 <= b - a <= 2 * MS and int((run / "start.tick").read_text()) == tick + HZ // 4
    ):
        failures.append("origin")
    try:
        rates = check_input(
            tick + HZ // 4,
            origin,
            (run / "radio").read_text().splitlines(),
            (run / "transport").read_text().splitlines(),
            failures,
        )
    except (ValueError, KeyError, IndexError, OSError, struct.error):
        failures.append("unreadable transport; no input reference")
        rates = {}
    pairs = Counter(
        q[2]
        for group in groups[1:8]
        for q in group
        if all(0 < i < 64 for i in q[2]) and q[2][0] != q[2][1]
    )
    if not pairs:
        failures.append("unresolved roles")
    ids = pairs.most_common(1)[0][0] if pairs else (-1, -2)
    for role, index in enumerate(ids, 1):
        if not rates.get(role):
            continue
        last = max(rates[role])
        previous = None
        for t, duration, _, devices in queries:
            if index not in devices:
                continue
            status = devices[index][0][2:]
            if status != previous:
                print(
                    "HANDS transition role/ms/duration/status",
                    role,
                    t,
                    duration,
                    status,
                )
                previous = status
        tail = [
            (t - last, d[index][0][2:])
            for t, _, _, d in queries
            if last <= t < 16000 and index in d
        ]
        valid = [t for t, status in tail if status == (1, 1, 200)]
        expired = [t for t, status in tail if status == (1, 0, 201)]
        print(
            "HANDS role",
            role,
            "last valid/first expired query ms since last input",
            round(valid[-1], 3) if valid else None,
            round(expired[0], 3) if expired else None,
        )
    for phase, group in enumerate(groups):
        try:
            phase_check(phase, group, ids, rates)
        except ValueError as exc:
            failures.append(f"phase {phase}: {exc}")
    print("HANDS scoring failures", failures)
    require(not failures, str(failures))
