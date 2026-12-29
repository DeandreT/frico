# SPDX-License-Identifier: MIT
"""Stationary-only, exact sample identity. Keep delivery and pose verdicts separate."""

from collections import Counter
from collections.abc import Callable
from itertools import pairwise
import math
from pathlib import Path
import re
import statistics
import struct
import subprocess
import sys

MS = 1_000_000
WIRE = struct.Struct("<6q8i21d2iq4i")


Rows = list[list[int]]
Lookup = dict[int, tuple[int, int, int, int]]


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def ledger(rows: Rows, origin: int) -> tuple[Lookup, int, int]:
    require(len(rows) == 500, "missing or extra decoded record")
    lookup = {}
    peak = skew = 0
    for k, (n, device, counter, offset, packet, sample, entered) in enumerate(rows):
        h = k % 2
        require(
            (n, device, counter, offset)
            == (k // 2, h + 1, k // 2 + 1000 * h, 1000 - 250 * h),
            "radio identity",
        )
        require(
            sample == packet - offset * 1000
            and sample not in lookup
            and entered >= sample,
            "sample identity",
        )
        lookup[sample] = (h, counter, offset, entered)
        peak = max(peak, entered - sample)
        skew = max(skew, abs(packet - origin - (4 * n + 1) * MS))
    return lookup, peak, skew


def frame_account(
    slots: Rows, frames: Rows, solves: Rows, totals: list[int], origin: int
) -> tuple[list[int], list[int], list[int], list[int], Rows, Rows, Rows]:
    require(slots == [[i, 15] for i in range(50)], "slot identity")
    require(len(frames) == 25, "ingress count")
    ids, dropped, timeout, seen = {}, [], [], []
    acquisition = [[], []]
    accepted = [[], []]
    tracked = [[], []]
    for i, (pulse, t, entered, drops) in enumerate(frames):
        require(
            pulse == i * 2 + 1 and t not in ids and entered >= t >= origin,
            "LED identity",
        )
        require(
            drops == len(dropped) or (i and drops == len(dropped) + 1),
            "replacement count",
        )
        if drops > len(dropped):
            dropped.append(i - 1)
        ids[t] = i
    for t, cumulative, *hands in solves:
        require(
            t in ids and len(hands) == 6 and all(x in (0, 1) for x in hands),
            "solve identity",
        )
        i = ids[t]
        require(
            i not in dropped and (not seen or i > seen[-1]),
            "duplicate or replaced solve",
        )
        seen.append(i)
        require(cumulative in (len(timeout), len(timeout) + 1), "timeout counter")
        if cumulative > len(timeout):
            timeout.append(i)
        for h in (0, 1):
            if hands[h]:
                accepted[h].append(i)
            if hands[h + 2]:
                tracked[h].append(i)
            if hands[h + 4]:
                acquisition[h].append(i)
    missing = sorted(set(range(25)) - set(seen) - set(dropped))
    require(
        totals == [25, len(seen), len(dropped), len(missing), len(timeout), 250, 250],
        "unreconciled Runner totals",
    )
    return seen, dropped, missing, timeout, acquisition, tracked, accepted


def eligible(age: int, flags: int, optical: int, status: int) -> bool:
    return 0 <= age <= 25 * MS and flags == 63 and optical == 1 and status in (0, 1)


def decode(data: bytes, lookup: Lookup, prev: list[int], index: int) -> tuple[int, ...]:
    (
        q,
        s,
        p,
        enter,
        leave,
        cost,
        device,
        h,
        flags,
        valid,
        placed,
        three,
        optical,
        status,
        *values,
    ) = WIRE.unpack(data)
    startup, still, role, cb, on, pose_valid, result, seq = values[20:]
    require(
        seq == index and h in (0, 1) and device == role == h + 1, "callback identity"
    )
    require(
        prev[h] < q <= enter <= leave <= cb and 0 <= cost <= leave - enter, "call order"
    )
    prev[h] = q
    require(
        status in range(6)
        and optical in range(3)
        and all(v in (0, 1) for v in (on, pose_valid, valid, placed, three, still)),
        "invalid state",
    )
    require(
        all(math.isfinite(x) for x in values[:21]) and 0 <= startup <= 0.041000001,
        "predictor values",
    )
    if startup:
        require(
            valid
            and placed
            and not three
            and not still
            and status == optical == 1
            and p > s,
            "startup gate",
        )
    if valid and placed:
        require(flags == (31 if three else 63), "relation flags")
        for a in (3, 16):
            require(abs(math.hypot(*values[a : a + 4]) - 1) <= 1e-5, "quaternion")
    else:
        require(flags == 0, "unplaced flags")
    if valid or s:
        require(
            s in lookup and lookup[s][0] == h and lookup[s][3] <= enter and p >= s,
            "wrong decoded source",
        )
    return (
        h,
        q,
        s,
        flags,
        optical,
        status,
        cb,
        on,
        pose_valid,
        result,
        cost,
        leave - enter,
        startup,
    )


def gates(
    skew: int,
    imu: int,
    led: int,
    solved: int,
    drops: int,
    missing: int,
    timeouts: int,
    gap: int,
    accepted: int,
) -> dict[str, bool]:
    return {
        "sync": 0 <= skew <= 2 * MS and 0 <= imu <= 25 * MS and 0 <= led <= 40 * MS,
        "delivery": solved == 25 and drops == missing == timeouts == 0,
        "coverage": 0 <= gap <= 100 * MS,
        "acceptance": 10 * accepted >= 9 * 17 and accepted <= 17,
    }


def query_lines(text: str) -> list[str]:
    # The shared console can append a kernel diagnostic before the newline.
    # Never stitch fragments or infer missing bytes.
    suffix = r"\[ +\d+\.\d+\] platform gpio-keys: deferred probe pending: gpio-keys: failed to get gpio"
    pattern = re.compile(rf"Q ([0-9a-f]{{{2 * WIRE.size}}})(?:{suffix})?")
    result = []
    for line in text.splitlines():
        if line.startswith("Q "):
            match = pattern.fullmatch(line)
            if not match:
                raise ValueError("damaged query")
            result.append(match[1])
    return result


def controls() -> None:
    def reject(f: Callable[[], object]) -> None:
        try:
            f()
        except ValueError:
            return
        raise ValueError("accepted negative control")

    rows = [
        [
            i,
            h + 1,
            i + 1000 * h,
            1000 - 250 * h,
            (4 * i + 1) * MS,
            4 * i * MS + 250000 * h,
            (4 * i + 2) * MS,
        ]
        for i in range(250)
        for h in range(2)
    ]
    payload = "a5" * WIRE.size
    suffix = "[   13.675916] platform gpio-keys: deferred probe pending: gpio-keys: failed to get gpio"
    require(query_lines("Q " + payload + suffix) == [payload], "console suffix")
    reject(lambda: query_lines("Q " + payload[:-1] + suffix))
    reject(lambda: query_lines("Q " + payload + "a"))
    lookup, _, _ = ledger(rows, 0)
    reject(lambda: ledger(rows[:-1], 0))
    reject(lambda: ledger(rows[:1] + rows[:-1], 0))
    for col in (1, 2, 3, 5):
        bad = [r.copy() for r in rows]
        bad[2][col] += 1
        reject(lambda bad=bad: ledger(bad, 0))
    slots = [[i, 15] for i in range(50)]
    frames = [[2 * i + 1, 36 + 40 * i, 37 + 40 * i, 0] for i in range(25)]
    solves = [[f[1], 0, 1, 1, 1, 1, 0, 0] for f in frames]

    def check(a: Rows, b: Rows, c: Rows) -> None:
        frame_account(a, b, c, [25, 25, 0, 0, 0, 250, 250], 0)

    check(slots, frames, solves)
    reject(lambda: check(slots[:-1], frames, solves))
    reject(lambda: check(slots, frames[:-1] + frames[:1], solves))
    reject(lambda: check(slots, frames, solves + solves[-1:]))
    reject(lambda: check(slots, frames, solves[:-1]))
    row = (
        [10 * MS, 4 * MS, 45 * MS, 11 * MS, 12 * MS, 1, 1, 0, 63, 1, 1, 0, 1, 1]
        + [0.0] * 20
        + [0.007, 0, 1, 13 * MS, 1, 1, 200, 0]
    )
    row[17] = row[30] = 1.0
    decode(WIRE.pack(*row), lookup, [0, 0], 0)
    for i, x in (
        (1, 4250000),
        (1, 4000001),
        (6, 2),
        (7, 1),
        (8, 31),
        (13, 2),
        (17, 0),
        (30, 0),
        (36, 2),
        (41, 1),
    ):
        bad = row.copy()
        bad[i] = x
        reject(lambda bad=bad: decode(WIRE.pack(*bad), lookup, [0, 0], 0))
    require(eligible(25 * MS, 63, 1, 1), "fresh")
    for args in (
        (-1, 63, 1, 1),
        (25 * MS + 1, 63, 1, 1),
        (0, 31, 1, 1),
        (0, 63, 2, 1),
        (0, 63, 1, 3),
    ):
        require(not eligible(*args), "ineligible selection")
    good = [2 * MS, 25 * MS, 40 * MS, 25, 0, 0, 0, 100 * MS, 16]
    require(all(gates(*good).values()), "positive limits")
    for i in range(len(good)):
        bad = good.copy()
        bad[i] += -1 if i in (3, 8) else 1
        require(not all(gates(*bad).values()), "invalid limits")
    print("Exact identity, slot, selection and gate controls passed")


def score(path: str, models: str) -> None:
    text = Path(path).read_text(errors="replace").replace("\r", "")

    def rows(label: str) -> Rows:
        return [
            list(map(int, x.split()))
            for x in re.findall("^" + label + r" ([-0-9 ]+)$", text, re.MULTILINE)
        ]

    def one(label: str) -> list[int]:
        (value,) = rows(label)
        return value

    for line in text.splitlines():
        if line.startswith(("UNLOAD ", "AGE ", "SUMMARY ")) or "Power down" in line:
            print(line)
    require(
        text.count("UNLOAD complete") == 1
        and text.count("UNLOAD child=0") == 2
        and "Power down" in text,
        "guest exit",
    )
    workers = re.findall(
        r"^UNLOAD (\w+) complete=1 stable=1 .* tasks=(\d+)$", text, re.MULTILINE
    )
    require(
        [x[0] for x in workers]
        == [
            "before",
            "loaded",
            "preclose",
            "immediate",
            "settled",
            "before",
            "loaded",
            "during",
            "preclose",
            "immediate",
            "settled",
        ],
        "snapshot sequence",
    )
    lifecycle = (
        text.count("dlclose=0 checks=1") == 2
        and text.count("station_close=1 ssc_close=1") == 1
        and text.count("station_close=0 ssc_close=0") == 1
        and all(int(n) > 1 if a == "during" else n == "1" for a, n in workers)
    )
    strict = text.count("UNLOAD absent") == 2
    print("Lifecycle", lifecycle, "strict unload", strict)
    sets, views, sent, cam, radio = one("AGE inputs")
    origin, n, complete, matched, heads, images, packets, skew, led, imu = one(
        "AGE capture"
    )
    (bracket,) = one("AGE bracket")
    queries = query_lines(text)
    require(
        0 < n <= 32768
        and n == complete == matched == len(queries) == one("AGE end")[0],
        "correspondence",
    )
    require(
        (sets, views, sent, images, packets) == (25, 200, 250, 25, 250) and heads >= 25,
        "input counts",
    )
    lookup, peak, drift = ledger(rows("INPUT"), origin)
    frames = rows("LED")
    (summary,) = re.findall(
        r"Controller tracking: (\d+) LED frame sets, (\d+) solved, (\d+) replaced while waiting, (\d+) without a head pose, (\d+) solved without all IMU samples; IMU samples (\d+) left, (\d+) right",
        text,
    )
    totals = list(map(int, summary))
    print("Runner totals", totals)
    seen, dropped, missing, timeout, acquisition, tracked, accepted = frame_account(
        rows("SLOT"), frames, rows("SOLVE"), totals, origin
    )
    print(
        "Sets 0..24 solved",
        seen,
        "replaced",
        dropped,
        "no head",
        missing,
        "timed out",
        timeout,
    )
    skew = max(
        skew,
        drift,
        bracket,
        max(
            abs(t - origin - (36 + i * 40) * MS)
            for i, (_, t, _, _) in enumerate(frames)
        ),
    )
    imu = max(peak, imu, radio)
    led = max(cam, led, max(a - t for _, t, a, _ in frames))
    print("Max ns skew/IMU/LED", skew, imu, led)
    prev = [0, 0]
    visits = [[], []]
    counts = [Counter(), Counter()]
    callbacks = [Counter(), Counter()]
    times = [{}, {}]
    ages = [[], []]
    distinct = [set(), set()]
    replay = bytearray(struct.pack("<q", origin))
    costs, spans = [], []
    for i, line in enumerate(queries):
        data = bytes.fromhex(line)
        h, q, s, flags, optical, status, cb, on, valid, result, cost, span, term = (
            decode(data, lookup, prev, i)
        )
        costs.append(cost)
        spans.append(span)
        t = q - origin
        age = q - s
        if s:
            distinct[h].add(lookup[s][:3])
        if flags:
            times[h].setdefault("placed", t)
        if flags == 63:
            times[h].setdefault("position", t)
        if on and valid and result == 200:
            times[h].setdefault("callback200", cb - origin)
        if not 0 <= t < 1000 * MS:
            counts[h]["outside"] += 1
            continue
        if s and lookup[s][1] >= 1000 * h + 100:
            times[h].setdefault("selected_101_or_later", t)
        if 500 * MS + 250000 * h <= cb - origin < 1000 * MS:
            callbacks[h][on, valid, result] += 1
        if flags == 63:
            ages[h].append(age)
        if not flags:
            reason = "unplaced"
        elif flags == 31:
            reason = "held"
        elif age < 0:
            reason = "future"
        elif age > 25 * MS:
            reason = "stale"
        elif not eligible(age, flags, optical, status):
            reason = "not tracking"
        elif t < 320 * MS:
            reason = "acquisition"
        else:
            reason = "eligible"
            visits[h].append(t)
            replay.extend(data)
        counts[h][reason] += 1
        if term:
            counts[h]["startup"] += 1
    print(
        "Paired",
        n,
        "median copy/lookup ns",
        statistics.median(costs),
        statistics.median(spans),
    )
    passed = lifecycle
    for h in (0, 1):

        def gap(lo: int, h: int = h) -> int:
            return max(
                b - a
                for a, b in pairwise(
                    [lo, *[v for v in visits[h] if v >= lo], 1000 * MS]
                )
            )

        lit = sum(i >= 8 for i in accepted[h])
        print(
            "Sample 101 source/ingress ns",
            [v - origin for v in rows("INPUT")[200 + h][-2:]],
        )
        limits = gates(
            skew,
            imu,
            led,
            len(seen),
            len(dropped),
            len(missing),
            len(timeout),
            gap(320 * MS),
            lit,
        )
        print(
            "Hand",
            h,
            "init",
            acquisition[h],
            "tracked",
            tracked[h],
            "accepted",
            accepted[h],
            "lit",
            lit,
            "/17",
        )
        print(
            "First ns",
            times[h],
            "unique sources",
            len(distinct[h]),
            "queries",
            dict(counts[h]),
            "peak tracked age ns",
            max(ages[h], default=None),
        )
        print(
            "Gaps ns original/post",
            gap(320 * MS),
            gap(500 * MS + 250000 * h),
            "post callbacks",
            dict(callbacks[h]),
            "gates",
            limits,
        )
        passed &= (
            all(limits.values())
            and bool(tracked[h])
            and bool(visits[h])
            and not counts[h]["future"]
            and set(callbacks[h]) == {(1, 1, 200)}
        )
    print(
        "Pose comparison",
        "qualified inputs" if passed else "diagnostic only; acquisition gates failed",
    )
    if any(visits):
        rc = subprocess.run(
            ["./native", models, "0"], input=replay, check=False
        ).returncode
        print("Native criteria exit", rc)
        passed &= rc == 0
    print("Acquisition", passed, "strict unload", strict)
    sys.exit(0 if passed and strict else 1)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        controls()
    else:
        score(*sys.argv[1:])
