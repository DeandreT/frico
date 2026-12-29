# SPDX-License-Identifier: MIT
"""Offline only. Counter times refer to the fixture, never driver ingestion."""

from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
import struct

HZ = 19_200_000
MS = HZ // 1000
Event = tuple[str, int, int, list[int]]
History = list[tuple[int, int, int]]


def require(condition: bool) -> None:
    if not condition:
        raise ValueError("inconsistent trace")


def ms(ticks: int) -> float:
    return round(ticks / MS, 4)


def packets(lines: Iterable[str], start: int) -> tuple[History, History]:
    left: History = []
    right: History = []
    previous = start
    last_begin = start
    previous_ns = 0
    low, high = -(1 << 63), 1 << 63
    gap = width = age = 0
    for line in lines:
        require(line.endswith("\n"))
        a, stamp, b, *payload = line.split()
        begin, ns, end = int(a), int(stamp), int(b)
        require(previous <= begin <= end and previous_ns <= ns)
        gap = max(gap, begin - last_begin)
        last_begin = begin
        width = max(width, end - begin)
        low = max(low, ns - end * 10000 // 192)
        high = min(high, ns - begin * 10000 // 192)
        previous, previous_ns = end, ns
        for item in payload:
            tick, text = item.split(":")
            event = int(tick)
            raw = bytes.fromhex(text)
            index = len(right)
            dual = index < 2000
            size = 42 if dual else 21
            require(
                index < 2500
                and event == start + 4 * HZ + index * 4 * MS + MS
                and event <= begin
            )
            require(
                raw[:4] == b"\x5a\x01\0\0" and len(raw) == 13 + size and raw[12] == size
            )
            require(int.from_bytes(raw[4:12], "little") == event * 10 // 192)
            for j, hand in enumerate((1, 2) if dual else (2,)):
                fields = struct.unpack_from("<BBBH7hH", raw, 13 + 21 * j)
                z = {(1, 1): -256, (2, 2): 256, (1, 3): 256, (2, 3): -256}.get(
                    (hand, index // 500), 0
                )
                require(
                    fields == (21, 0, 128 + hand, 1000, 0, 0, z, 0, 0, -1024, 0, index)
                )
                sample = event - fields[3] * HZ // 1_000_000
                (left if hand == 1 else right).append((end, sample, -z))
                age = max(age, end - sample)
    print(
        "AIM history L/R, max row gap/bracket/sample age ms, offset conflict ns",
        len(left),
        len(right),
        ms(gap),
        ms(width),
        ms(age),
        max(0, low - high),
    )
    require(bool(right) and low - high <= 2_000_000)
    return left, right


def latest(history: History, at: int) -> tuple[float, bool, int] | None:
    # The row clock was read before building the packet. This is an upper
    # limit on which scheduled sample could be available, not a receipt.
    i = bisect_right(history, at, key=lambda row: row[0]) - 1
    if i < 0:
        return None
    _, sample, rate = history[i]
    return ms(at - sample), at - sample < 200 * MS, rate


def raw_reasons(slot: int, row: list[int], collision: bool) -> list[str]:
    index, locked, cls, connected, valid, finite, result, _ = row
    checks = {
        "role": index >= 64 or (slot != 0 and index == 0),
        "duplicate": slot != 0 and collision,
        "changed": locked >= 0 and locked != index,
        "class": cls != -1 and cls != (2 if slot else 1),
    }
    if index < 64:
        checks.update(
            disconnected=not connected,
            invalid=not valid,
            nonfinite=not finite,
            result=result != 200,
        )
    return [key for key, bad in checks.items() if bad]


def gates(start: int, data: list[int]) -> list[str]:
    _, _, now, last, _, opened, *_ = data
    checks = {
        "unavailable": not opened,
        "no-dual": not last,
        "pre-turn": last < start + 10 * HZ,
        "future": now < last,
        "stale-dual": bool(last and now - last > 50 * MS),
        "outside-turn": now >= start + 12 * HZ,
    }
    return [key for key, bad in checks.items() if bad]


def restriction(ordinal: int, data: list[int]) -> bool:
    return data[:2] == [1 - ordinal % 2, ordinal // 2]


def crossed(start: int, a: int, b: int) -> bool:
    return a < start + 12 * HZ <= b


def report(
    start: int, events: list[Event], history: tuple[History, History] | None
) -> bool:
    previous = start
    counts: Counter[str] = Counter()
    problems: Counter[str] = Counter()
    samples = 0
    streak = 0
    pending = False
    last_update = None
    for j, (name, a, b, data) in enumerate(events):
        require(start <= a <= b and len(data) == 8)
        if name == "raw":
            continue
        require(previous <= a)
        previous = b
        counts[name] += 1
        interval = (ms(a - start), ms(b - start), ms(b - a))
        if name == "base":
            raw = [e[3] for e in events[j + 1 : j + 4] if e[0] == "raw"]
            require(len(raw) == 3 and a <= data[0] <= data[1] <= data[2] <= b)
            reasons = [
                raw_reasons(k, row, raw[1][0] == raw[2][0]) for k, row in enumerate(raw)
            ]
            failures = gates(start, data)
            mask = sum(1 << k for k, bad in enumerate([*reasons, failures]) if not bad)
            require(mask == data[6])
            if not samples:
                streak = streak + 1 if mask == 15 else 0
            if pending:
                if mask != 15:
                    problems["post"] += 1
                pending = False
            if mask != 15 or samples or streak:
                now, dual, right = data[2:5]
                print(
                    "AIM baseline ms",
                    interval,
                    "raw ms",
                    [ms(x - start) for x in data[:2]],
                    "mask",
                    mask,
                    "raw failures H/L/R",
                    reasons,
                    "results",
                    [r[6] for r in raw],
                    "Y urad/s",
                    [r[7] for r in raw],
                    "visible at ms",
                    ms(now - start),
                    "dual/right event ages ms",
                    [ms(now - x) if x else None for x in (dual, right)],
                    failures,
                )
                if history:
                    for rows, tick in zip(history, (dual, right)):
                        if tick:
                            index = (tick - start - 4 * HZ - MS) // (4 * MS)
                            require(
                                0 <= index < len(rows)
                                and rows[index][1] + MS == tick
                                and rows[index][0] <= now
                            )
                    print(
                        "AIM visible IMU ages L/R ms",
                        [ms(now - x + MS) if x else None for x in (dual, right)],
                    )
                    print(
                        "AIM row-clock candidates L/R age ms, under 200ms, signed units",
                        [latest(rows, now) for rows in history],
                    )
        elif name == "aim":
            require(restriction(samples, data))
            require(
                not pending
                and j >= 4
                and events[j - 4][0] == "base"
                and events[j - 4][3][6] == 15
            )
            require(samples > 0 or streak >= 6)
            if last_update is None:
                raise ValueError("inconsistent trace")
            require(start + 10 * HZ <= a < start + 12 * HZ)
            pending = True
            samples += 1
            if crossed(start, a, b):
                problems["crossed-turn"] += 1
            if data[2:] != [0, 1, 1, 1, 1, 200]:
                problems["action"] += 1
            print(
                "AIM call",
                "right" if data[0] else "left",
                data[1],
                interval,
                "since update return ms",
                ms(a - last_update),
                "error/active/connected/valid/finite/result",
                data[2:],
            )
            if history:
                print(
                    "AIM call row candidates start/end",
                    [[latest(rows, t) for rows in history] for t in (a, b)],
                )
        elif name == "update":
            last_update = b
            if data[0]:
                problems["update"] += 1
            if a >= start + 10 * HZ or data[0]:
                print("AIM update ms", interval, data[0])
        elif name == "origin":
            print(
                "AIM origin ms error/path/index and action Y urad/s", interval, data[:4]
            )
            if data[:3] != [0, 1, 1]:
                problems["origin"] += 1
        elif name in ("visibility", "quit", "shutdown", "deadline"):
            print("AIM", name, interval, data[0])
        else:
            raise ValueError("unknown event")
    valid = bool(
        history
        and not pending
        and samples == counts["origin"] == 32
        and not problems
        and not counts["quit"]
        and counts["shutdown"] == 1
        and not counts["deadline"]
    )
    print("AIM counts", dict(counts), "problems", dict(problems), "complete", valid)
    return valid


def analyze(run: Path) -> bool:
    with Path("aim.trace").open() as trace:
        start = int(next(trace))
        events = []
        for line in trace:
            require(len(events) < 1024 and line.endswith("\n"))
            name, a, b, *data = line.split()
            events.append((name, int(a), int(b), list(map(int, data))))
    try:
        with (run / "transport").open() as stream:
            history = packets(stream, start)
    except (ValueError, OSError, struct.error):
        print("AIM missing or inconsistent transport")
        history = None
    return report(start, events, history)
