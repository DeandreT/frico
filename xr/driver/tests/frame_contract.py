# SPDX-License-Identifier: MIT
"""Host-only: python3 -IB frame_contract.py LOCAL_PACKAGES_CHECKOUT."""

from dataclasses import dataclass, replace
from itertools import pairwise
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a78867170d00cbc4cfc6854eb6968813da10eaf3"
SECOND = 1_000_000_000
STEP = 4_000_000
Row = tuple[int, ...]


def source(repo: Path) -> str:
    def read(name: str) -> list[str]:
        return subprocess.check_output(
            [
                "git",
                "-C",
                repo,
                "cat-file",
                "blob",
                f"{PIN}:phoenix/pico4-monado/pico4_{name}",
            ],
            text=True,
            env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL=""),
            timeout=5,
        ).splitlines()

    def lines(src: list[str], first: int, last: int) -> str:
        return "\n".join(src[first - 1 : last])

    h, c = read("hmd.c"), read("slam.c")
    # Select the ARM branch on the host; substitute the counter read only.
    radio = (
        lines(h, 284, 289)
        + "\n"
        + lines(h, 314, 316)
        + "\n"
        + lines(h, 318, 332)
        + "\n}"
    )
    camera = lines(c, 577, 603) + "\nticks = read_counter();\n" + lines(c, 607, 631)
    # Observe generation and winning index without supplying either to the DUT.
    radio = radio.replace(
        "int64_t best_window =", "++generation; int64_t best_window ="
    ).replace("best_window = after", "winner=i; best_window = after")
    camera = camera.replace("int64_t best =", "++generation; int64_t best =").replace(
        "best = after", "winner=i; best = after"
    )
    parts = {
        "radio": radio,
        "camera": camera,
        "constants": lines(c, 121, 123),
        "triggers": lines(h, 732, 744),
        "packet": h[532],
        "sum": lines(c, 915, 918),
        "mean": c[918].split(",")[1],
        "filters": lines(read("blemcu.c"), 89, 112),
        "hand": read("ctrack.cpp")[201],
        "crossing": lines(read("ctrack_runner.cpp"), 130, 140),
        "stale": read("ctrack_runner.hpp")[43],
    }
    text = Path(__file__).with_suffix(".cpp.in").read_text()
    for name, excerpt in parts.items():
        assert text.count(f"@{name}@") == 1
        text = text.replace(f"@{name}@", excerpt)
    return text


def ns(tick: int) -> int:
    return tick * SECOND // 19_200_000


def candidates(tick: int, offset: int, count: int) -> tuple[list[int], int, int]:
    triples = []
    for i in range(count):
        # Tied odd minimum widths, deliberately different implied offsets.
        t = tick + 12 * i
        width = 51 if i in (2, 5) else 105 - i
        before = ns(t) + offset + i - 2 - width // 2
        triples.append((before, t, before + width))
    winner = min(range(count), key=lambda j: triples[j][2] - triples[j][0])
    left, counter, right = triples[winner]
    return (
        [v for triple in triples for v in triple],
        winner,
        (left + right) // 2 - ns(counter),
    )


class Harness:
    def __init__(self) -> None:
        self.commands: list[str] = []
        self.expected: list[Row] = []

    def add(self, op: str, inputs: Row, expected: Row) -> None:
        self.commands.append(op + " " + " ".join(map(str, inputs)))
        self.expected.append(expected)

    def run(self, exe: Path) -> list[Row]:
        output = subprocess.check_output(
            [exe], text=True, input="\n".join(self.commands) + "\n", timeout=12
        )
        rows = [tuple(map(int, line.split())) for line in output.splitlines()]
        for i, (actual, expected) in enumerate(zip(rows, self.expected, strict=True)):
            assert actual[: len(expected)] == expected, (
                i,
                self.commands[i][:52],
                actual,
                expected,
            )
        return rows


def radio(h: Harness, phase: int, change: int) -> None:
    # A 260 ms lead makes the periodic boundary land on packet 185.
    epoch = 96_000_000 + phase
    reference = ns(epoch) - 201106642 - 260_000_000
    generation = offset = winner = 0
    for i in range(251):
        tick = epoch + i * 76800
        now = reference if i == 0 else ns(tick) - 201106642
        reads = []
        if not i or now - reference >= SECOND:
            reads, winner, offset = candidates(
                tick - 4992000 if not i else tick, -201106642 + (change if i else 0), 16
            )
            reference = now
            generation += 1
        packet = ns(tick) + offset
        h.add(
            "R",
            (int(i == 0), now, 0, tick, len(reads), *reads),
            (generation, winner, offset, packet, packet - 1000000, packet - 750000),
        )


def drift(h: Harness) -> None:
    # Synthetic success of a recovery, plus periodic and resume boundaries.
    ref = prior_sleep = generation = winner = offset = 0
    for i, (mode, elapsed, sleep) in enumerate(
        (
            (1, 0, 0),
            (0, SECOND - 1, 0),
            (0, SECOND, 0),
            (0, 2 * SECOND, 0),
            (0, 2 * SECOND + 1, 10000000),
            (0, 2 * SECOND + 2, 20000001),
            (2, 2 * SECOND + 3, 20000001),
            (0, 3 * SECOND + 2, 40000002),
        )
    ):
        now = 5 * SECOND + elapsed
        tick = 96_000_000 + elapsed * 19200000 // SECOND
        count = (
            1
            if mode
            else int(now - ref >= SECOND) + int(sleep - prior_sleep > 10000000)
        )
        reads = []
        for j in range(count):
            batch, winner, offset = candidates(
                tick + j * 240, 15000 * generation - 20000, 16
            )
            reads.extend(batch)
            generation += 1
        if count and not mode:
            ref = now
        if mode == 1:
            ref = now
        prior_sleep = sleep
        packet = ns(tick) + offset
        h.add(
            "R",
            (mode, now, sleep, tick, len(reads), *reads),
            (generation, winner, offset, packet, packet - 1000000, packet - 750000),
        )


def camera(h: Harness, phase: int, change: int) -> None:
    base = 96_000_000 + phase
    ref = ns(base) - 600_000_000
    generation = offset = winner = 0
    last_sleep = 0
    for i in range(25):
        slots = [0] * 4
        for j, k in enumerate((0, 2, 1, 3)):
            tick = base + i * 768000
            now = ns(tick) + j * 1000 - 1500
            sleep = 10000001 if i >= 20 else 0
            first = i == j == 0
            reads = []
            if first:
                batch, winner, offset = candidates(base - 11520000, 100, 8)
                generation += 1
                reads.extend(batch)
            reads.append(now)
            if now - ref >= SECOND or sleep - last_sleep > 10000000:
                batch, winner, offset = candidates(
                    tick, 100 + change if i < 20 else -100, 8
                )
                reads.extend(batch)
                generation += 1
                ref, last_sleep = now, sleep
            lines = 20 if i != 3 else 21
            sof = ns(tick) + offset
            slots[k] = sof - 185483 - 19069 * lines // 2
            expected = (generation, winner, offset, sof, slots[k], k)
            if j == 3:
                d = sum(slots) - 4 * slots[0]
                expected += (slots[0] + (abs(d) // 4 if d >= 0 else -(abs(d) // 4)),)
            h.add(
                "C",
                (
                    int(first),
                    ns(base) - 600_000_000,
                    sleep,
                    tick,
                    k,
                    lines,
                    len(reads),
                    *reads,
                ),
                expected,
            )


@dataclass(frozen=True)
class Pair:
    tick: int
    generation: int
    winner: int
    offset: int
    packet: int
    left: int
    right: int
    receipt: int
    ids: tuple[int, int]


def scores(
    expected: list[Pair], actual: list[Pair], emitted: list[int] | None = None
) -> tuple[bool, bool, bool, bool]:
    complete = len(actual) == len(expected) == 251
    ticks = emitted if emitted is not None else [p.tick for p in actual]
    raw = ticks == [expected[0].tick + i * 76800 for i in range(251)]
    strict = complete and all(b.packet - a.packet == STEP for a, b in pairwise(actual))
    mapped = complete and all(
        replace(a, receipt=b.receipt) == b
        for a, b in zip(expected, actual, strict=True)
    )
    delivery = complete
    for i, b in enumerate(actual):
        delivery &= (
            b.ids == (i, 1000 + i) and b.left < b.right < b.receipt <= b.left + 25000000
        )
        if i:
            a = actual[i - 1]
            delivery &= a.receipt <= b.receipt and a.left < b.left and a.right < b.right
            if complete:
                x, y = expected[i - 1 : i + 1]
                mapped &= (b.packet - a.packet, b.left - a.left, b.right - a.right) == (
                    y.packet - x.packet,
                    y.left - x.left,
                    y.right - x.right,
                )
    return raw, strict, mapped, delivery


def ledger(rows: list[Row], phase: int = 0) -> list[Pair]:
    # Receipt schedule is external to the observed timestamps.
    return [
        Pair(
            96000000 + phase + i * 76800,
            *r,
            ns(96000000 + phase) - 201106642 + i * STEP + 2000000,
            (i, 1000 + i),
        )
        for i, r in enumerate(rows)
    ]


def shift(p: Pair, d: int) -> Pair:
    return replace(
        p, offset=p.offset + d, packet=p.packet + d, left=p.left + d, right=p.right + d
    )


def controls(expected: list[Pair], actual: list[Pair]) -> None:
    ok = (True, True, True, True)
    assert scores(expected, actual) == ok

    def corrupt(item: Pair) -> tuple[bool, bool, bool, bool]:
        return scores(expected, actual[:185] + [item] + actual[186:])

    p = actual[185]
    assert corrupt(replace(p, tick=p.tick + 1)) == (False, True, False, True)
    assert corrupt(replace(p, generation=1)) == (True, True, False, True)
    assert corrupt(replace(p, winner=5)) == (True, True, False, True)
    assert corrupt(replace(p, packet=p.packet + 1)) == (True, False, False, True)
    for item in (replace(p, left=p.left - 1), replace(p, right=p.right + 1)):
        assert corrupt(item) == (True, True, False, True)
    assert scores(expected, [shift(r, 1) for r in actual]) == (True, True, False, True)
    assert corrupt(replace(p, ids=p.ids[::-1])) == (True, True, False, False)
    for item in (
        replace(p, receipt=p.right),
        replace(p, receipt=p.right - 1),
        replace(p, receipt=p.left + 25000001),
    ):
        assert corrupt(item) == (True, True, True, False)
    assert scores(expected, actual[:-1]) == (False, False, False, False)
    assert scores(expected, actual[:-1], [p.tick for p in actual]) == (
        True,
        False,
        False,
        False,
    )
    for jump in (-STEP, -STEP - 1, 32000000, -32000000):
        assert corrupt(shift(p, jump)) == (True, False, False, False)


def camera_matches(expected: list[Row], actual: list[Row]) -> bool:
    return (
        len(expected) == len(actual) == 100
        and all(
            {row[5] for row in actual[i : i + 4]} == {0, 1, 2, 3}
            for i in range(0, 100, 4)
        )
        and all(b[: len(a)] == a for a, b in zip(expected, actual, strict=True))
    )


def camera_controls(expected: list[Row], actual: list[Row]) -> None:
    assert camera_matches(expected, actual)
    assert [r[0] for r in actual[40:44]] == [1, 1, 2, 2]
    for index, field in ((42, 0), (42, 1), (42, 2), (42, 3), (42, 4), (43, 6)):
        bad = actual.copy()
        row = list(bad[index])
        row[field] += 1
        bad[index] = tuple(row)
        assert not camera_matches(expected, bad)
    assert not camera_matches(expected, actual[:-1])
    # Equal SOF and exposure: duplicate slot zero in place of factory slot two.
    assert actual[0][:5] == actual[1][:5]
    assert not camera_matches(expected, [actual[0], actual[0], *actual[2:]])


def filter_matches(row: Row, relative_now: int) -> bool:
    survivors = {
        -1000000: (),
        -750000: (1, 1000),
        -749999: (1, 1000, 2, 750),
    }[relative_now]
    return row[2:] == (len(survivors) // 2, *survivors)


def main(repo: Path) -> None:
    h = Harness()
    changes = (0, -53, -1, 52, 15000, -15000, 32000000, -32000000)
    for phase in range(12):
        for change in changes:
            radio(h, phase, change)
        for change in (-3, -1, 1, 3):
            camera(h, phase, change)
    drift(h)
    t = 5 * SECOND
    filters = []
    for now, dropped in ((t - 1000000, 2), (t - 750000, 1), (t - 749999, 0)):
        for prev in (t - 1000001, t - 1000000, t - 999999):
            filters.append((len(h.expected), now - t))
            h.add("F", (t, now, prev), (dropped, int(prev < t - 1000000)))
    crossing_start = len(h.expected)
    crossings = (
        (t - 25, t + 249975),
        (t + 3999975, t + 249975),
        (t, t),
        (t, t - 1),
        (-(2**63), t),
        (t - 500000000, t),
    )
    for left, right in crossings:
        h.add(
            "T",
            (left, right, t),
            (int(all(x >= t or x <= t - 500000000 for x in (left, right))),),
        )
    with tempfile.TemporaryDirectory(dir="/tmp/opencode") as tmp:
        exe = Path(tmp) / "contract"
        subprocess.run(
            [
                "c++",
                "-std=c++17",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-x",
                "c++",
                "-",
                "-o",
                exe,
            ],
            input=source(repo),
            text=True,
            check=True,
            timeout=20,
        )
        out = h.run(exe)
    assert not exe.parent.exists()
    for index, relative_now in filters:
        row = out[index]
        assert filter_matches(row, relative_now)
        if relative_now == -750000:
            assert not filter_matches((*row[:3], 2, 750), relative_now)
    print("Compacted device/offset boundaries and wrong survivor control passed")
    # Runner can stop waiting for stale/absent hands. A two-hand test still
    # requires both crossings, even if the pinned predicate returns true.
    ready = [bool(r[0]) for r in out[crossing_start:]]
    assert ready == [False, True, True, False, True, True]
    covered = [ok and min(pair) >= t for ok, pair in zip(ready, crossings, strict=True)]
    assert covered == [False, True, True, False, False, False]
    controls(ledger(h.expected[:251]), ledger(out[:251]))
    start = 0
    for phase in range(12):
        for change in changes:
            result = scores(
                ledger(h.expected[start : start + 251], phase),
                ledger(out[start : start + 251], phase),
            )
            assert result == (True, change == 0, True, abs(change) < STEP)
            if phase == 0:
                print("offset step", change, "raw/strict/mapped/delivery", result)
            start += 251
        for _ in range(4):
            camera_controls(h.expected[start : start + 100], out[start : start + 100])
            start += 100
    print("Factory slot identity and equal-time duplicate control passed")
    print("Pinned excerpts and synthetic controls passed:", len(out), "rows")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main(Path(sys.argv[1]).resolve(strict=True))
