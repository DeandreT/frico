# SPDX-License-Identifier: MIT
"""Score closed single-client records. Never emit private paths or opaque handles."""

from collections import Counter
from itertools import pairwise
import math
from pathlib import Path
import runpy
from statistics import median

MS = 1_000_000
HZ = 19_200_000


def require(ok: bool, reason: str) -> None:
    if not ok:
        print("AIM rejected", reason)
        raise ValueError(reason)


def healthy(values: list[str]) -> list[float]:
    pose = list(map(float, values))
    require(
        len(pose) == 18 and all(map(math.isfinite, pose)), "nonfinite or short pose"
    )
    return pose


def motion(phase: int, hand: int, samples: list[tuple[int, list[float]]]) -> None:
    rate = {(3, 0): 31.25, (4, 1): -31.25, (5, 0): -31.25, (5, 1): 31.25}.get(
        (phase, hand), 0
    )
    start, ref = samples[0]
    gaps = [(b[0] - a[0]) / MS for a, b in pairwise(samples)]
    require(
        len(samples) == 16 and samples[-1][0] - start >= 600 * MS and max(gaps) <= 100,
        "action coverage",
    )
    errors, angles, speeds, ys = [], [], [], []
    for stamp, pose in samples:
        # World-space delta cancels a fixed local aim transform.
        delta = [
            sum(pose[4 * i + k] * ref[4 * j + k] for k in range(3))
            for i in range(3)
            for j in range(3)
        ]
        yaw = math.degrees(math.atan2(delta[2], delta[0]))
        errors.append(abs(yaw - rate * (stamp - start) / 1e9))
        angles.append(
            math.degrees(math.acos(max(-1, min(1, (sum(delta[::4]) - 1) / 2))))
        )
        ys.append(pose[16])
        speeds.append(math.hypot(*pose[15:]))
    print(
        "AIM phase/hand/n/max-gap-ms/yaw-error/median-Y/peak",
        phase,
        hand,
        len(samples),
        max(gaps),
        max(errors),
        median(ys),
        max(speeds),
    )
    if rate:
        require(
            max(errors) <= 5
            and all(y * rate > 0 for y in ys)
            and abs(median(ys) - math.radians(rate)) <= 0.10,
            "signed motion",
        )
    else:
        require(max(angles) <= 3 and max(speeds) <= 0.08, "stationary cross-talk")


class Trace:
    def __init__(
        self,
        data: str,
        start: int,
        epoch: int,
        dual: dict[int, int],
        ids: tuple[int, int],
    ) -> None:
        self.rows = iter(data.splitlines(keepends=True))
        self.start, self.epoch, self.dual, self.ids = start, epoch, dual, ids
        self.previous = start
        self.limit = start + 18_000 * MS
        self.ages: list[float] = []
        self.pair_times: list[float] = []
        self.origins: dict[int, int] = {}

    def row(self, tag: str, size: int) -> list[str]:
        line = next(self.rows, "")
        fields = line.split()
        require(
            line.endswith("\n") and len(fields) == size + 1 and fields[0] == tag,
            "missing or malformed " + tag,
        )
        return fields[1:]

    def time(self, *stamps: int) -> None:
        for stamp in stamps:
            require(self.previous <= stamp < self.limit, "order or phase cutoff")
            self.previous = stamp

    def raw(self, phase: int) -> None:
        row = self.row("raw", 5 + 3 * 24)
        a, b, tick, event, check = map(int, row[:5])
        self.time(a, b, check)
        age = (tick - event) * 1000 / HZ
        self.ages.append(age)
        require(b - a <= 10 * MS and check - a <= 50 * MS, "raw duration")
        require(
            abs((tick - self.epoch) * 1e9 / HZ - (check - self.start)) <= 2 * MS,
            "counter skew",
        )
        require(
            event in self.dual
            and self.dual[event] <= tick
            and event >= self.epoch + phase * 2 * HZ
            and 0 <= age <= 50,
            "stale dual event",
        )
        for role, index in enumerate((0, *self.ids)):
            offset = 5 + role * 24
            status = tuple(map(int, row[offset : offset + 6]))
            require(
                status == (index, 2 if role else 1, role, 1, 1, 200),
                "raw identity or health",
            )
            p = healthy(row[offset + 6 : offset + 24])
            target = {(3, 1): 1, (4, 2): -1, (5, 1): -1, (5, 2): 1}.get(
                (phase, role), 0
            )
            if target:
                require(p[16] * target > 0, "raw direction")

    def read(self, pid: int) -> None:
        caller, error, group, aim, left, right = map(int, self.row("setup", 6))
        require(
            caller == pid
            and not error
            and min(group, aim, left, right) > 0
            and left != right,
            "caller or handles",
        )
        for phase in range(2, 6):
            samples: tuple[
                list[tuple[int, list[float]]], list[tuple[int, list[float]]]
            ] = ([], [])
            base = self.start + phase * 2000 * MS
            for pair in range(-5 if phase == 5 else 0, 16):
                self.limit = (
                    base + (800 if pair < 0 else 2000 if phase == 5 else 1800) * MS
                )
                ph, ordinal, entry = map(int, self.row("update", 3))
                require((ph, ordinal) == (phase, pair), "update ordinal")
                require(
                    entry >= base + (20 if phase == 5 else 500) * MS
                    and entry - self.previous >= 40 * MS,
                    "update cadence",
                )
                begin, end, err = map(int, self.row("updated", 3))
                self.time(entry, begin, end)
                require(err == 0, "update")
                if pair < 0:
                    self.raw(phase)
                    continue
                for hand, path in enumerate((left, right)):
                    self.raw(phase)
                    side, action, restriction, request = map(
                        int, self.row("request", 4)
                    )
                    require(
                        (side, action, restriction) == (hand, aim, path),
                        "requested source",
                    )
                    pose = self.row("pose", 26)
                    a, b, e, active, origin, on, valid, result = map(int, pose[:8])
                    self.time(request, a, b)
                    self.raw(phase)
                    require(self.previous < begin + 50 * MS, "late pose or bracket")
                    token, lookup = map(int, self.row("lookup", 2))
                    x, y, oe, resolved, index = map(int, self.row("origin", 5))
                    self.time(lookup, x, y)
                    require(x < begin + 50 * MS, "late lookup")
                    require(
                        (e, active, on, valid, result) == (0, 1, 1, 1, 200),
                        "action status",
                    )
                    require(
                        origin > 0
                        and token == origin
                        and not oe
                        and resolved == path
                        and index == self.ids[hand],
                        "origin identity",
                    )
                    require(
                        self.origins.setdefault(origin, hand) == hand, "shared origin"
                    )
                    samples[hand].append((a, healthy(pose[8:])))
                elapsed = (self.previous - begin) / MS
                self.pair_times.append(elapsed)
                require(elapsed <= 50, "stale update")
            for hand, series in enumerate(samples):
                motion(phase, hand, series)
        self.row("complete", 0)
        require(next(self.rows, None) is None, "extra action records")
        print(
            "AIM max visible dual age / update-to-last-origin ms",
            max(self.ages),
            max(self.pair_times),
        )


def score(pid: int, home: Path = Path("."), run: Path = Path("/run/user/1000")) -> None:
    data = (home / "aim.txt").read_text()
    lines = data.splitlines()
    counts = Counter(line.split()[0] for line in lines if line.split())
    print(
        "AIM attempts/results",
        [
            (tag, counts[tag])
            for tag in ("update", "updated", "request", "pose", "lookup", "origin")
        ],
    )
    for tag in ("updated", "pose", "origin"):
        rows = [
            line.split()
            for line in lines
            if line.startswith(tag + " ") and len(line.split()) >= 4
        ]
        if rows:
            print(
                "AIM",
                tag,
                "first/max ms/errors",
                (int(rows[0][2]) - int(rows[0][1])) / MS,
                max((int(r[2]) - int(r[1])) / MS for r in rows),
                sum(int(r[3]) != 0 for r in rows),
            )
    header, *raw = (home / "hands.txt").read_text().splitlines()
    a, tick, b = map(int, header.split())
    start = (a + b) // 2 + 250 * MS
    epoch = tick + HZ // 4
    require(
        0 <= b - a <= 2 * MS and int((run / "start.tick").read_text()) == epoch, "epoch"
    )
    times = [start, *[int(line.split()[0]) for line in raw], start + 18000 * MS]
    gaps = [(y - x) / MS for x, y in pairwise(times)]
    print("AIM continuous raw maximum gap ms", max(gaps))
    ids = Counter(
        tuple(map(int, line.split()[2:4]))
        for line in raw
        if 4500 * MS <= int(line.split()[0]) - start < 12000 * MS
    )
    require(len(ids) == 1, "raw roles changed")
    left, right = next(iter(ids))
    require(0 < left < 64 and 0 < right < 64 and left != right, "raw indices")
    transport = (run / "transport").read_text()
    radio = (run / "radio").read_text()
    require(transport.endswith("\n") and radio.endswith("\n"), "truncated input")
    dual = {}
    for line in transport.splitlines():
        _, _, end, *tokens = line.split()
        for token in tokens:
            stamp, packet = token.split(":")
            if len(packet) == 110 and packet[30:32] == "81" and packet[72:74] == "82":
                dual[int(stamp)] = int(end)
    Trace(data, start, epoch, dual, (left, right)).read(pid)
    require(min(gaps) >= 0 and max(gaps) <= 100, "raw timeline gap")
    # Reuse the original independent packet decoder and timing gates.
    raw_score = runpy.run_path(str(Path(__file__).with_name("hand_score.py")))
    raw_score["check_input"](epoch, start, radio.splitlines(), transport.splitlines())
