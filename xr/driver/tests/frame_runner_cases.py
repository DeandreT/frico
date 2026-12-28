# SPDX-License-Identifier: MIT
"""Generated end-to-end ledger joins. No captured provider data."""

import contextlib
import io
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from frame_runner_score import MS, WIRE, evaluate, gaps, journal


def example(fault: str = "") -> set[str]:
    events, queries, ledger, log = [], [], {}, []
    zero = 10_000 * MS
    gen = 0
    tracked = [0, 0]
    loss = 0

    def add(
        frame: int,
        q: int,
        h: int,
        source: int,
        stamp: int,
        state: int,
        stats: list[int],
    ) -> None:
        nonlocal loss
        if frame:
            tracked[h] = stats[2]
        if fault == "IMU reset" and not frame and q == -1 and not h and n == 555:
            tracked[h] = 0
            loss = gen
        live = tracked[h] if q == -1 else -1
        if fault == "split state" and frame and not h and n == 40:
            live = 0
        events.append(
            [len(events), gen, frame, q, h, source, stamp, state, *stats, live]
        )

    def query(h: int, n: int, source: int, stamp: int, state: int) -> None:
        seq = len(queries)
        request = zero + (4 * n + 2) * MS + h * 250000
        enter = request + 1
        if fault == "future" and not h and n == 500:
            request = source - 1
        six = bool(state & 1)
        valid = six and not (fault == "SDK invalid" and h and n == 750)
        role = h + 1
        add(0, seq, h, source, stamp, state, [0] * 9)
        if fault == "role" and not h and n == 1051:
            role = 2
        pose = [0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]
        queries.append(
            WIRE.pack(
                request,
                source,
                stamp,
                enter,
                enter + 1,
                0,
                h + 1,
                h,
                63 if six else 0,
                int(six),
                int(six),
                0,
                int(six),
                int(six),
                *pose,
                *([0.0] * 6),
                *pose,
                0.0,
                0,
                role,
                enter + 2,
                1,
                int(valid),
                200 if valid else 201,
                seq,
                *pose,
            ).hex()
        )

    for h in range(2):
        if h or fault != "missing initial":
            query(h, -1, 0, 0, 0)
    for n in range(1180):
        for h in range(2):
            source = zero + 4 * n * MS + h * 250000
            ledger[source] = (h, 1000 * h + n, 1000 - 250 * h, source + MS)
        if n and n % 10 == 0:
            i = n // 10 - 1
            frame = zero + (40 * i + 36) * MS + 24
            stats = []
            gen += 1
            for h in range(2):
                before = i >= 3 and (h or i <= 55 or i >= 104)
                after = i >= 2 and (h or i < 55 or i >= 103)
                fit = h or i < 25 or i >= 101
                method = (3 if before else 1) if fit else -1
                accepted = int(before and fit)
                bodies = min(i + 1, 3) if h or i <= 55 else max(0, min(i - 100, 3))
                if fault == "IMU reset" and not h and i == 55:
                    before = bodies = 0
                record = list(
                    map(
                        int,
                        (
                            1,
                            before,
                            after,
                            not before,
                            method,
                            0 if fit and not before else -1,
                            after and fit,
                            bodies,
                            accepted,
                        ),
                    )
                )
                if not h and i == 103 and fault == "overlap":
                    record[8] = 1
                if not h and i == 98 and fault == "dark discovery":
                    record[4:6] = [1, 0]
                    record[7] = 1
                stats.append(record)
                sample = zero + (n - 1) * 4 * MS + h * 250000
                add(frame, -1, h, sample, sample + 41 * MS, 0, record)
            log.append(f"WORK {frame}")
            log.append(
                f"SOLVE {frame} 0 "
                + " ".join(str(r[k]) for k in (8, 2, 3) for r in stats)
            )
        gen += 1
        for h in range(2):
            six = n >= 40 and (h or n < 260 or n >= 1050)
            if fault == "peer" and h and n == 750:
                six = False
            sample = zero + n * 4 * MS + h * 250000
            if fault == "stale" and not h and 500 < n <= 507:
                sample = zero + 2000 * MS
            if fault == "unknown" and not h and n == 500:
                sample += 1
            if fault == "unstamped" and not h and n == 500:
                sample = 0
            if fault == "regression" and not h and n == 1051:
                sample -= 8 * MS
            add(0, -1, h, sample, sample + 41 * MS, 43 if six else 0, [0] * 9)
        for h in range(2):
            # Vary SDK cadence independently of publications.
            if n % 17 == 3:
                continue
            query(h, n, *events[-2][5:8])
    # Last exposure precedes the ordinary catch-up pair.
    frame = zero + 4716 * MS + 24
    gen += 1
    for h in range(2):
        sample = zero + 4716 * MS + h * 250000
        add(frame, -1, h, sample, sample + 41 * MS, 43, [1, 1, 1, 0, 3, -1, 1, 3, 1])
    log += [f"WORK {frame}", f"SOLVE {frame} 0 1 1 1 1 0 0"]
    frames, picks = journal(events, [[len(events), gen]])
    if fault == "IMU reset":
        assert frames[55][2][0][-1] == loss < frames[55][0]
    if fault == "regression":
        # Even with the bad point excluded, post-recovery source coverage passes.
        remaining = [
            s - zero
            for _, h, s, _, _ in picks.values()
            if not h and s >= zero + 4200 * MS
        ]
        assert gaps(remaining, 4200 * MS, 4720 * MS) <= 100 * MS
    failures, raw, replay = evaluate(
        "\n".join(log), zero, ledger, queries, frames, picks
    )
    recovery = int.from_bytes(raw[-8:], "little", signed=True)
    assert picks[recovery][1:3] == (0, zero + 4200 * MS) and len(replay) > 8
    if fault == "SDK invalid":
        assert any(
            r[7] == 1 and r[1] == zero + 3000 * MS + 250000
            for r in WIRE.iter_unpack(replay[8:])
        )
    return failures


if __name__ == "__main__":
    expected = {"physical", "return delay", "restored acceptance", "coverage"}
    assert example() == expected
    with contextlib.redirect_stdout(io.StringIO()):
        assert example("regression") == expected | {"source regression"}
        assert example("peer") == expected | {"peer freshness"}
        assert example("SDK invalid") == expected | {"peer freshness"}
        assert example("IMU reset") == expected
        for fault in ("stale", "future"):
            assert example(fault) == expected | {"source age"}
        assert example("unknown") == expected | {"unknown source"}
        assert example("unstamped") == expected | {"unstamped", "unstamped regression"}
        assert example("missing initial") == expected | {"acquisition"}
        assert example("dark discovery") == expected | {"dark identification"}
        for fault in ("role", "overlap", "split state"):
            try:
                example(fault)
            except ValueError:
                continue
            raise AssertionError(fault)
    print("Generated variable-rate lock/solver/query joins and rejection cases passed")
