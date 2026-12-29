# SPDX-License-Identifier: MIT
"""Independent integer replay of the two private calibration streams."""

from pathlib import Path
import sys

Rows = list[list[int]]
SECOND = 1_000_000_000


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def ns(tick: int) -> int:
    return tick * SECOND // 19_200_000


def centre(slots: list[int]) -> int:
    # Relative to factory zero, signed C division truncates toward zero.
    require(len(slots) == 4, "four slots")
    delta = sum(slots) - 4 * slots[0]
    return slots[0] + (1 if delta >= 0 else -1) * (abs(delta) // 4)


def replay(rows: Rows, radio: bool) -> Rows:
    require(
        rows[-1] == [9, len(rows) - 1, 0, 0, 0, 0, 0, 0] and len(rows) <= 1025,
        "trace overflow or loss",
    )
    samples = []
    generation = offset = index = 0
    while index < len(rows) - 1:
        tag, g, reason, key, now, previous, a, b = rows[index]
        require(g == generation, "applied generation")
        if tag != 3:
            require(g > 0 and tag in ((4,) if radio else (4, 5)), "sample tag")
            require(
                (previous if radio else a) == offset if tag == 4 else True,
                "applied offset",
            )
            samples.append(rows[index])
            index += 1
            continue
        if not g:
            require(reason == 0, "initial")
            cause = "initial"
        elif radio:
            require(reason in (1, 2, 3), "radio reason")
            cause = ["", "periodic", "resume", "recovery"][reason]
            if reason == 1:
                require(now - previous >= SECOND, "radio periodic")
            if reason == 2:
                require(now - previous > 10_000_000, "radio sleep")
        else:
            periodic = now - previous >= SECOND
            resume = a - b > 10_000_000
            require(reason == 1 and (periodic or resume), "camera reason")
            cause = (
                "periodic+resume"
                if periodic and resume
                else "periodic"
                if periodic
                else "resume"
            )
        generation += 1
        index += 1
        best = 2**63 - 1
        winner = []
        for i in range(16 if radio else 8):
            kind, gen, number, left, tick, right, prior, _ = rows[index]
            require(
                [kind, gen, number, prior] == [1, generation, i, best]
                and 0 < left <= right
                and tick > 0,
                "candidate",
            )
            index += 1
            if right - left < best:
                best = right - left
                offset = (left + right) // 2 - ns(tick)
                require(
                    rows[index] == [2, generation, i, offset, best, 0, 0, 0],
                    "winner assignment",
                )
                winner = [i, left, tick, right]
                index += 1
        print(
            "HMD" if radio else "SLAM",
            generation,
            cause,
            "batch/pulse",
            key,
            "trigger",
            now - previous,
            a - b if not radio else a,
            "winner",
            winner,
            "offset",
            offset,
        )
    require(index == len(rows) - 1 and generation > 0, "incomplete replay")
    return samples


def score(path: Path) -> None:
    lines = path.read_text(errors="replace").splitlines()

    def rows(key: str) -> Rows:
        return [
            list(map(int, line.split()[1:]))
            for line in lines
            if line.startswith(key + " ")
        ]

    ((epoch,),) = rows("EPOCH")
    packets = replay(rows("HCAL"), True)
    decoded = rows("INPUT") + rows("TAIL")
    issued = rows("ISSUE")
    require(len(issued) == 251, "radio emission count")
    require(len(packets) == 251 and len(decoded) == 502, "packet count")
    last = (0, -1)
    prior = None
    for n, (packet, raw) in enumerate(zip(packets, rows("RADIO"), strict=True)):
        _, g, batch, pos, tick, offset, stamp, _ = packet
        require(
            issued[n][0] == n and 0 < issued[n][1] <= decoded[2 * n][6],
            "radio emission",
        )
        require(
            last < (batch, pos)
            and 0 <= pos < 64
            and raw == [n, tick]
            and tick == epoch + 19200 + n * 76800,
            "batch or tick",
        )
        last = (batch, pos)
        predicted = ns(tick) + offset
        require(predicted == stamp, "radio prediction")
        for h in range(2):
            us = 1000 - 250 * h
            require(
                decoded[2 * n + h][:6]
                == [n, h + 1, n + 1000 * h, us, predicted, predicted - us * 1000],
                "both hands",
            )
        if prior != g:
            print(
                "Radio generation,packet,batch,index,tick,stamp,offset",
                g,
                n,
                batch,
                pos,
                tick,
                stamp,
                offset,
            )
        prior = g
    camera = replay(rows("SCAL"), False)
    slots = [r for r in camera if r[0] == 4]
    led = [r for r in camera if r[0] == 5]
    frames = rows("LED")
    raw_sof = rows("SOF")
    emitted = rows("VIEW")
    require(len(emitted) == 200, "serialized slots")
    require(
        (len(slots), len(led), len(frames), len(raw_sof)) == (200, 100, 25, 25),
        "camera count",
    )
    previous = None
    for pulse in range(50):
        lines_per_frame = 20 if pulse % 2 else 200
        correction = 52000 + 133483 + 19069 * lines_per_frame // 2
        tick = (
            epoch
            + 307200
            + pulse * 384000
            + (correction * 19200000 + SECOND // 2) // SECOND
        )
        values = [0] * 4
        for slot, k in enumerate((0, 2, 1, 3)):
            _, g, p, j, f, raw, offset, _ = slots[pulse * 4 + slot]
            view = emitted[pulse * 4 + slot]
            require(
                view[:-1] == [p, j, f, lines_per_frame, tick, raw] and view[-1] > 0,
                "emitted slot and observed source",
            )
            if pulse % 2:
                require(view[-1] <= frames[pulse // 2][2], "camera emission order")
            require((p, j, f, raw) == (pulse, slot, k, ns(tick)), "slot source")
            values[k] = raw + offset - correction
            if pulse % 2:
                require(
                    led[pulse // 2 * 4 + slot]
                    == [5, g, pulse, k, raw + offset, 20, values[k], 0],
                    "corrected slot",
                )
        if pulse % 2:
            n = pulse // 2
            predicted = centre(values)
            require(
                raw_sof[n] == [n, tick] and frames[n][1] == predicted, "camera mean"
            )
            residual = predicted + correction - ns(tick)
            if previous != residual:
                print(
                    "Camera set,tick,slots,mean,residual",
                    n,
                    tick,
                    values,
                    predicted,
                    residual,
                )
            previous = residual
    print(
        "All calibration assignments, radio batches, decoded hands and camera slots reconciled"
    )


def controls() -> None:
    for radio, change in ((True, -53), (False, -1)):
        data = []
        t = 0
        for g, offset in enumerate((0, change)):
            data.append([3, g, g, g, SECOND * g, 0, 0, 0])
            best = 2**63 - 1
            for i in range(16 if radio else 8):
                t = 19200001 + g * 19200000 + 12 * i
                width = 7 if i == 0 else 3
                left = ns(t) + offset - width // 2
                data.append([1, g + 1, i, left, t, left + width, best, 0])
                if width < best:
                    best = width
                    data.append([2, g + 1, i, offset, best, 0, 0, 0])
            data.append(
                [
                    4,
                    g + 1,
                    1,
                    1,
                    t,
                    offset if radio else ns(t),
                    ns(t) + offset if radio else offset,
                    0,
                ]
            )
        data.append([9, len(data), 0, 0, 0, 0, 0, 0])
        x, y = replay(data, radio)
        field = 5 if radio else 6
        require(y[field] - x[field] == change, "offset transition")
        require(ns(t + 76800) + change - ns(t) == 4000000 + change, "exact step")
        for field in (2, 3, 4):
            bad = [r.copy() for r in data]
            bad[4][field] += 1
            try:
                replay(bad, radio)
            except ValueError:
                continue
            raise ValueError("accepted false winner")
    require(
        centre([100, 99, 99, 99]) == 100
        and centre([99, 100, 100, 100]) == 99
        and centre([99] * 4) == 99,
        "signed mean",
    )
    print(
        "Exact -53/-1 ns, odd midpoint, tie, false winner and signed mean controls passed"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--controls"]:
        controls()
    else:
        score(Path(sys.argv[1]))
