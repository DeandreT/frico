# SPDX-License-Identifier: MIT
"""Moving provider: keep delivery, cadence, pose and lifecycle verdicts separate."""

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
WIRE = struct.Struct("<6q8i21d2iq4i7d")


Rows = list[list[int]]
Lookup = dict[int, tuple[int, int, int, int]]


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def ledger(rows: Rows, tail: Rows, origin: int) -> tuple[Lookup, int, int]:
    require(len(rows) == 500 and len(tail) == 2, "missing or extra decoded record")
    lookup = {}
    peak = skew = 0
    previous = left_packet = 0
    for k, (
        n,
        device,
        counter,
        offset,
        packet,
        sample,
        entered,
        begin,
        end,
    ) in enumerate(rows + tail):
        h = k % 2
        require(
            (n, device, counter, offset)
            == (k // 2, h + 1, k // 2 + 1000 * h, 1000 - 250 * h),
            "radio identity",
        )
        require(
            sample == packet - offset * 1000
            and sample not in lookup
            and sample <= entered <= begin <= end
            and previous <= begin,
            "sample identity",
        )
        previous = end
        if h:
            require(packet == left_packet, "split packet")
        else:
            if n:
                require(packet > left_packet, "radio order")
            left_packet = packet
        if n == 250:
            require(packet - rows[-2][4] == 4 * MS, "tail cadence")
        lookup[sample] = (h, counter, offset, entered)
        peak = max(peak, entered - sample)
        skew = max(skew, abs(packet - origin - (4 * n + 1) * MS))
    return lookup, peak, skew


def frame_account(
    slots: Rows, frames: Rows, solves: Rows, totals: list[int], origin: int
) -> tuple[list[int], list[int], list[int], list[int], Rows, Rows, Rows]:
    require(slots == [[i, 15] for i in range(50)], "slot identity")
    require(len(frames) == 25, "ingress count")
    ids: dict[int, int] = {}
    dropped: list[int] = []
    timeout: list[int] = []
    seen: list[int] = []
    acquisition: Rows = [[], []]
    accepted: Rows = [[], []]
    tracked: Rows = [[], []]
    for i, (pulse, t, entered, drops) in enumerate(frames):
        require(
            pulse == i * 2 + 1 and t not in ids and entered >= t >= origin,
            "LED identity",
        )
        require(
            drops == len(dropped) or (i != 0 and drops == len(dropped) + 1),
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
        totals == [25, len(seen), len(dropped), len(missing), len(timeout), 251, 251],
        "unreconciled Runner totals",
    )
    return seen, dropped, missing, timeout, acquisition, tracked, accepted


def timeline(
    frames: Rows,
    camera: Rows,
    work: Rows,
    solves: Rows,
    samples: Rows,
    origin: int,
    report: bool,
) -> None:
    require(
        len(camera) == len(frames) == 25 and len(work) == len(solves), "timing coverage"
    )
    require([r[0] for r in work] == [r[0] for r in solves], "worker identity")
    by_stamp = {row[0]: row[1:] for row in work}
    last_camera = last_worker = origin
    for i, (
        (_, exposure, entry, _),
        (index, begin, returned, observed, exit_ns),
    ) in enumerate(zip(frames, camera, strict=True)):
        require(
            i == index
            and last_camera <= entry <= begin <= returned <= observed <= exit_ns,
            "camera order",
        )
        last_camera = exit_ns
        # The first per-hand sample at or beyond the exact exposure is
        # sufficient for catch-up. Submission brackets bound queue insertion.
        bounds = []
        for h in (0, 1):
            crossing = next((r for r in samples[h::2] if r[5] >= exposure), None)
            if crossing is None:
                raise ValueError("no following sample")
            bounds.append(
                (
                    crossing[2],
                    crossing[5] - exposure,
                    crossing[7] - origin,
                    crossing[8] - origin,
                )
            )
        stamps = by_stamp.get(exposure)
        if stamps:
            head, solve, done, cpu, publish, published, inspected = stamps
            require(
                max(last_worker, begin)
                <= solve
                <= done
                <= publish
                <= published
                <= inspected
                and cpu >= 0
                and (head == 0 or max(last_worker, begin) <= head <= solve),
                "worker order",
            )
            last_worker = inspected
        if report:
            print(
                "Timing ns",
                i,
                "exposure/entry/push/return/stats/exit",
                [
                    v - origin
                    for v in (exposure, entry, begin, returned, observed, exit_ns)
                ],
                "counter/delta/push/return",
                bounds,
                "head/solve/end/cpu/publish/return/stats",
                [v if k == 3 or not v else v - origin for k, v in enumerate(stamps)]
                if stamps
                else "no solve",
            )


def cadence_errors(samples: Rows) -> list[tuple[int, int]]:
    return [
        (i // 2, samples[i][4] - samples[i - 2][4])
        for i in range(2, len(samples), 2)
        if samples[i][4] - samples[i - 2][4] != 4 * MS
    ]


def following(h: int, counter: int) -> bool:
    return counter == 1000 * h + 250


def eligible(age: int, flags: int, optical: int, status: int) -> bool:
    return 0 <= age <= 25 * MS and flags == 63 and optical == 1 and status in (0, 1)


Decoded = tuple[int, int, int, int, int, int, int, int, int, int, int, int, float]


def decode(data: bytes, lookup: Lookup, prev: list[int], index: int) -> Decoded:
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
    startup, still, role, cb, on, pose_valid, result, seq = values[20:28]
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
    decoded: Decoded = (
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
    return decoded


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


PRIMER = "PRIMER isolated=1 acquired_candidates=2 joined=1 pristine=1"


def observer(console: str) -> str:
    require(
        console.count("BEGIN OBSERVER\n") == console.count("END OBSERVER\n") == 1,
        "record boundaries",
    )
    _, body = console.split("BEGIN OBSERVER\n")
    text, marker, rest = body.partition("END OBSERVER\n")
    require(bool(marker) and "Power down" in rest, "kernel shutdown")
    require(
        text.splitlines().count(PRIMER) == 1
        and not re.search(r"\[\s*\d+\.\d+\]", text),
        "primer or console interference",
    )
    return text


def profile(
    machine: list[int], samples: Rows, bracket: int, origin: int, epoch: int
) -> tuple[int, int, int]:
    require(machine == [19_200_000, 4], "guest counter frequency or CPU count")
    (before, tick, after), (end_before, end_tick, end_after) = samples
    require(
        0 < before <= after < end_before <= end_after
        and 0 < tick < end_tick
        and after - before == bracket
        and origin == (before + after) // 2 + 250 * MS
        and epoch == tick + 4_800_000,
        "epoch or counter brackets",
    )
    # Interval in which the two monotonic reads of the counter occurred.
    # Compare integer conversions; do not use this diagnostic to retime input.
    return (
        end_before - after,
        end_tick * 625 // 12 - tick * 625 // 12,
        end_after - before,
    )


def clocks(
    epoch: int, raw: Rows, sof: Rows, records: Rows, frames: Rows
) -> tuple[list[int], list[int]]:
    require(
        epoch > 0 and raw == [[n, epoch + 19200 + n * 76800] for n in range(251)],
        "raw radio clock",
    )
    require(
        sof == [[i, epoch + 691200 + i * 768000 + 7223] for i in range(25)],
        "raw camera clock",
    )
    # The first is the applied offset inferred at packet entry. The second
    # is an effective four-slot mean, not an individual calibration read.
    radio = [records[2 * n][4] - t * 625 // 12 for n, t in raw]
    camera = [frames[i][1] + 376173 - t * 625 // 12 for i, t in sof]
    return radio, camera


def changes(values: list[int]) -> Rows:
    return [[i, v] for i, v in enumerate(values) if not i or v != values[i - 1]]


def query_lines(text: str) -> list[str]:
    pattern = re.compile(rf"Q ([0-9a-f]{{{2 * WIRE.size}}})")
    result: list[str] = []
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
            (4 * i + 2) * MS + h * 2,
            (4 * i + 2) * MS + h * 2 + 1,
        ]
        for i in range(251)
        for h in range(2)
    ]
    sample = [[100, 12, 106], [1100, 31, 1107]]
    args = (sample, 6, 250000103, 4800012)
    require(profile([19200000, 4], *args) == (994, 989, 1007), "counter diagnostic")
    reject(lambda: profile([24000000, 4], *args))
    reject(lambda: profile([19200000, 2], *args))
    reject(lambda: profile([19200000, 4], sample, 5, 250000103, 4800012))
    reject(lambda: profile([19200000, 4], sample, 6, 250000103, 4800013))
    payload = "a5" * WIRE.size
    suffix = "[   13.675916] platform gpio-keys: deferred probe pending: gpio-keys: failed to get gpio"
    capture = (
        f"{suffix}\nBEGIN OBSERVER\n{PRIMER}\nQ {payload}\nEND OBSERVER\nPower down\n"
    )
    require(query_lines(observer(capture)) == [payload], "separate console")
    reject(lambda: observer(capture.replace(PRIMER, "")))
    reject(lambda: observer(capture.replace("END OBSERVER", "")))
    reject(lambda: observer(capture.replace("Q ", suffix + "\nQ ")))
    reject(lambda: query_lines("Q " + payload + suffix))
    interrupted = "Q " + payload[:254] + suffix + "\n" + payload[254:]
    reject(lambda: query_lines(interrupted))
    reject(lambda: query_lines(interrupted[:-1]))
    reject(lambda: query_lines(interrupted + "a"))
    reject(lambda: query_lines(interrupted.replace("gpio", "unknown")))
    reject(lambda: query_lines("Q " + payload[:-1] + suffix))
    reject(lambda: query_lines("Q " + payload + "a"))
    rows, tail = rows[:-2], rows[-2:]
    lookup, _, _ = ledger(rows, tail, 0)
    require(not cadence_errors(rows + tail), "positive cadence")
    shifted = [r.copy() for r in rows + tail]
    for r in shifted[366:]:
        r[4] -= 1
    require(cadence_errors(shifted) == [(183, 3999999)], "exact cadence failure")
    raw = [[n, 19212 + n * 76800] for n in range(251)]
    sof = [[i, 12 + 691200 + i * 768000 + 7223] for i in range(25)]
    synthetic = [[i, t * 625 // 12 - 376173] for i, t in sof]
    a, b = clocks(12, raw, sof, shifted, synthetic)
    require(
        changes(a) == [[0, -625], [183, -626]] and changes(b) == [[0, 0]],
        "separate clock residuals",
    )
    reject(lambda: clocks(12, raw[:-1], sof, shifted, synthetic))
    raw[183][1] -= 1
    reject(lambda: clocks(12, raw, sof, shifted, synthetic))
    reject(lambda: ledger(rows[:-1], tail, 0))
    reject(lambda: ledger(rows[:1] + rows[:-1], tail, 0))
    reject(lambda: ledger(rows, tail[:1], 0))
    reject(lambda: ledger(rows, tail[::-1], 0))
    reject(lambda: ledger(rows, tail + tail, 0))
    for h in (0, 1):
        require(
            following(h, tail[h][2]) and not following(h, rows[-2 + h][2]),
            "tail status",
        )
    for col in (0, 1, 2, 3, 4, 5, 7, 8):
        corrupt = [r.copy() for r in tail]
        corrupt[0][col] += 10
        reject(lambda corrupt=corrupt: ledger(rows, corrupt, 0))
    for col in (1, 2, 3, 5):
        bad = [r.copy() for r in rows]
        bad[2][col] += 1
        reject(lambda bad=bad: ledger(bad, tail, 0))
    slots = [[i, 15] for i in range(50)]
    frames = [
        [2 * i + 1, (36 + 40 * i) * MS + 24, (37 + 40 * i) * MS, 0] for i in range(25)
    ]
    solves = [[f[1], 0, 1, 1, 1, 1, 0, 0] for f in frames]
    camera = [[i, t, t + 1, t + 2, t + 3] for i, (_, _, t, _) in enumerate(frames)]
    work = [
        [t, t + 5 * MS, t + 6 * MS, t + 7 * MS, MS, t + 8 * MS, t + 9 * MS, t + 10 * MS]
        for _, t, _, _ in frames
    ]
    timeline(frames, camera, work, solves, rows + tail, 0, False)
    reject(lambda: timeline(frames, camera, work, solves, rows, 0, False))
    reject(lambda: timeline(frames, camera[::-1], work, solves, rows + tail, 0, False))
    reject(lambda: timeline(frames, camera, work[:-1], solves, rows + tail, 0, False))
    work[0][3] = work[0][2] - 1
    reject(lambda: timeline(frames, camera, work, solves, rows + tail, 0, False))

    def check(a: Rows, b: Rows, c: Rows) -> None:
        frame_account(a, b, c, [25, 25, 0, 0, 0, 251, 251], 0)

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
    row.extend([0.0] * 7)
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
    for selection in (
        (-1, 63, 1, 1),
        (25 * MS + 1, 63, 1, 1),
        (0, 31, 1, 1),
        (0, 63, 2, 1),
        (0, 63, 1, 3),
    ):
        require(not eligible(*selection), "ineligible selection")
    good = [2 * MS, 25 * MS, 40 * MS, 25, 0, 0, 0, 100 * MS, 16]
    require(all(gates(*good).values()), "positive limits")
    for i in range(len(good)):
        bad = good.copy()
        bad[i] += -1 if i in (3, 8) else 1
        require(not all(gates(*bad).values()), "invalid limits")
    print("Exact identity, slot, selection and gate controls passed")


def callback_records(text: str) -> bytes:
    streams = [
        list(map(int, x.split()))
        for x in re.findall(r"^STREAM ([-0-9 ]+)$", text, re.MULTILINE)
    ]
    saved = re.findall(
        r"^UNLOAD role=(\d+) received=(\d+) saved=(\d+) late=(\d+)$", text, re.MULTILINE
    )
    require(len(streams) == 2 and len(saved) == 6, "callback stream count")
    for index, (stream, summary) in enumerate(zip(streams, saved[-2:], strict=True), 1):
        role, received, kept, late = map(int, summary)
        require(
            stream == [index, role, received, late] and received == kept,
            "callback inventory",
        )
    return b"".join(
        (line + "\n").encode("ascii")
        for line in text.splitlines()
        if line.startswith(("STREAM ", "CB "))
    )


def score(path: str, models: str) -> None:
    console = Path(path).read_text(errors="replace").replace("\r", "")
    text = observer(console)
    print(PRIMER, "kernel power down verified")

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
        text.count("UNLOAD complete") == 1 and text.count("UNLOAD child=0") == 2,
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
        (sets, views, sent, images, packets) == (25, 200, 251, 25, 251) and heads >= 25,
        "input counts",
    )
    records, tail = rows("INPUT"), rows("TAIL")
    lookup, peak, drift = ledger(records, tail, origin)
    errors = cadence_errors(records + tail)
    print("Radio cadence failures (index, ns)", errors)
    print(
        "Following pair: index/device/counter/offset, packet/sample/entry/push/return ns",
        [r[:4] + [v - origin for v in r[4:]] for r in tail],
    )
    frames = rows("LED")
    (epoch,) = one("EPOCH")
    machine, samples = one("PROFILE"), rows("CLOCK")
    bounds = profile(machine, samples, bracket, origin, epoch)
    print(
        "Guest Hz/CPUs",
        machine,
        "brackets ns",
        bracket,
        samples[1][2] - samples[1][0],
        "elapsed lower/counter/upper ns",
        bounds,
    )
    offsets, centres = clocks(epoch, rows("RADIO"), rows("SOF"), records + tail, frames)
    print(
        "Raw clock verified; radio/camera residual transitions ns",
        changes(offsets),
        changes(centres),
    )
    (summary,) = re.findall(
        r"Controller tracking: (\d+) LED frame sets, (\d+) solved, (\d+) replaced while waiting, (\d+) without a head pose, (\d+) solved without all IMU samples; IMU samples (\d+) left, (\d+) right",
        text,
    )
    totals = list(map(int, summary))
    print("Runner totals", totals)
    seen, dropped, missing, timeout, acquisition, tracked, accepted = frame_account(
        rows("SLOT"), frames, rows("SOLVE"), totals, origin
    )
    timeline(
        frames, rows("CAM"), rows("WORK"), rows("SOLVE"), records + tail, origin, True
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
    fresh = [{}, {}]
    replay = bytearray(struct.pack("<q", origin))
    callback_input = bytearray(struct.pack("<qq", origin, n))
    costs, spans = [], []
    initial = [0, 0]
    stamped = [0, 0]
    for i, line in enumerate(queries):
        data = bytes.fromhex(line)
        h, q, s, flags, optical, status, cb, on, valid, result, cost, span, term = (
            decode(data, lookup, prev, i)
        )
        costs.append(cost)
        callback_input.extend(data)
        callback_input.extend(struct.pack("<q", lookup[s][1] if s else -1))
        spans.append(span)
        t = q - origin
        age = q - s
        if not s:
            require(not stamped[h] and not flags, "uninitialized publication order")
            initial[h] += 1
        else:
            require(
                initial[h] > 0 and s >= records[h][5], "missing pristine observation"
            )
            stamped[h] += 1
        if s and following(h, lookup[s][1]):
            counts[h]["tail"] += 1
            require(t >= 1000 * MS, "tail selected during scored input")
            continue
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
        if s and lookup[s][1] == 1000 * h + 100:
            times[h].setdefault("selected_101", t)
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
            fresh[h].setdefault(s, t)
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
    print("Initial unstamped / exact stamped", initial, stamped)
    passed = all(initial) and all(stamped)
    for h in (0, 1):

        def gap(lo: int, h: int = h) -> int:
            return max(
                b - a
                for a, b in pairwise(
                    [lo, *[v for v in visits[h] if v >= lo], 1000 * MS]
                )
            )

        lit = sum(i >= 8 for i in accepted[h])
        post = 500 * MS + 250000 * h
        for lo in (320 * MS, post):
            selected = sorted(
                s - origin for s in fresh[h] if lo <= s - origin < 1000 * MS
            )
            first = [v for v in fresh[h].values() if v >= lo]
            for label, points in (("source", selected), ("first request", first)):
                peak_gap = max(b - a for a, b in pairwise([lo, *points, 1000 * MS]))
                print("Distinct", h, lo, label, len(points), "gap ns", peak_gap)
                passed &= peak_gap <= 100 * MS
        print(
            "Sample 101 source/ingress ns",
            [v - origin for v in records[200 + h][5:7]],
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
            and gap(post) <= 100 * MS
            and bool(tracked[h])
            and bool(visits[h])
            and not counts[h]["future"]
            and set(callbacks[h]) == {(1, 1, 200)}
        )
    print(
        "Provisional acquisition",
        passed,
        "literal spacing",
        not errors,
        "accuracy pending independent clock replay"
        if passed and not errors and lifecycle
        else "accuracy diagnostic only; original input or lifecycle gate failed",
    )
    if any(visits):
        rc = subprocess.run(
            ["./native", models, "0"], input=replay, check=False
        ).returncode
        print("Provisional pose criteria exit", rc)
        passed &= rc == 0
    callback_input.extend(callback_records(text))
    rc = subprocess.run(
        ["./native", models, "callbacks"], input=callback_input, check=False
    ).returncode
    print("Provisional numerical callback exit", rc)
    passed &= rc == 0
    print("Provisional delivery and pose", passed, "before independent clock replay")
    sys.exit(0 if passed and not errors and lifecycle and strict else 1)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        controls()
    else:
        score(*sys.argv[1:])
