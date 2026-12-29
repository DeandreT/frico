# SPDX-License-Identifier: MIT
"""Offline reader for the fixture's lock journal and SDK stream."""

from collections import Counter
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path
import struct
import subprocess
import sys
from typing import cast

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frame_clock_replay as clocks
import frame_optical_score as parent
from frame_optical_score import MS, WIRE, require

START, DARK, RETURN, END = (v * MS for v in (320, 1000, 4040, 4720))
Rows = list[list[int]]
Frames = list[tuple[int, int, Rows]]
Picks = dict[int, tuple[int, int, int, int, int]]


def rows(text: str, label: str) -> Rows:
    return [
        list(map(int, s.split()[1:]))
        for s in text.splitlines()
        if s.startswith(label + " ")
    ]


def journal(events: Rows, footer: Rows) -> tuple[Frames, Picks]:
    """Replay mutex order, independent of query reservation or callback order."""
    generation = 0
    commits = {}
    picks: Picks = {}
    frames: Frames = []
    tracked = [0, 0]
    resets = [0, 0]
    pending = False
    for i, row in enumerate(events):
        serial, gen, frame, q, h, sample, stamp, state, *stats = row
        require(serial == i and h in (0, 1) and len(stats) == 10, "lock record")
        live = stats.pop()
        if q == -1:
            require(live in (0, 1), "fusion state")
            # A frame batch can itself process IMUs before process_frame.
            before = stats[1] if frame else live
            require(
                before <= tracked[h] and (not frame or stats[2] == live),
                "unexplained tracking or mismatched frame",
            )
            if tracked[h] and (not before or not live):
                resets[h] = gen
                print(
                    "fusion loss hand/generation/phase",
                    h,
                    gen,
                    "optical" if before else "batch IMU" if frame else "IMU",
                )
            tracked[h] = live
            require(h == int(pending) and gen == generation + 1, "commit order")
            pending = not pending
            commits[gen, h] = (sample, stamp, state)
            if h:
                generation = gen
                require(frame == events[i - 1][2], "split commit")
                if frame:
                    frames.append(
                        (
                            gen,
                            frame,
                            [events[i - 1][8:-1] + [resets[0]], stats + [resets[1]]],
                        )
                    )
                    resets = [0, 0]
        else:
            require(
                not pending
                and gen == generation
                and not frame
                and q >= 0
                and q not in picks,
                "selection generation",
            )
            if gen:
                require(
                    commits[gen, h] == (sample, stamp, state), "publication mismatch"
                )
            else:
                require(sample == stamp == 0 and not (state & 1), "initial selection")
            picks[q] = (gen, h, sample, stamp, state)
    require(not pending and footer == [[len(events), generation]], "journal truncation")
    return frames, picks


def transitions(
    frames: Frames, solves: Rows, work: Rows, h: int, failures: set[str]
) -> tuple[int, int, int]:
    confirmations = 0
    seen = Counter()
    miss = loss = lock = accept = 0
    times = {}
    accepted_at = 0
    for i, ((gen, frame, hands), solve, timing) in enumerate(
        zip(frames, solves, work, strict=True)
    ):
        body, before, after, init, method, camera, locked, bodies, accepted, reset = (
            hands[h]
        )
        require(
            frame == solve[0] == timing[0]
            and [accepted, after, init] == [solve[2 + h], solve[4 + h], solve[6 + h]],
            "solver join",
        )
        require(
            all(x in (0, 1) for x in (body, before, after, init, locked, accepted))
            and -1 <= method <= 3
            and -1 <= camera < 4
            and 0 <= bodies <= 3,
            "solver state",
        )
        if not body or init != (body and not before):
            failures.add("dispatch")
        hidden = not h and 25 <= i < 101
        if reset:
            confirmations = 0
            seen["reset"] += 1
            between = not h and miss and reset < gen and i == 101
            if (hidden or between) and not loss:
                loss = reset
            else:
                failures.add("unexpected reset")
        if i < 8:
            if init:
                times.setdefault("initial dispatch", frame)
            if init and method >= 0:
                times.setdefault("initial discovery", frame)
            if after:
                times.setdefault("initial tracking", frame)
            if accepted:
                times.setdefault("initial acceptance", frame)
        if hidden and (method >= 0 or locked or accepted or (not before and after)):
            failures.add("dark identification")
        if not h and i >= 101:
            if init and method >= 0:
                times.setdefault("first confirmation", frame)
            if init and after:
                times.setdefault("fusion lock", frame)
            if before and body:
                times.setdefault("first opportunity", frame)
                if accepted:
                    times.setdefault("first acceptance", frame)
        if init:
            seen["init"] += 1
            if method == -1:
                require(camera == -1, "failed discovery")
                confirmations = 0
                seen["failed"] += 1
            else:
                require(method < 3 and camera >= 0, "discovery")
                confirmations += 1
                seen["confirmations"] += 1
            require(
                not accepted
                and confirmations == bodies
                and after == (confirmations == 3),
                "init/ordinary overlap or reused confirmation",
            )
            if after:
                require(bool(locked), "fusion without hand lock")
                if not h and i >= 101 and not lock:
                    lock = gen
        elif before:
            confirmations = 0
            require(
                not accepted or (bool(after and locked) and method >= 0),
                "ordinary acceptance",
            )
            if method < 0:
                seen["negative"] += 1
            elif not accepted:
                seen["rejected"] += 1
            if hidden and not accepted and not miss:
                miss = gen
            if i >= 101:
                seen["opportunities"] += 1
                if not h and accepted and not accept:
                    accept, accepted_at = gen, frame
        if i >= 8:
            seen["pre" if i < 25 else "middle" if i < 101 else "return"] += accepted
    print(
        "hand",
        h,
        "initial exposure ns",
        {k: v for k, v in times.items() if k.startswith("initial")},
    )
    if "initial tracking" not in times:
        failures.add("acquisition")
    if seen["pre"] < 16 or (h and seen["middle"] < 69):
        failures.add("lit acceptance")
    if seen["return"] < 16:
        failures.add("restored acceptance")
    if not h and not (0 < miss <= loss < lock < accept):
        failures.add("loss/relock")
    print(
        "hand",
        h,
        "solver",
        dict(seen),
        "miss/reset/lock/accept generations",
        miss,
        loss,
        lock,
        accept,
    )
    if not h:
        print(
            "exposure deltas from first restored exposure ns",
            {
                key: t - frames[101][1]
                for key, t in times.items()
                if not key.startswith("initial")
            },
        )
    return miss, accept, accepted_at


def fresh_after(gen: int, sample: int, accept: int, accepted_at: int) -> bool:
    # Input stamps are in the mapped exposure domain. Processing order
    # comes from the lock journal, never from wall-clock coincidence.
    return bool(accept and gen > accept and sample > accepted_at)


def gaps(times: list[int], lo: int, hi: int) -> int:
    points = [lo, *sorted({t for t in times if lo <= t < hi}), hi]
    return max(b - a for a, b in pairwise(points))


def score(path: str, models: str) -> bool:
    mapped = (
        subprocess.run(
            [
                sys.executable,
                "-IB",
                str(Path(__file__).with_name("frame_clock_replay.py")),
                path,
            ],
            check=False,
        ).returncode
        == 0
    )
    print("independent exact calibration", mapped)
    # frame_runner.prepare replaces the standalone scorer's exit with this return.
    staged_score = cast(
        Callable[
            [str, str],
            tuple[str, int, parent.Lookup, list[str], bool, bool, bool, bool, bool],
        ],
        parent.score,
    )
    text, zero, lookup, queries, unload, lifecycle, cadence, sync, transport = (
        staged_score(path, models)
    )
    print(
        "strict unload/lifecycle/literal cadence/skew and arrival/transport",
        unload,
        lifecycle,
        cadence,
        sync,
        transport,
    )
    frames, picks = journal(rows(text, "LOCK"), rows(text, "LOCKEND"))
    require(
        len(frames) == 118 and set(picks) == set(range(len(queries))),
        "frame/query inventory",
    )
    require(
        [f[1] for f in frames] == [r[1] for r in rows(text, "LED")], "exposure sequence"
    )
    fail, raw, replay = evaluate(text, zero, lookup, queries, frames, picks)
    for mode, payload in (("0", replay), ("callbacks", raw)):
        if mode == "callbacks":
            try:
                payload.extend(parent.callback_records(text))
            except ValueError as error:
                print("SDK inventory", error)
                fail.add("SDK")
                continue
        if subprocess.run(
            ["./native", models, mode], input=payload, check=False
        ).returncode:
            fail.add("SDK" if mode == "callbacks" else "signed replay")
    print(
        "strict failures", sorted(fail), "numerical results diagnostic if inputs fail"
    )
    return bool(fail) or not all((unload, lifecycle, cadence, sync, transport, mapped))


def evaluate(
    text: str,
    zero: int,
    lookup: parent.Lookup,
    queries: list[str],
    frames: Frames,
    picks: Picks,
) -> tuple[set[str], bytearray, bytearray]:
    fail = set()
    transitions(frames, rows(text, "SOLVE"), rows(text, "WORK"), 1, fail)
    miss, accept, accepted_at = transitions(
        frames, rows(text, "SOLVE"), rows(text, "WORK"), 0, fail
    )
    raw = bytearray(struct.pack("<qq", zero, len(queries)))
    replay = bytearray(struct.pack("<q", zero))
    previous, last_gen, last_source = [0, 0], [0, 0], [0, 0]
    calls, first, sources = [[], []], [[], []], [set(), set()]
    presence = [[], []]
    requests = [[], []]
    counts = [Counter(), Counter()]
    chronology = [{}, {}]
    recovery_query = -1
    recovery = 0
    for i, line in enumerate(queries):
        data = bytes.fromhex(line)
        fields = WIRE.unpack(data)
        q, s = fields[:2]
        h = fields[7]
        unknown = bool(
            s
            and (
                s not in lookup
                or lookup[s][0] != h
                or lookup[s][3] > fields[3]
                or fields[2] < s
            )
        )
        if unknown:
            require(h in (0, 1), "unknown hand")
            counts[h]["unknown"] += 1
            fail.add("unknown source")
        # Preserve the wire and SDK joins even when source attribution fails.
        h, q, s, flags, optical, status, cb, on, valid, result, *_ = parent.decode(
            data, lookup, previous, i
        )
        state = (
            fields[9] | fields[10] << 1 | fields[11] << 2 | optical << 3 | status << 5
        )
        gen, *selected = picks[i]
        require(
            selected == [h, s, fields[2], state] and gen >= last_gen[h],
            "selected query",
        )
        last_gen[h] = gen
        counter = lookup[s][1] if s and not unknown else -1
        raw.extend(data + struct.pack("<q", counter))
        c = counts[h]
        if not s:
            if last_source[h] or flags or fields[9]:
                fail.add("unstamped regression")
            else:
                c["initial"] += 1
        else:
            if not c["initial"]:
                fail.add("acquisition")
            c["stamped"] += 1
            if s < last_source[h]:
                fail.add("source regression")
            last_source[h] = s
        t = cb - zero
        ok = (on, valid, result) == (1, 1, 200)
        firsts = chronology[h]
        for label, condition in (
            ("unstamped", not s),
            ("stamped", s and not unknown),
            ("placed", flags),
            ("position", flags & 32),
            ("selected_101", counter == h * 1000 + 100),
            ("selected_101_or_later", counter >= h * 1000 + 100),
        ):
            if condition:
                firsts.setdefault(label, q - zero)
        if ok:
            firsts.setdefault("callback200", t)
        age = cb - s
        if START <= t < END or START <= q - zero < END:
            if not s:
                c["moving unstamped"] += 1
                fail.add("unstamped")
            else:
                c["max age ns"] = max(c["max age ns"], age)
                if s > q or age > 25 * MS:
                    fail.add("source age")
        if parent.following(h, counter):
            if q - zero < END or t < END:
                fail.add("early tail")
            continue
        # Predictor evidence depends on the selected input, independently
        # of what the provider later reports at SDK entry.
        if (
            not unknown
            and START <= q - zero < END
            and parent.eligible(q - s, flags, optical, status)
        ):
            replay.extend(data)
        if not 0 <= t < END:
            continue
        if counter == 1000 * h + 100:
            c["sample 101"] += 1
        if t < START:
            continue
        presence[h].append(t)
        grant = ok or bool(flags & 32)
        fresh = (
            not unknown
            and ok
            and s <= q
            and parent.eligible(age, flags, optical, status)
        )
        c["position tracked"] += bool(flags & 32)
        c["valid Running_OK"] += ok
        if not h and DARK <= t < RETURN and grant:
            c["physical"] += 1
            fail.add("physical")
        if not h and t >= DARK:
            eligible = (
                t >= RETURN and fresh and fresh_after(gen, s, accept, accepted_at)
            )
            if recovery and not eligible:
                fail.add("source regression")
                # The waiting interval ended at first recovery. A later
                # regression is neither a premature return nor a dark grant.
                continue
            if not eligible:
                if miss and gen >= miss and grant:
                    c["post-miss grants"] += 1
                    fail.add("causal")
                phase = "dark" if t < RETURN else "waiting"
                c[phase + " held"] += bool(flags) and not parent.eligible(
                    0, flags, optical, status
                )
                c[phase + " inferred"] += flags == 0
                c[phase + " invalid"] += not valid
                c[phase + " position tracked"] += bool(flags & 32)
                c[phase + " valid Running_OK"] += ok
                if t >= RETURN and grant:
                    fail.add("premature")
                continue
            if not recovery:
                recovery = t
                recovery_query = i
                print(
                    "restore to fresh SDK ns",
                    t - RETURN,
                    "accept exposure to SDK ns",
                    cb - accepted_at,
                )
        if not fresh:
            fail.add("peer freshness" if h else "lit freshness")
            continue
        calls[h].append(t)
        requests[h].append(q - zero)
        if s not in sources[h]:
            sources[h].add(s)
            first[h].append(t)
    if not recovery or recovery - RETURN > 100 * MS:
        fail.add("return delay")
    for h in (0, 1):
        print("hand", h, "first ns", chronology[h])
        if not counts[h]["initial"] or not sources[h]:
            fail.add("acquisition")
        if gaps(presence[h], START, END) > 100 * MS:
            fail.add("callback absence")
        print("hand", h, dict(counts[h]), "distinct", len(sources[h]))
        windows = [(START, DARK), (500 * MS + h * 250000, DARK), (RETURN, END)]
        if h:
            windows.extend([(DARK, RETURN), (START, END)])
        for lo, hi in windows:
            span = [
                gaps(times, lo, hi)
                for times in (
                    calls[h],
                    first[h],
                    [s - zero for s in sources[h]],
                    requests[h],
                )
            ]
            print("gaps ns", h, lo, hi, span)
            if max(span) > 100 * MS:
                fail.add("coverage")
    raw.extend(struct.pack("<q", recovery_query))
    return fail, raw, replay


def controls(path: Path) -> None:
    text = path.read_text()
    events, footer = rows(text, "LOCK"), rows(text, "LOCKEND")
    frames, picks = journal(events, footer)
    require(
        len(frames) == len(picks) == 1 and frames[0][0] == picks[0][0],
        "real locked selection",
    )
    index = next(i for i, row in enumerate(events) if row[3] == 0)
    for field in (0, 1, 5, 6, 7):
        altered = [r.copy() for r in events]
        altered[index][field] += 1
        try:
            journal(altered, footer)
        except ValueError:
            continue
        raise AssertionError(field)
    assert not fresh_after(12, 4196, 10, 4198)
    assert not fresh_after(10, 4200, 10, 4198)
    assert fresh_after(11, 4200, 10, 4198)
    assert gaps([4200, 4208], 4198, 4212) == 8
    print(
        "Locked native Runner, negative discovery, generation and source controls passed"
    )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        clocks.controls()
    elif sys.argv[1] == "--controls":
        controls(Path(sys.argv[2]))
    else:
        sys.exit(score(*sys.argv[1:]))
