# SPDX-License-Identifier: MIT
"""Validate the bounded direct-display snapshot without printing process IDs."""

from pathlib import Path
import re
import runpy
from typing import NamedTuple


class Event(NamedTuple):
    slot: int
    kind: int
    ns: int
    pid: int
    chain: int
    call: int
    x: int
    y: int
    result: int


def decode(lines: list[bytes], *, first: bool = False) -> list[Event]:
    def single(pattern: bytes) -> int:
        matches = [m for line in lines if (m := re.fullmatch(pattern, line))]
        if len(matches) != 1:
            raise ValueError("Missing or ambiguous trace boundary or compositor")
        return int(matches[0][1])

    pid = single(rb"FRAME-CHILD vrcompositor pid=(\d+)")
    start = single(rb"TRACE-START (\d+) \d+")
    n = single(rb"TRACE-SLOTS (\d+) \d+ \d+")
    end = single(rb"TRACE-SLOTS \d+ (\d+) \d+")
    if single(rb"TRACE-END (\d+)") != n or n > 128:
        raise ValueError(f"Trace incomplete: {n} reservations, 128 slots")
    if b"FRAME-EDID absent" not in lines or any(
        b"trace unavailable" in s for s in lines
    ):
        raise ValueError("Wrong connector or failed recorder")
    records = [
        Event(*map(int, line.split()[1:]))
        for line in lines
        if line.startswith(b"TRACE-SLOT ")
    ]
    if not records or len(records) != n:
        raise ValueError("Empty or truncated trace")
    pending: dict[tuple[int, int], int] = {}
    counts: dict[int, int] = {}
    for slot, e in enumerate(records, 1):
        if (
            e.slot != slot
            or e.pid != pid
            or not start <= e.ns <= end
            or not (
                1 <= e.kind <= 9
                or (first and (10 <= e.kind <= 32 or 40 <= e.kind <= 59))
            )
        ):
            raise ValueError("Uncommitted, misordered or unattributed event")
        key = e.chain, e.call
        if e.kind == 1:
            if e.chain != slot or e.call != slot:
                raise ValueError("Invalid create ordinal")
        elif e.kind != 2 and e.chain not in counts:
            raise ValueError("No successful create for chain")
        if e.kind > 9:
            continue
        if e.kind in (1, 3, 5, 7):
            if key in pending or not (
                e.call == slot
                or (e.kind == 7 and 0 < e.call < slot and records[e.call - 1].kind == 7)
            ):
                raise ValueError("Invalid call ordinal")
            pending[key] = e.kind + 1
        else:
            if pending.pop(key, None) != e.kind:
                raise ValueError("Unpaired driver result")
            if e.kind == 2 and e.result == 0:
                counts[e.chain] = e.x
            if e.kind == 8:
                pending[key] = 9
    return records


def codegen_verified(lines: list[bytes], mode: str) -> bool:
    """Report the engine argument independently of the first-image verdict."""
    try:
        events = decode(lines, first=True)
        cursor, header, sample = (e for e in events if e.kind in (51, 56, 59))
        job = (header.call, header.x, header.y)
        (execute,) = (e for e in events if e.kind == 44 and (e.call, e.x, e.y) == job)
        stage, level = divmod(sample.result, 16)
        name = {12: "fragment", 13: "setup", 14: "vertex"}[stage]
        words = [e for e in events if e.kind == 57 and e.slot < sample.slot]
        if (
            (cursor.kind, header.kind, sample.kind) != (51, 56, 59)
            or execute.result != 1
            or execute.slot >= cursor.slot
            or any(
                (e.chain, e.call, e.x, e.y) != (1, *job)
                for e in (execute, cursor, header, sample, *words)
            )
            or not execute.ns <= cursor.ns <= header.ns <= sample.ns
            or not 7 <= len(words) <= min(header.result, 32)
            or header.result > 16383
            or any(
                e.slot < header.slot or not header.ns <= e.ns <= sample.ns
                for e in words
            )
            or (
                len(words) < 32
                and any(
                    (e.result >> 29) & 31 != phase
                    for e, phase in zip(words[-3:], (stage, 15, 16), strict=True)
                    if e.result >> 49 <= 32
                )
            )
        ):
            raise ValueError("Unattributed engine")
    except (ValueError, KeyError):
        print("MCJIT", mode, "unknown")
        return False
    print("MCJIT", mode, name, "level", level, "queue", sample.x, "serial", sample.y)
    return (mode, level) in (("default", 2), ("nopt", 0))


def report_late(lines: list[bytes], *, first: bool = False) -> None:
    """Print the independent observations before applying qualification gates."""

    def raw_slots(label: str) -> None:
        for line in lines:
            if line.startswith(b"TRACE-SLOT "):
                fields = line.decode("ascii", "replace").split()
                print(label, *fields[1:4], *fields[5:])

    for line in lines:
        if line.startswith(
            (
                b"BOOT-",
                b"FRAME-STARTUP ",
                b"FRAME-SHUTDOWN ",
                b"FRAME-REAP ",
                b"FRAME-WINDOW ",
                b"FRAME-PRESTOP ",
                b"FRAME-SKIP ",
                b"TRACE-SLOTS ",
                b"TRACE-END ",
            )
        ):
            print(line.decode("ascii", "replace"))
        elif line.startswith(b"FRAME-LIVE "):
            print(*line.decode().split()[:4])
    for marker in (b"FRAME finish", b"FRAME-SELECTION-END"):
        outcomes = [s for s in lines if s == marker or s.startswith(marker + b" ")]
        for outcome in outcomes or [marker + b" missing"]:
            print(outcome.decode("ascii", "replace"))
    slots = [line.split() for line in lines if line.startswith(b"TRACE-SLOTS ")]
    if len(slots) == 1 and slots[0][1] == b"0":
        print("Zero reservations; no recorded calls, recorder activity unconfirmed")
    if len(slots) == 1 and int(slots[0][1]) > 128:
        print("Overflow: retained prefix only; terminal outcomes unknown")
        if first:
            for line in lines:
                if line.startswith(b"TRACE-SLOT "):
                    kind = line.split()[2:3]
                    if kind in ([b"31"], [b"50"]):
                        print(
                            "Prefix cutoff marker:",
                            "path" if kind == [b"31"] else "worker",
                        )
        raw_slots("prefix")
        raise ValueError("Trace overflow")
    try:
        report(lines, first=first)
    except ValueError:
        print("Unqualified trace; raw slots without writer IDs:")
        raw_slots("slot")
        raise
    check_prestop(lines, late=True, first=first)


class FailedTrial(ValueError):
    """The trace reached final scoring; the trial did not qualify."""


def check_prestop(
    lines: list[bytes], *, late: bool = False, first: bool = False
) -> None:
    """Qualify only the marked, single-swapchain PICO arm."""
    events = decode(lines, first=first)

    def one(prefix: bytes) -> list[bytes]:
        matches = [line.split() for line in lines if line.startswith(prefix + b" ")]
        if len(matches) != 1:
            raise ValueError(f"Missing or duplicate {prefix.decode()}")
        return matches[0]

    clocks = {}
    for line in lines:
        if line.startswith(b"BOOT-CLOCK "):
            _, name, a, wall, b = line.split()
            if name in clocks:
                raise ValueError("Duplicate clock")
            clocks[name] = (int(a), int(wall), int(b))
    runpy.run_path(str(Path(__file__).with_name("frame_bootstrap.py")))["offsets"](
        {k.decode(): v for k, v in clocks.items()}
    )
    start = clocks[b"returned"][2]
    failures = []
    if first:
        diagnostic = runpy.run_path(str(Path(__file__).with_name("frame_first.py")))
        valid_structure = True
        try:
            diagnostic["explain"](events)
        except ValueError as error:
            valid_structure = isinstance(error, diagnostic["TrialFailure"])
            print("First-image evidence incomplete:", error)
            failures.append(str(error))
        if any(e.kind in (56, 57) for e in events):
            timing = runpy.run_path(str(Path(__file__).with_name("frame_draw.py")))
            evidence = "unknown"
            if valid_structure and diagnostic["scene_progress"](events) != "unknown":
                evidence = timing["describe"](events, lines)
            print("Draw timing:", evidence)
    if late:
        _, begin, code = one(b"FRAME-WINDOW")
        if code != one(b"FRAME-STARTUP")[1] or code not in (b"0", b"255"):
            raise ValueError("Unexpected launch result")
        if code == b"255":
            failures.append("startup 255 remains failed")
        if any(line.startswith(b"FRAME-SKIP ") for line in lines):
            raise ValueError("No live observation window")
        for child in (b"vrserver", b"vrcompositor"):
            before = one(b"FRAME-LIVE begin " + child)[3:]
            after = one(b"FRAME-LIVE end " + child)[3:]
            reaped = [
                s.split()[-1]
                for s in lines
                if s.startswith(b"FRAME-CHILD " + child + b" ")
            ]
            if (
                len(before) != 3
                or before[0] != b"live"
                or before != after
                or reaped != [b"pid=" + before[1]]
            ):
                failures.append("missing or changed " + child.decode())
        if int(begin) < start:
            raise ValueError("Observation before launch return")
        print("Window elapsed (ns):", int(one(b"FRAME-PRESTOP")[1]) - int(begin))
        if int(one(b"FRAME-PRESTOP")[1]) - int(begin) < 15_000_000_000:
            failures.append("short live window")
    end = int(one(b"FRAME-PRESTOP")[1])
    stop = clocks.get(b"shutdown", (end,))[0]
    if int(one(b"TRACE-SLOTS")[2]) < clocks[b"snapshot"][2]:
        raise ValueError("Trace ends before snapshot")
    if not start + 15_000_000_000 <= end <= stop <= clocks[b"snapshot"][0]:
        raise ValueError("Short or misordered observation")
    print(
        "Returned, observation end, shutdown lower bound (ns):",
        start,
        end,
        stop if b"shutdown" in clocks else "absent",
    )
    if late:
        if lines.count(b"BOOT-END") != 1:
            failures.append("missing or duplicate BOOT-END")
        quits = []
        for s in lines:
            if s.startswith(b"BOOT-EVENT vrserver runtime launcher-quit "):
                quits.append(s)
            if s.startswith(
                (
                    b"BOOT-EVENT vrserver runtime compositor-quit ",
                    b"BOOT-EVENT vrserver runtime monitor-quit ",
                )
            ):
                failures.append("early or unattributed quit")
        if (
            len(quits) != 1
            or not quits[0].endswith(b" origin=stop")
            or b"shutdown" not in clocks
            or int(quits[0].split()[4]) < clocks[b"shutdown"][2]
        ):
            failures.append("early or unattributed quit")
        complete = [
            s.split()
            for s in lines
            if s.startswith(b"BOOT-EVENT vrcompositor runtime startup-complete ")
        ]
        if len(complete) != 1 or int(complete[0][5]) >= stop:
            failures.append("no confirmed compositor startup before stop")
        if any(
            s.startswith(
                (
                    b"BOOT-UNKNOWN",
                    b"BOOT-EVENT vrstartup start ipc-307 ",
                    b"BOOT-EVENT vrclient_vrstartup start response-timeout ",
                    b"BOOT-EVENT vrclient_vrstartup start response-read-failed ",
                    b"BOOT-EVENT vrclient_vrstartup start invalid-response ",
                )
            )
            for s in lines
        ):
            failures.append("ambiguous clocks or IPC failure")
    for marker in (
        b"FRAME-PACKAGE selected tools executable; cv absent or empty; settings false",
        b"MOTION-VALUE before false",
        b"MOTION-VALUE after false",
        b"FRAME-STARTUP 0",
        b"FRAME-SHUTDOWN 0",
        b"FRAME-REAP vrserver code=1 status=0",
        b"FRAME-REAP vrcompositor code=1 status=0",
    ):
        if lines.count(marker) != 1:
            failures.append(marker.decode())
    for child in (b"vrserver", b"vrcompositor"):
        reaps = [s.split() for s in lines if s.startswith(b"BOOT-REAP " + child + b" ")]
        if (
            b"shutdown" not in clocks
            or len(reaps) != 1
            or int(reaps[0][2]) < clocks[b"shutdown"][2]
            or (late and int(reaps[0][2]) > clocks[b"snapshot"][0])
        ):
            failures.append("missing shutdown or early/missing reap")
    acquired = {}
    acquisitions = presents = paired = 0
    chain_results = {}
    calls = {}
    image_count = None
    for e in events:
        if e.chain != 1:
            raise ValueError("Unexpected swapchain")
        if e.kind > 9:
            if e.kind == 30:
                acquired.pop(e.x, None)
            continue
        if e.kind in (1, 3, 5, 7):
            if e.call != e.slot:
                raise ValueError("Reused single-chain ordinal")
            if e.kind == 5 and e.x != image_count:
                raise ValueError("Acquire count differs from created swapchain")
            calls[e.call] = e
            continue
        entry = calls[e.call]
        if e.ns < entry.ns or (e.kind in (8, 9) and e.x != entry.y):
            raise ValueError("Misordered or mismatched result")
        if e.kind == 2 and e.result == 0:
            image_count = e.x
        if e.kind == 6 and e.result in (1, 2):  # VK_NOT_READY, VK_TIMEOUT
            if e.x or e.y:
                raise ValueError("Empty poll reported an image")
            del calls[e.call]
            continue
        if e.result and not (e.kind == 4 and e.result == 5):
            failures.append(f"call {e.call} kind {e.kind} result {e.result}")
        if e.kind == 8:
            chain_results[e.call] = e
            continue
        del calls[e.call]
        if e.kind == 6:
            if e.x != 1 or not 0 <= e.y < entry.x or e.y in acquired:
                failures.append("invalid acquisition")
                acquired.pop(e.y, None)
            elif e.result == 0:
                acquired[e.y] = (entry.ns, e.ns)
                acquisitions += start <= entry.ns <= e.ns < stop
        if e.kind == 9:
            chain = chain_results.pop(e.call)
            if chain.ns > e.ns:
                raise ValueError("Queue returned before chain result")
            image = acquired.pop(entry.x, None)
            if image is None or image[1] > entry.ns:
                failures.append("unmatched presentation")
            elif start <= entry.ns <= e.ns < stop and chain.result == e.result == 0:
                presents += 1
                paired += start <= image[0]
    print(
        "Pre-stop acquire/queue successes:",
        acquisitions,
        presents,
        "matched cycles:",
        paired,
        "unterminated calls:",
        sorted(calls),
        "unpresented indices:",
        sorted(acquired),
    )
    if late:
        for kind, label in ((5, "acquire"), (7, "present")):
            entries = [e for e in events if e.kind == kind and e.ns < stop]
            returned = {
                e.call
                for e in events
                if e.kind == (6 if kind == 5 else 9) and e.ns < stop
            }
            print(
                label,
                "entries before stop:",
                len(entries),
                "open at boundary:",
                [e.call for e in entries if e.call not in returned],
            )
    if calls or paired < 2 or failures:
        raise FailedTrial(f"Incomplete or failed pre-stop trial: {failures}")


def report(lines: list[bytes], *, first: bool = False) -> None:
    events = decode(lines, first=first)
    print(f"Committed {len(events)}/128 slots; no gaps")
    descriptions = (
        "",
        "create min={x} mode={y}",
        "create return count={x} result={result}",
        "enumerate array={x} capacity={y}",
        "enumerate return count={x} result={result}",
        "acquire count={x}",
        "acquire return valid={x} index={y} result={result}",
        "present index={x} position={y}",
        "chain-result position={x} result={result}",
        "queue-return position={x} result={result}",
    )
    for e in events:
        if e.kind in (56, 57, 58):
            continue  # Rolling words carry reservation times, not marker times.
        if e.kind > 9:
            print(
                f"{e.ns} diagnostic={e.kind} anchor={e.call} x={e.x} y={e.y} detail={e.result}"
            )
            continue
        label = descriptions[e.kind].format(x=e.x, y=e.y, result=e.result)
        print(f"{e.ns} chain={e.chain} call={e.call} {label}")
        if e.kind in (1, 3, 5, 7) and not any(
            (r.chain, r.call, r.kind)
            == (e.chain, e.call, 9 if e.kind == 7 else e.kind + 1)
            for r in events
        ):
            print("No observed return", e.chain, e.call)
    for create in events:
        if create.kind != 2 or create.result:
            continue
        chain = [e for e in events if e.chain == create.chain]
        for kind, name in ((3, "enumerate"), (5, "acquire"), (7, "present")):
            if not any(e.kind == kind for e in chain):
                print("No observed entry:", name, create.chain)
        indices = [e.y for e in chain if e.kind == 6 and e.x]
        if indices:
            print(f"chain={create.chain} highest index={max(indices)} count={create.x}")
