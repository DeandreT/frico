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


def decode(lines: list[bytes]) -> list[Event]:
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
            or not 1 <= e.kind <= 9
        ):
            raise ValueError("Uncommitted, misordered or unattributed event")
        key = e.chain, e.call
        if e.kind == 1:
            if e.chain != slot or e.call != slot:
                raise ValueError("Invalid create ordinal")
        elif e.kind != 2 and e.chain not in counts:
            raise ValueError("No successful create for chain")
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


def check_prestop(lines: list[bytes]) -> None:
    """Qualify only the marked, single-swapchain PICO arm."""
    events = decode(lines)

    def one(prefix: bytes) -> list[bytes]:
        (fields,) = [line.split() for line in lines if line.startswith(prefix + b" ")]
        return fields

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
    failures = []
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
    if b"shutdown" not in clocks or any(
        int(one(b"BOOT-REAP " + child)[2]) < clocks[b"shutdown"][2]
        for child in (b"vrserver", b"vrcompositor")
    ):
        failures.append("missing shutdown or early reap")
    acquired = {}
    acquisitions = presents = paired = 0
    chain_results = {}
    calls = {}
    image_count = None
    for e in events:
        if e.chain != 1:
            raise ValueError("Unexpected swapchain")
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
            if e.result == 0 and e.x:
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
    if calls or paired < 2 or failures:
        raise ValueError(f"Incomplete or failed pre-stop trial: {failures}")


def report(lines: list[bytes]) -> None:
    events = decode(lines)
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
