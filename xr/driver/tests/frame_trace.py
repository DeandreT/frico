# SPDX-License-Identifier: MIT
"""Validate the bounded direct-display snapshot without printing process IDs."""

import re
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
