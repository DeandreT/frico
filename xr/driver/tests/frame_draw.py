# SPDX-License-Identifier: MIT
"""Recover the submit worker's bounded clock window after scene validation."""

from itertools import pairwise
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from frame_trace import Event


PHASES = (
    "",
    "progress",
    "draw",
    "indexed",
    "state-ready",
    "submit",
    "derived",
    "derived-done",
    "geometry",
    "geometry-done",
    "submit-done",
    "draw-return",
    "fragment",
    "setup",
    "vertex",
    "variant",
    "LLVM",
    "LLVM-done",
    "variant-done",
    "buffer-return",
)

# A shader callback is nested; after it returns, resume the enclosing path.
NEXT = {
    2: (4,),
    3: (4,),
    4: (5,),
    5: (6, 8, 10),
    6: (7,),
    7: (8,),
    8: (9,),
    9: (10,),
    10: (11,),
    12: (15,),
    13: (15,),
    14: (15,),
    15: (16, 18),
    16: (17,),
    17: (18,),
}


def window(
    events: list["Event"], lines: list[bytes]
) -> list[tuple[int, int, int, int]]:
    """Validate physical timing words before trimming an overwritten prefix."""
    reaps = [
        line.split() for line in lines if line.startswith(b"BOOT-REAP vrcompositor ")
    ]
    snapshots = [line.split() for line in lines if line.startswith(b"TRACE-SLOTS ")]
    if (
        len(reaps) != 1
        or len(reaps[0]) != 3
        or not reaps[0][2].isdigit()
        or len(snapshots) != 1
    ):
        return []
    reap = int(reaps[0][2])
    if not max(e.ns for e in events) <= reap <= int(snapshots[0][2]):
        return []
    cursor = next(e for e in events if e.kind == 51)
    count = cursor.result // 16
    rows = [e for e in events if e.kind in (56, 57)]
    if not rows:
        return []
    header, *words = rows
    total = header.result
    if (
        header.kind != 56
        or header.slot <= cursor.slot
        or header.ns < cursor.ns
        or not 1 <= total <= 16383
        or len(words) != min(total, 32)
        or any(
            (e.chain, e.call, e.x, e.y) != (1, cursor.call, cursor.x, cursor.y)
            for e in rows
        )
    ):
        return []

    marks = []
    for i, e in enumerate(words):
        seq = e.result >> 49
        ordinal = (e.result >> 34) & 32767
        phase = (e.result >> 29) & 31
        us = e.result & ((1 << 29) - 1)
        ns = header.ns + us * 1000
        if (
            e.kind != 57
            or not total - len(words) < seq <= total
            or (seq - 1) % 32 != i
            or not 0 < phase < len(PHASES)
            or not 0 < ordinal <= count
            or ns > reap
            or e.ns < header.ns
            or (seq <= 32 and ns > e.ns)
            or (seq > 32 and ns + 999 < e.ns)
        ):
            return []
        # A rank sample can publish late, but a later marker cannot be behind it.
        for r in events:
            if r.kind not in (52, 53):
                continue
            n, p = divmod(r.result, 16)
            if r.ns <= ns and (n > ordinal or (9 <= p <= 14 and phase != 19)):
                return []
            if r.kind == 52 and r.ns > ns + 999 and n < ordinal:
                return []
        marks.append((seq, ordinal, phase, us))
    marks.sort()
    if any(a[3] > b[3] or a[1] > b[1] for a, b in pairwise(marks)):
        return []
    return marks


def describe(events: list["Event"], lines: list[bytes]) -> str:
    """Caller has validated compositor identity, slots, live sync and scene order."""
    unknown = "unknown"
    marks = window(events, lines)
    if not marks:
        return unknown
    cursor = next(e for e in events if e.kind == 51)
    count, stage = divmod(cursor.result, 16)
    header = next(e for e in events if e.kind == 56)
    total = header.result
    # A wrapped prefix may start inside shader work. Never invent its entry.
    if total > 32:
        while marks and marks[0][2] not in (1, 2, 3):
            marks.pop(0)
    if not marks:
        return unknown
    previous = command = elapsed = enclosing = 0
    output = []
    for _, ordinal, phase, us in marks:
        if previous == 19:
            return unknown
        if phase in (1, 2, 3, 19):
            if (
                previous not in (0, 1, 11)
                or ordinal < command
                or (phase != 19 and ordinal == command)
            ):
                return unknown
            if (phase == 1 and ordinal % 16) or (
                (command or total <= 32) and ordinal > (command // 16 + 1) * 16
            ):
                return unknown
            command = ordinal
        elif ordinal != command:
            return unknown
        elif phase in (12, 13, 14):
            if enclosing or previous not in (2, 3, 5, 6, 7, 8, 9):
                return unknown
            enclosing = previous
        elif phase not in NEXT.get(previous, ()):
            return unknown
        previous = phase
        if phase == 18:
            previous, enclosing = enclosing, 0
        elapsed = us
        output.append(f"{ordinal}:{PHASES[phase]}@{us}")

    if (
        (stage == 14) != (previous == 19)
        or (previous == 19 and command != count)
        or (stage == 3 and (command != count or previous == 1))
        # A completed draw can keep its ordinal through unbind and cleanup,
        # but another command (including a barrier) advances the ordinal.
        or (previous == 11 and command == count and stage not in (3, 9, 10, 11, 12, 13))
        or (previous not in (1, 11, 19) and (count != command or stage != 3))
        or (count // 16 > command // 16)
    ):
        return unknown
    if previous == 19 and not any(
        e.kind == 54 and e.ns >= header.ns + elapsed * 1000 for e in events
    ):
        return unknown
    return (
        f"from {header.ns} ns (ordinal:phase@us, unpaired durations unknown): "
        + " ".join(output)
    )
