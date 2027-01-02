# SPDX-License-Identifier: MIT
"""Decode the optional Mesa first-image stream; never synthesize WSI returns."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from frame_trace import Event

PATH = dict(
    enumerate(
        (
            "backend",
            "snapshot",
            "present",
            "submit",
            "submitted",
            "pending",
            "pending-return",
            "push",
            "software-fence",
            "fence-return",
            "display",
            "copy",
            "copied",
            "mutex-held",
            "queued",
            "atomic",
            "commit-return",
            "flip",
            "old-image-idle",
            "display-return",
            "explicit-release",
            "path-cut",
        ),
        10,
    )
)
WORK = dict(
    enumerate(
        (
            "enqueue",
            "pending-wait",
            "dispatch",
            "complete-wait",
            "execute",
            "flush",
            "signal",
            "driver-done",
            "bin",
            "worker-before-signal",
            "worker-cut",
        ),
        40,
    )
)


def sync_relation(events: list["Event"]) -> str:
    """Only attribute a single still-open binary wait and overlapping execution."""
    unknown = "unknown"
    samples = [e for e in events if e.kind == 32]
    snapshots = [e for e in events if e.kind == 11]
    presents = [e for e in events if e.kind == 12]
    waits = [e for e in events if e.kind == 15]
    if not all(
        len(group) == 1 for group in (samples, snapshots, presents, waits)
    ) or any(e.kind in (14, 16, 17, 31, 50) for e in events):
        return unknown
    sample, snap, present, wait = samples[0], snapshots[0], presents[0], waits[0]
    if (
        sample.chain != 1
        or sample.call != present.call
        or wait.call != present.call
        or not sample.x == snap.x == present.x == wait.x
        or sample.y <= snap.y
        or sample.result not in (0, 1)
        or present.result != 1
        or wait.y != 0
        or wait.slot >= sample.slot
        or sample.ns < wait.ns
    ):
        return unknown
    phases = [e for e in events if e.x == sample.x and 40 <= e.kind <= 47]
    job = [e for e in phases if e.y == sample.y]
    # The worker owns the queue from pending-wait through driver return.
    # Other threads can enqueue while it runs. Check the tail too: a serial
    # cannot restart after the sample, even if the original prefix was valid.
    if (
        len(job) < 5
        or [e.kind for e in job] != list(range(40, 48))[: len(job)]
        or job[4].slot >= sample.slot
        or (len(job) > 5 and job[5].slot <= sample.slot)
        or job[0].result != job[4].result
        or job[4].result < 1
        or job[4].ns > sample.ns
        or job[0].slot >= present.slot
        or any(
            e.y != sample.y and e.kind != 40
            for e in phases
            if e.slot >= job[1].slot and (len(job) < 8 or e.slot <= job[7].slot)
        )
    ):
        return unknown
    relation = "same" if sample.result else "different"
    return f"{relation} (queue {sample.x}, serial {sample.y})"


SCENE_PHASES = (
    "invalid",
    "setup",
    "command",
    "draw",
    "barrier",
    "internal flush",
    "internal fence_finish",
    "internal fence release",
    "command resumed",
    "list returned/unbind",
    "tail flush",
    "tail fence_finish",
    "tail fence release",
    "cleanup",
    "command buffer returned",
    "event wait loop",
)


def scene_progress(events: list["Event"]) -> str:
    """Kind 51 has a final cursor, but its slot/time mark reservation only."""
    unknown = "unknown"
    rows = [e for e in events if 51 <= e.kind <= 55]
    if not rows or rows[0].kind != 51 or not sync_relation(events).startswith("same "):
        return unknown
    cursor = rows[0]
    sample = next(e for e in events if e.kind == 32)
    job = [e for e in events if (e.x, e.y) == (sample.x, sample.y)]
    execute = next(e for e in job if e.kind == 44)
    if (
        execute.result != 1
        or cursor.call != execute.call
        or cursor.slot <= execute.slot
        or cursor.ns < execute.ns
        or any(e.chain != 1 or e not in job for e in rows)
    ):
        return unknown
    count, phase = divmod(cursor.result, 16)

    def valid(value: int, previous: int = 0) -> bool:
        n, p = divmod(value, 16)
        before, stage = divmod(previous, 16)
        if (
            not before <= n <= count
            or not p
            or (p == 1 and n)
            or (not n and p in (2, 3, 4, 5, 6, 7, 8, 15))
            or (9 <= stage <= 14 and not stage <= p <= 14)
        ):
            return False
        # Once traversal ends the ordinal freezes through cleanup and return.
        return not 9 <= p <= 14 or (n == count and p <= phase <= 14)

    if not valid(cursor.result):
        return unknown
    issued = {}
    completed = {}
    returned = None
    for e in rows[1:]:
        if e.ns < cursor.ns:
            return unknown
        if e.kind == 54:
            if (
                returned
                or e.call != cursor.call
                or e.result != count
                or phase != 14
                or e.slot <= sample.slot
            ):
                return unknown
            returned = e
        elif e.kind == 52:
            # A rank can publish late. Only constrain subsequent dispatches,
            # using every published sample so a delayed older one can't erase progress.
            if (
                returned
                or e.call != len(issued) + 1
                or e.call > 4
                or not valid(e.result, issued[e.call - 1].result if issued else 0)
                or any(not valid(e.result, rank.result) for rank in completed.values())
                or e.result % 16 == 14
                or (issued and e.ns < issued[e.call - 1].ns)
            ):
                return unknown
            issued[e.call] = e
        elif e.kind == 53:
            start = issued.get(e.call)
            if (
                not start
                or e.call in completed
                or not valid(e.result, start.result)
                or e.ns < start.ns
            ):
                return unknown
            completed[e.call] = e
        else:
            return unknown
    if (phase == 14) != bool(returned) or any(
        e.kind == 45 and (not returned or e.slot <= returned.slot) for e in job
    ):
        return unknown
    summary = f"command ordinal {count}, {SCENE_PHASES[phase]}"
    last = len(issued)
    if last not in completed:
        return summary + "; last scene completion unknown"
    then, stage = divmod(completed[last].result, 16)
    progress = (
        "later commands observed" if count > then else "no later ordinal observed"
    )
    return f"{summary}; scene {last} reached rank, sampled at {then} ({SCENE_PHASES[stage]}); {progress}"


class TrialFailure(ValueError):
    """The trace passed structural validation but failed the trial criteria."""


def explain(events: list["Event"]) -> None:
    """Use physical slot ordinals throughout, including when workers interleave."""
    path = [e for e in events if e.kind in PATH]
    work = [e for e in events if e.kind in WORK]
    if sum(e.kind == 32 for e in events) > 1:
        raise ValueError("Ambiguous live binary sync: unknown")
    for rows, cutoff, limit in ((path, 31, 21), (work, 50, 17)):
        cuts = [e for e in rows if e.kind == cutoff]
        if len(rows) > limit + 1 or len(cuts) != int(len(rows) > limit):
            raise ValueError("Invalid diagnostic budget")
        if cuts:
            print(
                "Diagnostic budget exhausted:",
                (PATH | WORK)[cutoff],
                "first omitted kind",
                cuts[0].x,
            )
    if any(e.chain != 1 for e in path + work):
        raise ValueError("Wrong diagnostic chain")
    if not path or path[0].kind != 10 or path[0].call != 1:
        raise ValueError("Missing backend selection")
    backend = path[0]
    print("DISPLAY callback, software, blit:", backend.x, backend.y, backend.result)
    if (backend.x, backend.y) != (1, 1):
        raise ValueError("Unexpected DISPLAY/software selection")

    acquire = next(
        (e for e in events if e.kind == 6 and e.result == 0 and e.x == 1), None
    )
    if not acquire:
        if path[1:] or work:
            raise ValueError("Evidence without acquisition")
        print("No successful acquisition to trace")
        return
    image = acquire.y
    snapshots = [e for e in path if e.kind == 11]
    queues = {e.x for e in snapshots}
    if not 1 <= len(queues) == len(snapshots) <= 2 or min(queues) < 1:
        raise ValueError("Invalid device queue snapshot")
    for e in snapshots + work:
        if e.call != acquire.call or e.slot <= acquire.slot:
            raise ValueError("Wrong acquisition anchor")
        if e.kind != 50 and (e.x not in queues or (e.kind != 11 and e.y <= 0)):
            raise ValueError("Unknown queue or submit")
    for e in snapshots:
        if not ((e.result == e.y == 0) or (41 <= e.result <= 47 and e.y > 0)):
            raise ValueError("Invalid worker snapshot")
        print("Queue", e.x, "last worker serial", e.y, WORK.get(e.result, "idle"))

    # Only a push made inside the traced WSI helper ties a worker job to
    # this present. Earlier work on the same queue is only a predecessor.
    pushes = [e for e in path if e.kind == 17]
    pushed = {}
    focus = next((e for e in path if e.kind == 12), None)

    entries = [
        e for e in events if e.kind == 7 and e.slot > acquire.slot and e.x == image
    ]
    phase = 11
    pending = sequence = None
    atomic = committed = flipped = released = returned = False
    errors = []
    last_commit_error = 0
    for e in path[1:]:
        k = e.kind
        print(e.ns, PATH[k], e.x, e.y, e.result)
        if k in (11, 31):
            continue
        if k == 30:
            if (
                focus
                or released
                or e.call != acquire.call
                or e.x != image
                or e.slot <= acquire.slot
                or (entries and entries[0].slot < e.slot)
            ):
                raise ValueError("Unmatched explicit release")
            released = True
            continue
        if (
            not focus
            or not entries
            or focus.x not in queues
            or focus.y != image
            or e.call != entries[0].call
            or e.slot <= entries[0].slot
        ):
            raise ValueError("Unmatched first present")
        if k in (*range(12, 20), 29) and e.x != focus.x:
            raise ValueError("Wrong present queue")
        if k in (18, 19, 29) and e.y != image:
            raise ValueError("Wrong fence or return image")
        if 20 <= k <= 28 and e.x != image:
            raise ValueError("Wrong display image")
        if k in (15, 16, 17):
            if (
                phase != 13
                or (k == 16 and pending != e.y)
                or (k != 16 and pending is not None)
            ):
                raise ValueError("Unpaired submit dependency")
            pending = e.y if k == 15 else None
            if k == 16 and e.result:
                errors.append("pending wait failed")
            if k == 17:
                # Serial allocation and this marker run under the queue mutex
                # before enqueue telemetry, worker notification and dispatch.
                if (
                    e.y <= 0
                    or any(
                        prior.x == e.x and prior.y >= e.y
                        for prior in snapshots + work + pushes
                        if prior.slot < e.slot and prior.kind != 50
                    )
                    or any(s.slot >= e.slot for s in snapshots)
                ):
                    raise ValueError("Contradictory WSI push serial")
                pushed[e.x, e.y] = e.slot
        elif k in (25, 26, 27, 28):
            if phase != 24 or sequence != e.y:
                raise ValueError("Unmatched display sequence")
            if (
                k == 25
                and not atomic
                and not committed
                and last_commit_error in (0, -13)
            ):
                atomic = True
            elif k == 26 and atomic:
                atomic, committed = False, e.result == 0
                last_commit_error = e.result
            elif k == 27 and committed and not flipped:
                flipped = True
            elif k == 28 and flipped and not released:
                released = True
            else:
                raise ValueError("Unpaired atomic, flip or idle")
        elif k == 29:
            if phase < 20 or returned or (not e.result and phase != 24):
                raise ValueError("Unmatched display return")
            returned = True
            if e.result:
                errors.append("display returned error")
        else:
            previous = {
                12: 11,
                13: 12,
                14: 13,
                18: 14,
                19: 18,
                20: 19,
                21: 20,
                22: 21,
                23: 22,
                24: 23,
            }
            if previous.get(k) != phase or pending is not None or returned:
                raise ValueError("Misordered first-image stage")
            phase = k
            if k == 24:
                sequence = e.y
                if not sequence:
                    raise ValueError("Missing display sequence")
            if k in (14, 19) and e.result:
                errors.append(PATH[k] + " failed")
            if k == 14 and not e.result and not pushes:
                errors.append("no correlated queue push")
    for e in work:
        if e.kind == 50:
            continue
        role = "context"
        if (e.x, e.y) in pushed:
            if e.slot <= pushed[e.x, e.y]:
                raise ValueError("Worker preceded its WSI push")
            role = "present-submit"
        elif focus and e.x != focus.x:
            role = "other-queue"
        elif any(e.x == q and e.y < serial for q, serial in pushed):
            role = "earlier-submit"
        print(e.ns, role, e.x, e.y, WORK[e.kind], e.result)
        if e.kind == 47 and e.result:
            errors.append(f"driver submit returned {e.result}")
    if atomic:
        errors.append("missing atomic result")
    if last_commit_error and not atomic:
        errors.append(f"unrecovered atomic error {last_commit_error}")
    if focus and not returned:
        if pending is not None:
            print("Live binary sync:", sync_relation(events))
            if any(51 <= e.kind <= 55 for e in events):
                print("Execution:", scene_progress(events))
        print(
            "Last synchronous boundary:",
            PATH[phase],
            "open pending:",
            pending,
            "open atomic:",
            atomic,
        )
        errors.append("incomplete first-image path")
    if entries and not focus and not released:
        errors.append("missing first present detail")
    if len(path) > 21 or len(work) > 17:
        errors.append("diagnostic cutoff")
    if errors:
        raise TrialFailure("; ".join(errors))
