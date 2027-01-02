# SPDX-License-Identifier: MIT
"""Read-only observer for the offline Frame display guest. Private output."""

import ctypes as c
from dataclasses import asdict
import json
import os
from pathlib import Path
import select
import sys
import time

import guest
import selector
from waiter import ROLES, Identity, Row, Sample, Trial

UNIT = b"/org/freedesktop/systemd1/unit/steamvr_2eservice"
BIN = Path("/opt/steamvr/bin/linuxarm64")
REQUEST = Path("/run/user/1000/waiter-request")
TYPES = {
    "TimeoutStartUSec": "t",
    "TimeoutStopUSec": "t",
    "MainPID": "u",
    "NRestarts": "u",
}


class ChangedInvocation(ValueError):
    """Discard a torn sample without joining a subsequent activation."""


class RoleConflict(ValueError):
    """Terminal evidence only. Never expose candidate identities."""

    def __init__(self, conflicts: list[dict[str, str]]) -> None:
        super().__init__()
        self.conflicts = conflicts


def original_state(fd: int) -> str:
    """Sample the prior pin at diagnosis, not at candidate discovery."""
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        events = poll.poll(0)
    except (OSError, ValueError):
        return "unknown"
    if not events:
        return "alive"
    flags = events[0][1]
    if flags & select.POLLIN and not flags & (select.POLLERR | select.POLLNVAL):
        return "dead"
    return "unknown"


class CandidateFailure(ValueError):
    """Categorical evidence only; never return a partial sample."""

    def __init__(self, conditions: list[dict[str, str]]) -> None:
        super().__init__()
        self.conditions = conditions


def candidate_condition(
    proc: Path, target: Path, stamp: int, group: str, generation: str
) -> str:
    if (proc / "exe").readlink() != target or birth(proc) != stamp:
        return "identity-changed"
    if (proc / "cgroup").read_text().strip() != "0::" + group:
        return "group-mismatch"
    if proc.stat().st_uid != 1000:
        return "owner-mismatch"
    raw = (proc / "environ").read_bytes()
    if not raw:
        return "environment-empty"
    key = b"INVOCATION_ID="
    entries = [entry for entry in raw.split(b"\0") if entry.startswith(key)]
    if not entries:
        return "invocation-missing"
    if len(entries) != 1:
        return "invocation-duplicate"
    if entries[0] != key + generation.encode():
        return "invocation-mismatch"
    if not raw.endswith(b"\0"):
        return "environment-truncated"
    if target.name == "vrcmd":
        argv = (proc / "cmdline").read_bytes()
        if not argv:
            return "argv-empty"
        if argv.split(b"\0")[1:] != [b"--background", b"--waitforquit", b""]:
            return "argv-mismatch"
        if (proc / "cmdline").read_bytes() != argv:
            return "argv-changed"
    # An exec can preserve both the pidfd and birth ticks across these reads.
    try:
        if (proc / "exe").readlink() != target or birth(proc) != stamp:
            return "identity-changed"
    except (FileNotFoundError, ProcessLookupError):
        return "identity-vanished"
    return ""


class FirstLookupDenied(PermissionError):
    """A member could not be classified by its initial executable link."""

    def __init__(self, rechecked: bool = False) -> None:
        super().__init__()
        self.rechecked = rechecked


class IncompleteSetup(PermissionError):
    """Keep the selector for consistency checks only, never scoring."""

    def __init__(self, pre: Row, main: Row, begin: int) -> None:
        super().__init__()
        self.pre = pre
        self.main = main
        self.begin = begin


def now() -> int:
    return time.monotonic_ns() // 1000


def scalar(bus: c.c_void_p, key: str) -> str | int:
    interface = guest.MANAGER + (b".Unit" if key == "SubState" else b".Service")
    kind = TYPES.get(key, "s")
    with guest.property_reply(
        bus, UNIT, interface, key.encode(), kind.encode()
    ) as reply:
        value = guest.basic(reply, kind)
        return value.decode() if isinstance(value, bytes) else value


def birth(proc: Path) -> int:
    return int((proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()[19])


class Processes:
    """Retain the first observed pidfds, including across service teardown."""

    def __init__(self) -> None:
        self.handles: dict[str, tuple[Identity, int]] = {}

    def close(self) -> None:
        for _, fd in self.handles.values():
            os.close(fd)

    def scan(self, group: str, generation: str) -> tuple[dict[str, Identity], set[str]]:
        live: dict[str, Identity] = {}
        pinned = set(self.handles)
        duplicates: set[str] = set()
        changed: set[str] = set()
        failures: list[dict[str, str]] = []
        denied = False
        vanished = False
        if group:
            if (
                not group.startswith("/")
                or not group.endswith("/steamvr.service")
                or ".." in Path(group).parts
            ):
                raise ValueError
            try:
                pids = (
                    (Path("/sys/fs/cgroup" + group) / "cgroup.procs")
                    .read_text()
                    .split()
                )
            except FileNotFoundError:
                pids = []
            for pid in dict.fromkeys(pids):
                proc = Path("/proc") / pid
                recognized = False
                try:
                    try:
                        target = (proc / "exe").readlink()
                    except PermissionError:
                        # Still check the other members for roles. A partially
                        # pinned scan must fail regardless of enumeration order.
                        denied = True
                        continue
                    name = target.name
                    if name not in ROLES or target != BIN / name:
                        continue
                    recognized = True
                    stamp = birth(proc)
                    fd = os.pidfd_open(int(pid))
                    try:
                        identity = (int(pid), stamp)
                        condition = candidate_condition(
                            proc, target, stamp, group, generation
                        )
                        if condition:
                            pin = "untracked"
                            if name in pinned:
                                pin = (
                                    "same"
                                    if self.handles[name][0] == identity
                                    else "different"
                                )
                            candidate = original_state(fd)
                            # Only a confirmed original exit can fall through
                            # to the normal loss collection below.
                            if (
                                condition == "identity-vanished"
                                and pin == "same"
                                and candidate == "dead"
                                and original_state(self.handles[name][1]) == "dead"
                            ):
                                vanished = True
                                continue
                            failures.append(
                                {
                                    "role": name,
                                    "condition": condition,
                                    "candidate": candidate,
                                    "pin": pin,
                                }
                            )
                            continue
                        # Classify the whole enumeration. Seeing a different
                        # candidate first must not mask a later duplicate.
                        if name in live:
                            duplicates.add(name)
                        if name in pinned and self.handles[name][0] != identity:
                            changed.add(name)
                        live[name] = identity
                        if name not in self.handles:
                            self.handles[name] = (identity, fd)
                            fd = -1
                    finally:
                        if fd >= 0:
                            os.close(fd)
                except (FileNotFoundError, ProcessLookupError):
                    vanished |= recognized
                    continue
                except PermissionError as error:
                    if failures:
                        raise CandidateFailure(failures) from error
                    raise
            if failures:
                failures.sort(key=lambda item: tuple(item.values()))
                raise CandidateFailure(failures)
            if denied and vanished and not self.handles:
                raise ValueError
        if duplicates or changed:
            raise RoleConflict(
                [
                    {
                        "role": name,
                        "condition": "duplicate"
                        if name in duplicates
                        else "different-pin",
                        "original": original_state(self.handles[name][1])
                        if name in pinned
                        else "unknown",
                    }
                    for name in sorted(duplicates | changed)
                ]
            )
        dead = set()
        for name, (_, fd) in self.handles.items():
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if poll.poll(0):
                dead.add(name)
                live.pop(name, None)
        if denied:
            # No new pin, missing original, or dead pidfd can cross this gap.
            raise FirstLookupDenied(
                not vanished
                and not dead
                and pinned == live.keys() == self.handles.keys()
            )
        return live, dead


def generation(bus: c.c_void_p, *, idle: bool = False) -> str:
    raw = guest.get(bus, "generation", UNIT, selector.decode, allow_unset=idle)
    if not raw and idle:
        return ""
    if len(raw) != 16 or not any(raw):
        raise ValueError
    return bytes(raw).hex()


def check_restarts(bus: c.c_void_p) -> None:
    # A normal start resets this counter; automatic starts retain the
    # increment made when the restart job was queued (systemd 257.7).
    if scalar(bus, "NRestarts") != 0:
        raise ChangedInvocation


def capture(bus: c.c_void_p, processes: Processes, expected: str = "") -> Sample:
    begin = now()
    first = generation(bus)
    if expected and first != expected:
        raise ChangedInvocation
    check_restarts(bus)
    if (
        scalar(bus, "TimeoutStartUSec"),
        scalar(bus, "TimeoutStopUSec"),
    ) != (90_000_000, 20_000_000):
        raise ValueError
    state = str(scalar(bus, "SubState"))
    pre, main, stop = (
        Row(*guest.get(bus, role, UNIT, selector.decode))
        for role in ("pre", "main", "stop")
    )
    pid = int(scalar(bus, "MainPID"))
    group = str(scalar(bus, "ControlGroup"))
    try:
        live, dead = processes.scan(group, first)
    except PermissionError as error:
        if processes.handles:
            if (
                not isinstance(error, FirstLookupDenied)
                or not error.rechecked
                or state not in ("start-pre", "start", "start-post", "running")
                or not pre.start
                or (pre.end and (pre.code != 1 or pre.status))
                or main.end
                or any(stop)
                or (pid and pid != main.pid)
                or (main.start and not 0 < pre.end <= main.start)
            ):
                raise
        elif (
            state != "start-pre"
            or any(main + stop)
            or pid
            or (any(pre) and (not isinstance(error, FirstLookupDenied) or pre.end))
        ):
            raise
        check_restarts(bus)
        if generation(bus) != first:
            raise ChangedInvocation from error
        raise IncompleteSetup(pre, main, begin) from error
    result = str(scalar(bus, "Result"))
    final = str(scalar(bus, "SubState"))
    check_restarts(bus)
    if generation(bus) != first:
        raise ChangedInvocation
    return Sample(
        first,
        begin,
        now(),
        pre,
        main,
        stop,
        final if final == state else "transition",
        result,
        pid,
        live,
        dead,
    )


def emit(*, eligible: bool = False, **fields: object) -> None:
    print(json.dumps({"eligible": eligible, **fields}, default=sorted), flush=True)


def observe(bus: c.c_void_p, arm: str, processes: Processes) -> None:
    baseline = generation(bus, idle=True)
    check_restarts(bus)
    if scalar(bus, "SubState") != "dead" or REQUEST.exists():
        raise ValueError
    check_restarts(bus)
    if generation(bus, idle=True) != baseline:
        raise ChangedInvocation
    armed = now()
    emit(
        armed=armed,
        baseline=baseline,
        restarts=0,
        arm=arm,
        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    )
    trial = Trial()
    deadline = armed + 140_000_000
    expected = baseline
    pending: tuple[Row, Row] | None = None
    gap_end = 0
    while now() < deadline:
        if expected == baseline:
            expected = generation(bus, idle=not baseline)
        if expected == baseline:
            check_restarts(bus)
            time.sleep(0.05)
            continue
        try:
            sample = capture(bus, processes, expected)
        except IncompleteSetup as gap:
            if arm != "natural" or REQUEST.exists() or trial.loss or trial.stop.start:
                raise
            if (processes.handles or trial.originals) and (
                not trial.witnessed_pair
                or processes.handles.keys() != trial.originals.keys()
            ):
                raise
            at = now()
            pre, main = pending or (trial.pre, trial.main)
            if (
                not max(armed, trial.last, gap_end) <= gap.begin <= at
                or not gap.pre.valid(at)
                or (gap.pre.start and gap.pre.start < armed)
                or not gap.main.valid(at)
                or not gap.pre.follows(pre)
                or not gap.main.follows(main)
            ):
                raise ValueError from gap
            gap_end = at
            pending = gap.pre, gap.main
            trial.live_since = 0
            kind = "launcher-exe-access" if gap.pre.start else "setup-process-access"
            if processes.handles:
                kind = "transition-exe-access"
            emit(incomplete=kind, observed=expected, at=at)
            time.sleep(0.05)
            continue
        except ChangedInvocation:
            emit(
                invocation_gap=now(),
                observed=expected,
                first_invocation="unknown"
                if not trial.generation
                else trial.generation,
                remaining_commands="unknown",
            )
            return
        if sample.begin < gap_end or (
            pending
            and (
                not sample.pre.follows(pending[0])
                or not sample.main.follows(pending[1])
            )
        ):
            raise ValueError
        pending = None
        request = 0
        if REQUEST.exists():
            request = int(REQUEST.read_text())
            sample.end = now()
            if not armed <= request <= sample.end:
                raise ValueError
        if sample.pre.start and sample.pre.start < armed:
            raise ValueError
        if sample.end > deadline:
            break
        trial.add(sample, request)
        emit(
            eligible=arm == "requested" and trial.request_state == "eligible",
            restarts=0,
            sample=asdict(sample),
            trial=asdict(trial),
            **trial.outcome(),
        )
        if trial.reason or sample.state in (
            "failed",
            "dead",
            "auto-restart",
            "auto-restart-queued",
        ):
            return
        if arm == "natural" and (request or trial.window):
            return
        if trial.admission:
            deadline = min(deadline, trial.admission + 40_000_000)
        time.sleep(0.05)
    emit(observer_deadline=now())


def run() -> None:
    if (
        not __debug__
        or sys.argv[1:] not in (["natural"], ["requested"])
        or os.getuid() != 1000
        or not Path("/run/frico-display-guest").is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
        or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}
    ):
        raise ValueError
    processes = Processes()
    try:
        with guest.connection("sample") as bus:
            observe(bus, sys.argv[1], processes)
    finally:
        processes.close()


def main() -> None:
    try:
        run()
    except RoleConflict as error:
        emit(unknown="RoleConflict", conflicts=error.conflicts)
        sys.exit(1)
    except CandidateFailure as error:
        emit(unknown="CandidateFailure", conditions=error.conditions)
        sys.exit(1)
    except (OSError, ValueError, AssertionError) as error:
        emit(unknown=type(error).__name__)
        sys.exit(1)


if __name__ == "__main__":
    main()
