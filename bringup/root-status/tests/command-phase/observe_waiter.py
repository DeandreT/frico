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


class IncompleteSetup(PermissionError):
    """Process scan denied before the selected launcher has started."""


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
            for pid in set(pids):
                proc = Path("/proc") / pid
                try:
                    target = (proc / "exe").readlink()
                    name = target.name
                    if name not in ROLES or target != BIN / name:
                        continue
                    stamp = birth(proc)
                    fd = os.pidfd_open(int(pid))
                    try:
                        if (proc / "exe").readlink() != target or birth(proc) != stamp:
                            raise ValueError
                        if (
                            (proc / "cgroup").read_text().strip() != "0::" + group
                            or proc.stat().st_uid != 1000
                        ):
                            raise ValueError
                        if ("INVOCATION_ID=" + generation).encode() not in (
                            proc / "environ"
                        ).read_bytes().split(b"\0"):
                            raise ValueError
                        if name == "vrcmd" and (proc / "cmdline").read_bytes().split(
                            b"\0"
                        )[1:] != [b"--background", b"--waitforquit", b""]:
                            raise ValueError
                        identity = (int(pid), stamp)
                        if name in live or (
                            name in self.handles and self.handles[name][0] != identity
                        ):
                            raise ValueError
                        live[name] = identity
                        if name not in self.handles:
                            self.handles[name] = (identity, fd)
                            fd = -1
                    finally:
                        if fd >= 0:
                            os.close(fd)
                except (FileNotFoundError, ProcessLookupError):
                    continue
        dead = set()
        for name, (_, fd) in self.handles.items():
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if poll.poll(0):
                dead.add(name)
                live.pop(name, None)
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
        if state != "start-pre" or any(pre + main + stop) or pid or processes.handles:
            raise
        check_restarts(bus)
        if generation(bus) != first:
            raise ChangedInvocation from error
        raise IncompleteSetup from error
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
    while now() < deadline:
        if expected == baseline:
            expected = generation(bus, idle=not baseline)
        if expected == baseline:
            check_restarts(bus)
            time.sleep(0.05)
            continue
        try:
            sample = capture(bus, processes, expected)
        except IncompleteSetup:
            if arm != "natural" or trial.pre.start or REQUEST.exists():
                raise
            emit(incomplete="setup-process-access", observed=expected, at=now())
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


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, AssertionError) as error:
        emit(unknown=type(error).__name__)
        sys.exit(1)
