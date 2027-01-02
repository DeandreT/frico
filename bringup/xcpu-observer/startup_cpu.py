# SPDX-License-Identifier: MIT
"""Manual SteamVR startup observation. Run as the session user, outside the unit."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
from itertools import islice
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

GROUP = "/user.slice/user-1000.slice/user@1000.service/session.slice/steamvr.service"
LEAF = Path("/sys/fs/cgroup" + GROUP)
PROC = Path("/proc")
EXE = "/opt/steamvr/bin/linuxarm64/vrcompositor"
HZ = os.sysconf("SC_CLK_TCK")
STEP = 0.05
ERRORS = (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError)


@dataclass(frozen=True)
class Unit:
    invocation: str
    phase: str


def manager() -> Unit:
    # Do not use MainPID: the compositor can die in ExecStartPre.
    output = subprocess.check_output(
        [
            "/usr/bin/systemctl",
            "--user",
            "--no-pager",
            "show",
            "steamvr.service",
            "--property=ControlGroup,InvocationID,ActiveState,SubState",
        ],
        env={
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "LC_ALL": "C",
        },
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=0.5,
    )
    fields = dict(line.split("=", 1) for line in output.decode().splitlines())
    token = fields["InvocationID"]
    state = fields["ActiveState"]
    if (
        fields["ControlGroup"] != GROUP
        or state not in ("activating", "active")
        or not re.fullmatch("[0-9a-f]{32}", token)
        or not int(token, 16)
    ):
        raise ValueError
    return Unit(token, "start-pre" if fields["SubState"] == "start-pre" else state)


def pin(path: Path, stack: ExitStack) -> Path:
    # Open proc directories retain struct pid identity even after number reuse.
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    stack.callback(os.close, fd)
    return Path(f"/proc/self/fd/{fd}")


def compositor(leaf: Path) -> Path | None:
    with (leaf / "cgroup.procs").open() as stream:
        members = list(islice(stream, 129))
    if len(members) > 128:
        raise ValueError
    found = []
    for member in set(members):
        pid = int(member)
        if pid <= 0:
            raise ValueError
        proc = PROC / str(pid)
        try:
            if os.readlink(proc / "exe") == EXE:
                found.append(proc)
        except (FileNotFoundError, ProcessLookupError):
            continue
    if len(found) > 1:
        raise ValueError
    return found[0] if found else None


def check(proc: Path, leaf: Path) -> None:
    if (
        not leaf.samefile(LEAF)
        or proc.stat().st_uid != os.getuid()
        or os.readlink(proc / "exe") != EXE
        or (proc / "cgroup").read_text() != f"0::{GROUP}\n"
    ):
        raise ValueError


def gpu(proc: Path) -> dict[int, int]:
    """Only read fdinfo for DRM nodes. Never open a client's device."""
    clients: dict[int, int] = {}
    try:
        with os.scandir(proc / "fd") as entries:
            count = 0
            for i, entry in enumerate(entries):
                if i >= 512:
                    return {}
                if not re.fullmatch(
                    r"/dev/dri/(card|renderD)[0-9]+", os.readlink(entry.path)
                ):
                    continue
                count += 1
                if count > 4:
                    return {}
                with (proc / "fdinfo" / entry.name).open("rb") as info:
                    data = info.read(4096)
                if not re.search(rb"(?m)^drm-driver:\s*msm$", data):
                    continue
                client = re.search(rb"(?m)^drm-client-id:\s*(\d+)$", data)
                engine = re.search(rb"(?m)^drm-engine-gpu:\s*(\d+) ns$", data)
                if not client or not engine:
                    return {}
                clients[int(client[1])] = int(engine[1])
    except ERRORS:
        return {}
    return clients


def progress(before: dict[int, int], after: dict[int, int]) -> str:
    if (
        not before
        or before.keys() != after.keys()
        or any(after[k] < v for k, v in before.items())
    ):
        return "unavailable"
    return "advanced" if before != after else "unchanged"


@dataclass(frozen=True)
class Reading:
    when: float
    ticks: int
    switches: int


def read_thread(task: Path) -> Reading:
    # The comm field can contain spaces, newlines and parentheses.
    fields = (task / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    when = time.monotonic()
    match = re.search(
        rb"(?m)^voluntary_ctxt_switches:\s*(\d+)$", (task / "status").read_bytes()
    )
    if not match or fields[0] in (b"Z", b"X"):
        raise ValueError
    return Reading(when, ticks, int(match[1]))


@dataclass(frozen=True)
class Interval:
    start: float
    end: float
    ticks: int
    switches: int
    engine: str


@dataclass
class Summary:
    """Only accepted windows contribute. Keep one paired peak per lifetime."""

    peaks: dict[int, tuple[int, str, Interval]] = field(default_factory=dict)
    lives: int = 0
    gaps: int = 0
    discarded: int = 0

    def encode(self) -> bytes:
        lines = [f"CPU1 {self.lives} {self.gaps} {self.discarded}"]
        for life in (1, 2):
            if life not in self.peaks:
                lines.append("-")
                continue
            invocation, phase, peak = self.peaks[life]
            elapsed = round((peak.end - peak.start) * 1000)
            cpu = round(peak.ticks * 1000 / HZ)
            lines.append(
                f"{invocation} {phase} {elapsed} {cpu} {peak.switches} {peak.engine}"
            )
        return ("\n".join(lines) + "\n").encode("ascii")


def window(proc: Path, leaf: Path, deadline: float) -> tuple[list[Interval], int]:
    intervals: list[Interval] = []
    gaps = 0
    previous: dict[str, Reading] = {}
    engines: dict[int, int] = {}
    tasks: dict[str, Path] = {}
    with ExitStack() as stack:
        for step in range(9):
            if step:
                time.sleep(STEP)
            if time.monotonic() >= deadline:
                break
            try:
                check(proc, leaf)
                start = time.monotonic()
                with os.scandir(proc / "task") as listing:
                    names = [entry.name for entry in islice(listing, 129)]
                if len(tasks.keys() | set(names)) > 128:
                    raise ValueError
                current: dict[str, Reading] = {}
                gaps += len(previous.keys() - set(names))
                for name in names:
                    try:
                        if name not in tasks:
                            tasks[name] = pin(proc / "task" / name, stack)
                        current[name] = read_thread(tasks[name])
                    except ERRORS:
                        gaps += 1
                now = gpu(proc)
                check(proc, leaf)
                if time.monotonic() - start > 0.015:
                    gaps += 1
                    previous = {}
                    continue
            except ERRORS:
                gaps += 1
                break
            change = progress(engines, now)
            for name, b in current.items():
                a = previous.get(name)
                if a is None:
                    continue
                if (
                    b.ticks < a.ticks
                    or b.switches < a.switches
                    or b.when - a.when > 0.1
                ):
                    gaps += 1
                    continue
                intervals.append(
                    Interval(
                        a.when,
                        b.when,
                        b.ticks - a.ticks,
                        b.switches - a.switches,
                        change,
                    )
                )
            previous, engines = current, now
    return intervals, gaps


def sample_lifetime(
    proc: Path,
    leaf: Path,
    before: Unit,
    origin: float,
    deadline: float,
    label: str,
    rows: list[str],
    summary: Summary | None = None,
    ordinal: int = 1,
) -> int:
    gaps = 0
    for _ in range(10):
        if time.monotonic() >= deadline:
            break
        values, missed = window(proc, leaf, deadline)
        gaps += missed
        try:
            after = manager()
            if before.invocation != after.invocation or not leaf.samefile(LEAF):
                raise ValueError
        except ERRORS:
            if summary is not None:
                summary.discarded += 1
            rows.append("Unverified invocation boundary; window discarded")
            return gaps + 1
        phase = before.phase if before.phase == after.phase else "transition"
        if not values:
            rows.append(f"{label}, {phase}: unavailable")
            return gaps + 1
        peak = max(values, key=lambda v: v.ticks)
        if summary is not None:
            best = summary.peaks.get(summary.lives)
            if best is None or peak.ticks > best[2].ticks:
                summary.peaks[summary.lives] = (ordinal, phase, peak)
        rows.append(
            f"{label}, {phase}: +{peak.start - origin:.3f}–{peak.end - origin:.3f}s "
            f"CPU {peak.ticks * 1000 / HZ:.1f} ms, voluntary {peak.switches}, "
            f"MSM {peak.engine} ({len(values)} thread pairs)"
        )
        before = after
    return gaps


def observe(summary: Summary | None = None) -> list[str]:
    origin = time.monotonic()
    deadline = origin + 45
    rows: list[str] = []
    invocations: list[str] = []
    gaps = lives = 0
    while time.monotonic() < deadline and lives < 2:
        time.sleep(STEP)
        try:
            if not LEAF.is_dir():
                continue
            with ExitStack() as stack:
                leaf = pin(LEAF, stack)
                before = manager()
                # Bracket discovery too, so a short-lived compositor need not
                # survive a systemctl round trip before the first sample.
                until = min(deadline, time.monotonic() + 1)
                candidate = None
                while time.monotonic() < until:
                    candidate = compositor(leaf)
                    if candidate is not None:
                        break
                    time.sleep(STEP)
                if candidate is None:
                    continue
                proc = pin(candidate, stack)
                check(proc, leaf)
                lives += 1
                if before.invocation not in invocations:
                    invocations.append(before.invocation)
                ordinal = invocations.index(before.invocation) + 1
                label = f"invocation {ordinal}, lifetime {lives}"
                if summary is not None:
                    summary.lives = lives
                gaps += sample_lifetime(
                    proc, leaf, before, origin, deadline, label, rows, summary, ordinal
                )
                # Do not relabel a surviving compositor as its replacement.
                while lives < 2 and time.monotonic() < deadline:
                    time.sleep(STEP)
                    if not candidate.exists() or not proc.samefile(candidate):
                        break
        except ERRORS:
            gaps += 1
            time.sleep(0.2)
    if not rows:
        rows.append("CPU and voluntary switches unavailable")
    rows.append(
        f"Observed lifetimes {lives}/2; gaps/errors {gaps}; display and callbacks unavailable"
    )
    if summary is not None:
        summary.gaps = gaps
    return rows


def publish(directory: Path) -> None:
    result = directory / "summary"
    result.unlink(missing_ok=True)
    summary = Summary()
    observe(summary)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as output:
        output.write(summary.encode())
    os.replace(output.name, result)


if __name__ == "__main__":
    if os.getuid() != 1000 or os.geteuid() != 1000:
        raise SystemExit("Unavailable: requires the ordinary session user")
    if sys.argv[1:] == ["--session"]:
        publish(Path("/run/user/1000/frico-startup-cpu"))
    elif len(sys.argv) == 1:
        print(
            "Peak sampled thread CPU per window; relative times, partial coverage only"
        )
        print(*observe(), sep="\n")
    else:
        raise SystemExit(2)
