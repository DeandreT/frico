# SPDX-License-Identifier: MIT
"""Passive, test-only timeline for the isolated installed guest. No stop actions."""

from collections.abc import Iterable
from itertools import zip_longest
import os
from pathlib import Path
import re
import select
import time
from uuid import uuid4

type Identity = tuple[int, int]  # PID and /proc start ticks
type Displays = tuple[Identity, Identity, Identity]
type Report = dict[str, str | int | None]

ROOT = Path("/sys/kernel/tracing/instances")
LIMIT = 2**21
PREFIX = re.compile(
    r"^.*?-(\d+)\s+(?:\(\s*[\d-]+\)\s+)?\[\d+\]\s+(?:[^\s:]+\s+)?"
    r"(\d+)\.(\d{6}):\s+(?:(?:signal|sched|task|syscalls):\s*)?(.+)$"
)


def now() -> int:
    return time.monotonic_ns() // 1000


def identity(path: Path) -> tuple[int, int, str]:
    fields = (path / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    return int(fields[19]), int(fields[1]), fields[0].decode("ascii")


def losses(stats: Iterable[str]) -> int:
    total = 0
    cpus = 0
    for text in stats:
        cpus += 1
        for name in ("overrun", "commit overrun", "dropped events"):
            values = re.findall(rf"^{name}:\s*(\d+)\s*$", text, re.MULTILINE)
            if len(values) != 1:
                raise ValueError("missing counter")
            total += int(values[0])
    if not cpus:
        raise ValueError("missing CPUs")
    return total


def events(
    lines: Iterable[str],
    roles: dict[int, str],
    manager: int,
    helper: int,
    origin: int,
    end: int,
    dropped: int,
) -> Report:
    """First observations in microseconds. Never return task IDs or trace text."""
    if dropped:
        return {"coverage": "loss"}
    result: Report = {"coverage": "selected"}
    last = -1
    exited: set[int] = set()
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        match = PREFIX.fullmatch(line)
        if not match:
            return {"coverage": "format"}
        tid, sec, sub, payload = match.groups()
        actor = int(tid)
        stamp = int(sec) * 1000000 + int(sub)
        if stamp < last or stamp > end + 1:
            return {"coverage": "clock"}
        last = stamp
        delta = stamp - origin
        role = roles.get(actor, "").removesuffix("_thread")
        key = ""
        # Check for ID reuse even in the interval between arming and request.
        if m := re.fullmatch(
            r"task_newtask: pid=(\d+) comm=.* clone_flags=([0-9a-f]+) oom_score_adj=-?\d+",
            payload,
        ):
            if int(m[1]) in roles:
                return {"coverage": "reuse"}
            if role not in ("main", "helper", "other"):
                return {"coverage": "scope"}
            flags = int(m[2], 16)
            if flags & 0x10000:  # CLONE_THREAD
                key = "new_thread"
            elif flags & 0x8000:  # CLONE_PARENT
                key = "sibling"
            else:
                key = f"{role}_child"
        elif m := re.fullmatch(
            r"signal_generate: sig=(9|15) errno=-?\d+ code=-?\d+ comm=.* pid=(\d+) grp=[01] res=(\d+)",
            payload,
        ):
            target = int(m[2])
            role = roles.get(target, "").removesuffix("_thread")
            if role not in ("main", "helper", "other") or target in exited:
                return {"coverage": "identity"}
            sender = "manager" if actor == manager else "other"
            key = f"{role}_gen{m[1]}_{sender}" if m[3] == "0" else "nonzero_generation"
        elif m := re.fullmatch(
            r"signal_deliver: sig=(9|15) errno=-?\d+ code=-?\d+ sa_handler=\S+ sa_flags=\S+",
            payload,
        ):
            if role not in ("main", "helper", "other"):
                return {"coverage": "scope"}
            key = f"{roles[actor]}_delivery{m[1]}"
        elif m := re.fullmatch(
            r"sched_process_exit: comm=.* pid=(\d+) prio=-?\d+", payload
        ):
            if int(m[1]) != actor or not role or actor in exited:
                return {"coverage": "identity"}
            exited.add(actor)
            if roles[actor].endswith("_thread") or role == "other":
                continue
            key = f"{role}_exit"
        elif m := re.fullmatch(
            r"(?:sys_wait4 -> |sys_exit_wait4:\s*)0x([0-9a-f]+)", payload
        ):
            if role != "main" or int(m[1], 16) != helper:
                return {"coverage": "scope"}
            key = "parent_wait4"
        else:
            return {"coverage": "format"}
        if actor in exited and not key.endswith("_exit"):
            return {"coverage": "identity"}
        if delta <= 1:
            return {"coverage": "boundary"}
        result.setdefault(key, delta)
    return result


def filters(roles: dict[int, str], helper: int) -> dict[str, str]:
    def ids(field: str, subset: set[str]) -> str:
        return (
            "("
            + " || ".join(f"{field} == {i}" for i, r in roles.items() if r in subset)
            + ")"
        )

    clients = {"main", "helper", "main_thread", "helper_thread", "other"}
    sig = "(sig == 9 || sig == 15) && "
    return {
        "signal/signal_generate": sig + ids("pid", clients),
        "signal/signal_deliver": sig + ids("common_pid", clients),
        "task/task_newtask": ids("common_pid", clients)
        + " || "
        + ids("pid", set(roles.values())),
        "sched/sched_process_exit": ids("pid", set(roles.values())),
        "syscalls/sys_exit_wait4": f"ret == {helper} && "
        + ids("common_pid", {"main", "main_thread"}),
    }


class Timeline:
    """Single use. The caller owns the command, verdicts, and finally block."""

    def __init__(
        self,
        *,
        main: Identity,
        helper: Identity,
        manager: Identity,
        displays: Displays,
        group: str,
    ) -> None:
        self.main, self.helper, self.manager = main, helper, manager
        self.displays, self.group = displays, group
        self.path = ROOT / ("installed-stop-" + uuid4().hex)
        self.owned = False
        self.roles: dict[int, str] = {}
        self.births: dict[int, int] = {}
        self.fds: dict[str, int] = {}
        self.origin: int | None = None
        self.data: Report = {"coverage": "unarmed"}

    def _pin(self) -> None:
        if not (
            os.geteuid() == 0
            and "systemd.wants=watch892.service"
            in Path("/proc/cmdline").read_text().split()
            and b"linux,dummy-virt"
            in Path("/sys/firmware/devicetree/base/compatible")
            .read_bytes()
            .split(b"\0")
            and any(
                x in ("frico892=first", "frico892=A", "frico892=B")
                for x in Path("/proc/cmdline").read_text().split()
            )
            and self.group.endswith("/steam.service")
        ):
            raise ValueError("fixture")
        for role, (pid, birth) in zip(
            ("main", "helper", "manager", "gamescope", "x0", "x1"),
            (self.main, self.helper, self.manager, *self.displays),
            strict=True,
        ):
            path = Path("/proc") / str(pid)
            ticks, parent, state = identity(path)
            if (
                pid <= 1
                or pid in self.roles
                or birth != ticks
                or state in ("Z", "X")
                or path.stat().st_uid != 1000
            ):
                raise ValueError("identity")
            if role in ("main", "helper"):
                if (path / "cgroup").read_text().strip() != "0::" + self.group:
                    raise ValueError("group")
                if role == "helper" and parent != self.main[0]:
                    raise ValueError("parent")
                self.fds[role] = os.pidfd_open(pid)
            self.roles[pid] = role
            self.births[pid] = birth

        # Keep expressions below tracefs's page-sized write limit. Select
        # original threads first, then other pre-existing service members.
        def workers(pid: int) -> list[Path]:
            tasks = Path("/proc") / str(pid) / "task"
            return sorted(
                (p for p in tasks.iterdir() if p.name != str(pid)),
                key=lambda p: int(p.name),
            )

        for pair in zip_longest(workers(self.main[0]), workers(self.helper[0])):
            for role, task in zip(("main_thread", "helper_thread"), pair, strict=True):
                if task is not None and len(self.roles) < 88:
                    tid = int(task.name)
                    self.roles[tid] = role
                    self.births[tid] = identity(task)[0]
        members = Path("/sys/fs/cgroup" + self.group) / "cgroup.threads"
        tids = set(map(int, members.read_text().split()))
        for tid in sorted(tids):
            if len(self.roles) == 88:
                break
            if tid not in self.roles:
                self.roles[tid] = "other"
                task = Path("/proc") / str(tid)
                self.births[tid] = identity(task)[0]
                if (task / "cgroup").read_text().strip() != "0::" + self.group:
                    raise ValueError("membership")
        self.data["omitted"] = len(tids.difference(self.roles))

    def arm(self) -> None:
        try:
            self._pin()
            self.path.mkdir(mode=0o700)
            self.owned = True
            (self.path / "tracing_on").write_text("0")
            (self.path / "trace_clock").write_text("mono")
            if "[mono]" not in (self.path / "trace_clock").read_text():
                raise ValueError("clock")
            (self.path / "buffer_size_kb").write_text("64")
            for event, expression in filters(self.roles, self.helper[0]).items():
                self.data["unavailable"] = event.split("/")[-1]
                directory = self.path / "events" / event
                if len(expression) >= 4096:
                    raise ValueError("filter")
                (directory / "filter").write_text(expression)
                (directory / "enable").write_text("1")
                if (directory / "enable").read_text().strip() != "1":
                    raise ValueError("enable")
            del self.data["unavailable"]
            (self.path / "tracing_on").write_text("1")
            for tid, birth in self.births.items():
                if identity(Path("/proc") / str(tid))[0] != birth:
                    raise ValueError("reuse")
            self.data.update(coverage="armed", selected=len(self.roles) - 4)
        except (OSError, ValueError, IndexError):
            # Pinning may have failed before the post-open identity check.
            self.data.update(coverage="setup", pidfds="unavailable")
            self._close()

    def request(self) -> None:
        self.origin = now()
        self.data["request"] = 0

    def command(self) -> None:
        if self.origin is not None:
            self.data["command"] = now() - self.origin
            self.sample()

    def sample(self) -> None:
        if self.origin is None:
            return
        for role, fd in self.fds.items():
            try:
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                for _, mask in poll.poll(0):
                    if mask & select.POLLIN:
                        self.data.setdefault(role + "_gone_by", now() - self.origin)
                    else:
                        self.data.setdefault("pidfd_gap", now() - self.origin)
            except OSError:
                self.data.setdefault("pidfd_gap", now() - self.origin)
        self.data["display_samples"] = int(self.data.get("display_samples") or 0) + 1
        for pid, birth in self.displays:
            try:
                ticks, _, state = identity(Path("/proc") / str(pid))
                if ticks != birth or state in ("Z", "X"):
                    self.data.setdefault("display_changed_by", now() - self.origin)
            except FileNotFoundError:
                self.data.setdefault("display_changed_by", now() - self.origin)
            except (OSError, IndexError, ValueError):
                self.data.setdefault("display_gap", now() - self.origin)

    def _close(self) -> None:
        for fd in self.fds.values():
            try:
                os.close(fd)
            except OSError:
                self.data["cleanup"] = "unknown"
        self.fds.clear()
        if self.owned:
            try:
                (self.path / "tracing_on").write_text("0")
            except OSError:
                self.data["cleanup"] = "unknown"
            try:
                self.path.rmdir()
                self.owned = False
            except OSError:
                self.data["cleanup"] = "failed"

    def finish(self) -> Report:
        try:
            if self.origin is not None:
                self.sample()
            if (
                self.owned
                and self.origin is not None
                and self.data["coverage"] == "armed"
            ):
                (self.path / "tracing_on").write_text("0")
                end = now()
                self.data["end"] = end - self.origin
                counters = list((self.path / "per_cpu").glob("cpu*/stats"))
                dropped = losses(p.read_text() for p in counters)
                with (self.path / "trace").open("rb") as stream:
                    raw = stream.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise ValueError("size")
                lines = raw.decode("ascii", "replace").splitlines()
                header = re.search(
                    rb"^# entries-in-buffer/entries-written: (\d+)/(\d+)\s+#P:(\d+)",
                    raw,
                    re.MULTILINE,
                )
                count = sum(
                    bool(line.strip()) and not line.startswith("#") for line in lines
                )
                if (
                    not header
                    or int(header[1]) != count
                    or int(header[2]) != count
                    or int(header[3]) != len(counters)
                ):
                    dropped += 1
                self.data.update(
                    events(
                        lines,
                        self.roles,
                        self.manager[0],
                        self.helper[0],
                        self.origin,
                        end,
                        dropped,
                    )
                )
            elif self.data["coverage"] == "armed":
                self.data["coverage"] = "no-request"
        except (OSError, ValueError, IndexError):
            self.data["coverage"] = "read"
        finally:
            self._close()
        return self.data
