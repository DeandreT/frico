# SPDX-License-Identifier: MIT
"""Offline seat controls only. No discovery of host mounts or processes."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import PurePosixPath
import re
import stat

SIZE = 26_214_416
LIMIT = 1024


@dataclass(frozen=True)
class Process:
    """Selected fixture metadata only; steam_pid is the parsed -steampid."""

    pid: int
    birth: int
    uid: int
    exe: PurePosixPath
    cgroup: str
    parent: int
    steam_pid: int | None = None
    live: bool = True


@dataclass(frozen=True)
class Unit:
    """One complete steam.service observation, or an explicit coverage gap."""

    invocation: str
    cgroup: str
    main: int
    members: tuple[Process, ...]
    complete: bool = True


def roles(unit: Unit, uid: int, home: PurePosixPath) -> tuple[str, str]:
    if not unit.complete or not unit.invocation or not unit.cgroup:
        return "incomplete", "incomplete"
    if not unit.cgroup.endswith("/steam.service") or not home.is_absolute():
        return "mismatch", "unknown"
    if len({p.pid for p in unit.members}) != len(unit.members):
        return "ambiguous", "ambiguous"
    if any(
        p.pid <= 0 or p.birth <= 0 or p.cgroup != unit.cgroup or p.uid != uid
        for p in unit.members
    ):
        return "mismatch", "unknown"
    root = home / ".local/share/Steam/steamrtarm64"
    main = next((p for p in unit.members if p.pid == unit.main), None)
    if main is None:
        return (
            ("absent", "absent")
            if not unit.main and not unit.members
            else (
                "mismatch",
                "unknown",
            )
        )
    if main.exe != root / "steam" or not main.live:
        return "mismatch", "unknown"
    if sum(p.live and p.exe == main.exe for p in unit.members) != 1:
        return "ambiguous", "unknown"
    children = [
        p
        for p in unit.members
        if p.parent == main.pid and p.exe.name == "steamwebhelper"
    ]
    if not children:
        return "present", "absent"
    if len(children) != 1:
        return "present", "ambiguous"
    child = children[0]
    valid = (
        child.live
        and child.exe == root / "steamwebhelper"
        and child.steam_pid == main.pid
        and child.birth >= main.birth
    )
    return "present", "present" if valid else "mismatch"


@dataclass(frozen=True)
class Capacity:
    total: int
    available: int


@dataclass(frozen=True)
class Files:
    count: int
    logical: int
    allocated: int
    full: int


@dataclass(frozen=True)
class Sample:
    capacity: Capacity | None
    files: Files | None
    client: str
    helper: str
    gaps: tuple[str, ...]


@dataclass(frozen=True)
class Change:
    available: int | None
    count: int | None
    full: int | None
    allocated: int | None


def change(a: Sample, b: Sample) -> Change:
    """Adjacent samples of one fixture only. No inference from a missing field."""
    available = None
    if a.capacity and b.capacity and a.capacity.total == b.capacity.total:
        available = b.capacity.available - a.capacity.available
    if a.files is None or b.files is None:
        return Change(available, None, None, None)
    return Change(
        available,
        b.files.count - a.files.count,
        b.files.full - a.files.full,
        b.files.allocated - a.files.allocated,
    )


def _capacity(fd: int) -> Capacity:
    fs = os.fstatvfs(fd)
    return Capacity(fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize)


class Gap(Exception):
    pass


def _scan(fd: int, dev: int, uid: int) -> dict[str, tuple[int, int, int, int]]:
    pattern = re.compile(rf"u{uid}-Shm_[0-9a-fA-F]+")
    found = {}
    with os.scandir(fd) as entries:
        for index, entry in enumerate(entries):
            if index >= LIMIT:
                raise Gap("truncated")
            if not pattern.fullmatch(entry.name):
                continue
            info = entry.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_dev != dev or info.st_uid != uid:
                raise Gap("mismatch")
            # Other sizes belong to a different class. Keep them in the
            # private comparison so a concurrent resize cannot look stable.
            found[entry.name] = (
                info.st_ino,
                info.st_size,
                info.st_blocks * 512,
                info.st_ctime_ns,
            )
    return found


def sample(
    fd: int,
    dev: int,
    uid: int,
    home: PurePosixPath,
    unit: Callable[[], Unit],
    *,
    page: int = 4096,
) -> Sample:
    """Borrow a private fixture directory fd and bracket one bounded scan."""
    gaps = []
    capacity = None
    files = None

    def observe() -> Unit | str:
        try:
            return unit()
        except PermissionError:
            return "denied"
        except OSError:
            return "incomplete"

    before = observe()
    try:
        directory = os.fstat(fd)
        if directory.st_dev != dev or not stat.S_ISDIR(directory.st_mode):
            raise Gap("mount-mismatch")
        start = _capacity(fd)
        first = _scan(fd, dev, uid)
        second = _scan(fd, dev, uid)
        if first != second or directory.st_ctime_ns != os.fstat(fd).st_ctime_ns:
            raise Gap("churn")
        if start == _capacity(fd):
            capacity = start
        else:
            gaps.append("capacity-changed")
        # One verified device, so inode alone distinguishes hard-link aliases.
        unique = {}
        for ino, size, allocated, _ in first.values():
            if size == SIZE:
                unique[ino] = allocated
        full = (SIZE + page - 1) // page * page
        files = Files(
            len(unique),
            len(unique) * SIZE,
            sum(unique.values()),
            sum(n == full for n in unique.values()),
        )
    except Gap as e:
        gaps.append(str(e))
    except FileNotFoundError:
        gaps.append("churn")
    except PermissionError:
        gaps.append("denied")
    except OSError:
        gaps.append("incomplete")
    after = observe()
    if isinstance(before, str):
        client = helper = before
    elif isinstance(after, str):
        client = helper = after
    elif (
        before.invocation != after.invocation
        or before.cgroup != after.cgroup
        or before.main != after.main
        or before.complete != after.complete
        or Counter(before.members) != Counter(after.members)
    ):
        client = helper = "churn"
    else:
        client, helper = roles(before, uid, home)
    return Sample(capacity, files, client, helper, tuple(gaps))
