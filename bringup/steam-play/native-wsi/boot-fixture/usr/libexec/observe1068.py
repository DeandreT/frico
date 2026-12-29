# SPDX-License-Identifier: MIT
"""Private installed fixture. Only fixed evidence crosses the serial boundary."""

import os
from pathlib import Path
import re
import subprocess as sp
import tempfile
import time

HOME = Path("/home/steamos")
PROC = Path("/proc")
SUCCESS = b"DISCOVERY frame map=exact owner=exact address=1 policy=exact listed=1\n"


def clock() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000


def seconds(micros: int) -> str:
    return f"{micros // 1_000_000}.{micros % 1_000_000:06d}"


def emit(*fields: object, at: int | None = None) -> None:
    print("FULL", seconds(clock() if at is None else at), *fields, flush=True)


def isolated() -> bool:
    for comm in PROC.glob("[0-9]*/comm"):
        try:
            if comm.read_text().strip() in {
                "sddm",
                "gamescope",
                "Xwayland",
                "steam",
                "steamwebhelper",
                "vrserver",
                "vrcompositor",
                "agetty",
            }:
                return False
        except (FileNotFoundError, ProcessLookupError):
            continue
    return (
        not any(
            os.path.lexists(HOME / n)
            for n in (".steam", ".local/share/Steam", ".local/share/SteamVR")
        )
        and not Path("/run/user/1000/systemd/private").exists()
        and not any(Path("/run/systemd/sessions").glob("*"))
        and not any(Path("/var/lib/systemd/linger").glob("*"))
        and [p.name for p in Path("/sys/class/net").iterdir()] == ["lo"]
        and Path("/run/user/1000").stat().st_uid == 1000
        and Path("/home").samefile("/run/frico-home")
        and sp.check_output(
            [
                "busctl",
                "--system",
                "--auto-start=no",
                "--timeout=2",
                "call",
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "ListSessions",
            ],
            stderr=sp.DEVNULL,
            timeout=3,
        )
        == b"a(susso) 0\n"
    )


def members(group: Path) -> set[int]:
    return set(map(int, (group / "cgroup.procs").read_text().split())) - {os.getpid()}


def entry_request(args: list[bytes]) -> bool:
    return args[:7] == [
        b"timeout",
        b"-k",
        b"5",
        b"480",
        b"./_v2-entry-point",
        b"--verb=waitforexitandrun",
        b"--",
    ]


def sample(pid: int) -> set[str]:
    p = PROC / str(pid)
    if p.stat().st_uid != 1000:
        return set()
    args = (p / "cmdline").read_bytes().split(b"\0")[:-1]
    marks = set()
    if args and args[0].endswith(b"/pv-verify"):
        marks.add("verifier")
    if entry_request(args):
        marks.add("entry-request")
    if (
        len(args) == 6
        and args[:3] == [b"/usr/bin/python3", b"-Bu", b"/home/steamos/displayless.py"]
        and not (p / "ns/mnt").samefile("/proc/self/ns/mnt")
    ):
        marks.add("inner-namespace")
        root = p / "root"
        if (root / "run/host/usr/lib/libvulkan.so.1.4.309").samefile(
            "/usr/lib/libvulkan.so.1.4.309"
        ):
            marks.add("host-bind")
        if (root / "home/steamos").samefile(HOME):
            marks.add("shared-home")
    if args == [b"/home/steamos/discover"] and (p / "exe").samefile(HOME / "discover"):
        marks.add("client")
    return marks


def receipt(data: bytes, pattern: bytes) -> str:
    if len(data) <= 160 and (
        data in (SUCCESS, b"STOP entry unproven\n") or re.fullmatch(pattern, data)
    ):
        return data.decode("ascii").rstrip("\n")
    return "missing-or-invalid-receipt"


def run() -> bool:
    if (
        os.getuid()
        or os.getppid() != 1
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
        or "systemd.unit=displayless-control.service"
        not in Path("/proc/cmdline").read_text().split()
        or not Path("/run/frico-displayless").is_file()
        or not isolated()
    ):
        return False
    group = Path("/sys/fs/cgroup") / Path(
        "/proc/self/cgroup"
    ).read_text().strip().split("::")[1].lstrip("/")
    if members(group):
        return False
    pattern = Path("/usr/libexec/displayless-result.pattern").read_bytes()
    cmd = [
        "/usr/bin/timeout",
        "-k",
        "3",
        "716",
        "setpriv",
        "--reuid=1000",
        "--regid=1000",
        "--clear-groups",
        "env",
        "-i",
        "HOME=/home/steamos",
        "PATH=/usr/bin",
        "USER=steamos",
        "LOGNAME=steamos",
        "LC_ALL=C",
        "XDG_RUNTIME_DIR=/run/user/1000",
        "python3",
        "-Bu",
        "/home/steamos/displayless.py",
    ]
    seen = set()
    with tempfile.TemporaryFile(dir="/run") as stream:
        start = clock()
        emit("isolated", at=start)
        with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=stream, stderr=sp.DEVNULL) as child:
            while child.poll() is None:
                for pid in members(group):
                    try:
                        new = sample(pid) - seen
                    except (OSError, ValueError):
                        continue
                    for tag in sorted(new):
                        emit(tag)
                    seen.update(new)
                time.sleep(0.15)
        finish = clock()
        emit(
            "outer-exit",
            child.returncode,
            "seconds",
            seconds(finish - start),
            at=finish,
        )
        while members(group) and clock() - finish < 59_500_000:
            time.sleep(0.2)
        remaining = len(members(group))
        drained = clock()
        duration = drained - finish
        emit("drain", remaining, seconds(duration), at=drained)
        data = os.pread(stream.fileno(), 161, 0)
        emit(receipt(data, pattern))
    clean = isolated()
    emit("isolated-after", int(clean))
    return (
        clean
        and not remaining
        and duration <= 60_000_000
        and finish - start <= 720_000_000
        and data == SUCCESS
        and bool(child.returncode == 0)
    )


if __name__ == "__main__":
    try:
        raise SystemExit(int(not run()))
    except Exception:  # noqa: BLE001 - never export guest exceptions
        emit("observer-refusal")
        raise SystemExit(2) from None
