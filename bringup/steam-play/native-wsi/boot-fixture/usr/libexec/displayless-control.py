# SPDX-License-Identifier: MIT
"""Test ramdisk only. PID 1 owns the reboot actions and final deadline."""

import os
from pathlib import Path
import re
import select
import stat
import subprocess as sp
import sys

BUS = ("dbus.socket", "dbus.service", "systemd-logind.service")
RUNTIME = "user-runtime-dir@1000.service"
JOB = "displayless.service"
UNITS = (*BUS, "home.mount", "steamos-create-homedir.service", RUNTIME, JOB)
STATES = {"active", "activating", "inactive", "failed", "deactivating"}


def query(*args: str) -> str:
    return sp.check_output(args, text=True, stderr=sp.DEVNULL, timeout=3).strip()


def state(unit: str) -> str:
    try:
        value = query("systemctl", "show", "-p", "ActiveState", "--value", unit)
    except (OSError, sp.SubprocessError):
        return "unavailable"
    return value if value in STATES else "unknown"


def properties() -> bool:
    for unit in BUS:
        if state(unit) != "active":
            print("BUS_INACTIVE", unit)
            return False
    for name in ("RuntimeDirectorySize", "RuntimeDirectoryInodesMax"):
        print("BUS_QUERY", name)
        value = query(
            "busctl",
            "--system",
            "--auto-start=no",
            "--timeout=2",
            "call",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            "org.freedesktop.login1.Manager",
            name,
        )
        if not re.fullmatch(r"v t [1-9][0-9]{0,19}", value) or int(value[4:]) >= 2**64:
            return False
    print("BUS_READY")
    return True


def ready() -> bool:
    directory = Path("/run/user/1000").lstat()
    return (
        state(RUNTIME) == "active"
        and query("systemctl", "show", "-p", "SubState", "--value", RUNTIME) == "exited"
        and query("systemctl", "show", "-p", "Result", "--value", RUNTIME) == "success"
        and stat.S_ISDIR(directory.st_mode)
        and stat.S_IMODE(directory.st_mode) == 0o700
        and directory.st_uid == directory.st_gid == 1000
        and not Path("/run/user/1000/systemd/private").exists()
        and not any(Path("/run/systemd/sessions").glob("*"))
    )


def supervise(fd: int) -> bool:
    # Root systemctl uses PID 1's private socket even before the bus starts.
    print("CONTROL_READY", flush=True)
    with sp.Popen(
        ["systemctl", "start", JOB],
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    ) as request:
        while request.poll() is None:
            if select.select([fd], [], [], 0.5)[0]:
                command = os.read(fd, 64)
                if not command or command.strip() == b"REBOOT1068":
                    print("CONTROL_RESERVE", flush=True)
                    request.kill()  # Only the waiting systemctl, never PID 1.
                    return False
        print("CONTROL_JOB", "success" if request.returncode == 0 else "failed")
        for unit in UNITS:
            print("CONTROL_UNIT", unit, state(unit))
        return bool(request.returncode == 0) and state(JOB) == "active"


def main(mode: str) -> bool:
    if (
        os.getuid() != 0
        or os.getppid() != 1
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
        or "systemd.unit=displayless-control.service"
        not in Path("/proc/cmdline").read_text().split()
    ):
        return False
    if mode == "properties":
        return properties()
    if mode == "ready":
        ok = ready()
        print("RUNTIME_READY", int(ok))
        return ok
    if mode == "supervise":
        with open("/dev/ttyAMA0", "rb", buffering=0) as console:
            return supervise(console.fileno())
    return False


if __name__ == "__main__":
    try:
        raise SystemExit(int(not main(sys.argv[1])))
    except (OSError, sp.SubprocessError, ValueError, IndexError):
        print("CONTROL_ERROR")
        raise SystemExit(1) from None
