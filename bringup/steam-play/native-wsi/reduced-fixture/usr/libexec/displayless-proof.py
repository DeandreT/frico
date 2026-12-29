# SPDX-License-Identifier: MIT
"""Reduced guest only. Never place or run the diagnostic."""

import os
from pathlib import Path
import subprocess as sp
import sys

REJECT = "displayless-reject.service"
JOB = "displayless.service"


def query(*args: str) -> str:
    return sp.check_output(args, timeout=3, stderr=sp.DEVNULL, text=True).strip()


def show(unit: str, key: str) -> str:
    return query("systemctl", "show", "--value", "-p", key, unit)


def isolated() -> bool:
    sessions = query(
        "busctl",
        "--system",
        "--auto-start=no",
        "--timeout=2",
        "call",
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "ListSessions",
    )
    return (
        sessions == "a(susso) 0"
        and not any(Path("/run/systemd/sessions").glob("*"))
        and not any(Path("/var/lib/systemd/linger").glob("*"))
        and not any(
            os.path.lexists(path)
            for path in (
                "/run/user/1000/systemd/private",
                "/run/frico-displayless",
                "/run/displayless-unexpected",
                "/home/steamos/.steam",
                "/home/steamos/.local/share/Steam",
            )
        )
        and all(
            show(unit, "ActiveState") == "inactive"
            for unit in (
                "user@1000.service",
                "display-manager.service",
                "systemd-user-sessions.service",
            )
        )
    )


def audit() -> bool:
    return (
        os.getenv("SERVICE_RESULT") == "exit-code"
        and os.getenv("EXIT_CODE") == "exited"
        and os.getenv("EXIT_STATUS") == "1"
        and show(REJECT, "ActiveState") == "failed"
        and show(REJECT, "Result") == "exit-code"
        and show(REJECT, "ExecMainCode") == "1"
        and show(REJECT, "ExecMainStatus") == "73"
        and show(JOB, "ActiveState") == "inactive"
        and show(JOB, "ExecMainStartTimestampMonotonic") == "0"
        and isolated()
    )


def main() -> int:
    if (
        os.getppid() != 1
        or os.getuid() != 0
        or "systemd.unit=displayless-control.service"
        not in Path("/proc/cmdline").read_text().split()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
    ):
        return 2
    if sys.argv[1] == "reject" and isolated():
        print("PROOF_REJECT 73")
        return 73
    if sys.argv[1] == "audit" and audit():
        print("PROOF_AUDIT no-session no-workload no-marker")
        return 0
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, sp.SubprocessError, IndexError):
        print("PROOF_ERROR")
        raise SystemExit(2) from None
