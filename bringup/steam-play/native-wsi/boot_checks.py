# SPDX-License-Identifier: MIT
"""Offline checks for the two independent systemd transactions."""

from pathlib import Path
import re
import subprocess as sp
import sys

CONTROL = "displayless-control.service"
JOB = "displayless.service"
REQUIRED = {
    JOB,
    "home.mount",
    "steamos-create-homedir.service",
    "user-runtime-dir@1000.service",
    "dbus.socket",
    "systemd-logind.service",
}
FORBIDDEN = re.compile(
    r"user@|getty|sddm|display-manager|graphical\.target|multi-user\.target|"
    r"user-sessions|steam\.service|gamescope|steamvr|vrserver|root-status",
    re.IGNORECASE,
)


def transaction(root: Path, unit: str) -> set[str]:
    run = sp.run(
        [
            "systemd-analyze",
            "--root=" + str(root.resolve()),
            "--generators=no",
            "--man=no",
            "verify",
            unit,
        ],
        check=False,
        env={
            "PATH": "/usr/bin",
            "SYSTEMD_LOG_LEVEL": "debug",
            "SYSTEMD_COLORS": "0",
            "LC_ALL": "C",
        },
        timeout=60,
        capture_output=True,
        text=True,
    )
    jobs: set[str] = set(re.findall(r"Installed new job ([^/ ]+)/start as", run.stderr))
    if run.returncode or unit not in jobs or "ordering cycle" in run.stderr:
        raise ValueError("unverified transaction")
    if any(FORBIDDEN.search(job) for job in jobs):
        raise ValueError("session activation")
    return jobs


def verify(root: Path) -> None:
    control = transaction(root, CONTROL)
    job = transaction(root, JOB)
    providers = {"dbus.service", "dbus-broker.service", "dbus-daemon.service"}
    if control & (REQUIRED | providers):
        raise ValueError("dependent controller")
    if not REQUIRED <= job or not job & providers:
        raise ValueError("missing runtime activation")


ERRORS = {
    "nvme-timeout": r"nvme.*timeout",
    "nvme-reset": r"nvme.*reset",
    "io-error": r"I/O error|lost sync page write",
    "journal-error": r"JBD2:.*error|aborted journal|aborting journal",
    "ext4-error": r"EXT4-fs error|remounting filesystem read-only",
}


def storage_events(
    line: str, host_elapsed: float
) -> list[tuple[str, float, float | None]]:
    """Call from the host serial reader starting at spawn, before any guest gate."""
    match = re.search(r"\[\s*([0-9]+\.[0-9]+)\]", line)
    guest = float(match[1]) if match else None
    return [
        (name, host_elapsed, guest)
        for name, pattern in ERRORS.items()
        if re.search(pattern, line, re.IGNORECASE)
    ]


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
