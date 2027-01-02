# SPDX-License-Identifier: MIT
"""Explicit Steam requests through the permanent session's user manager."""

import os
from pathlib import Path
import subprocess
from threading import Event
from typing import Literal

UNIT = Path("/usr/lib/systemd/user/frico-steam-update.service")
HELPER = Path("/usr/local/bin/frico-steam-update")
SYSTEMCTL = Path("/usr/bin/systemctl")
TIME_MARKER = Path("/run/systemd/timesync/synchronized")
RELEASE = Path("/usr/lib/os-release")
HOME = Path("/home/steamos")
MOUNT = Path("/run/frico-home")
CLIENT = "steam.service"
Result = Literal["requested", "unavailable", "unknown"]
Status = Literal["running", "failed", "stopped", "busy", "unavailable"]
StartResult = Literal[
    "accepted", "busy", "unavailable", "refused", "limited", "unknown"
]


def available() -> bool:
    return (
        os.getuid() == os.geteuid() == 1000
        and UNIT.is_file()
        and all(p.is_file() and os.access(p, os.X_OK) for p in (HELPER, SYSTEMCTL))
    )


def time_confirmed() -> bool:
    try:
        with TIME_MARKER.open("rb"):
            return True
    except OSError:
        return False


def recovery_profile() -> bool:
    try:
        return any(
            line in ('VERSION_ID="0.5.11"', "VERSION_ID=0.5.11")
            for line in RELEASE.read_text().splitlines()
        )
    except (OSError, UnicodeError):
        return False


def _provisioned() -> bool:
    root = HOME / ".local/share/Steam"
    marker = root / ".install-complete"
    return (
        Path.home() == HOME
        and os.getenv("XDG_RUNTIME_DIR") == "/run/user/1000"
        and MOUNT.is_mount()
        and HOME.parent.samefile(MOUNT)
        and not root.is_symlink()
        and not marker.is_symlink()
        and marker.is_file()
        and not (HOME / "devkit-game/devkit-steam").exists()
    )


def _manager(*args: str, timeout: int = 5) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(SYSTEMCTL), "--user", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
        timeout=timeout,
        check=False,
    )


def _units() -> tuple[dict[str, str], dict[str, str]]:
    reply = _manager(
        "show",
        "--all",
        "-p",
        "Id,LoadState,ActiveState,SubState,Job,Result",
        CLIENT,
        UNIT.name,
    )
    reply.check_returncode()
    steam, updater = (
        dict(line.split("=", 1) for line in block.splitlines())
        for block in reply.stdout.decode("ascii").strip().split("\n\n")
    )
    if (steam["Id"], updater["Id"]) != (CLIENT, UNIT.name):
        raise ValueError("Unexpected units")
    return steam, updater


def status() -> Status:
    try:
        if not available() or not recovery_profile():
            return "unavailable"
        steam, updater = _units()
        if any(unit["LoadState"] != "loaded" for unit in (steam, updater)):
            return "unavailable"
        if any(unit["Job"] not in ("", "0") for unit in (steam, updater)):
            return "busy"
        if updater["ActiveState"] not in ("inactive", "failed"):
            return "busy"
        if (steam["ActiveState"], steam["SubState"]) == ("active", "running"):
            return "running"
        if steam["ActiveState"] == "inactive":
            return "stopped"
        if (steam["ActiveState"], steam["SubState"]) != ("failed", "failed"):
            return "busy"
        if steam["Result"] in ("", "success") or not _provisioned():
            return "unavailable"
        return "failed"
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return "unavailable"


def start_failed(stopping: Event) -> StartResult:
    # Recheck after confirmation. A competing transaction can still arrive
    # between show and start; never replace it or clear the start limit.
    state = status()
    if state in ("busy", "running"):
        return "busy"
    if state != "failed" or stopping.is_set():
        return "unavailable"
    try:
        job = _manager("--job-mode=fail", "start", CLIENT, timeout=120)
    except subprocess.TimeoutExpired:
        return "unknown"
    except OSError:
        return "unavailable"
    if job.returncode == 0:
        return "accepted"
    if job.returncode < 0:
        return "unknown"
    if b"Transaction for steam.service/start is destructive" in job.stderr:
        return "busy"
    if b"Job for steam.service failed" in job.stderr:
        try:
            steam, _ = _units()
            if (
                steam["ActiveState"] == "failed"
                and steam["Result"] == "start-limit-hit"
            ):
                return "limited"
        except (KeyError, ValueError, OSError, subprocess.SubprocessError):
            pass
        return "refused"
    return "unknown"


def request() -> Result:
    if not available():
        return "unavailable"
    try:
        job = subprocess.run(
            [str(SYSTEMCTL), "--user", "start", UNIT.name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
    except OSError:
        return "unavailable"
    except subprocess.TimeoutExpired:
        # Losing systemctl does not cancel the manager's job.
        return "unknown"
    # The helper can fail during cleanup after Steam accepted the restart.
    return "requested" if job.returncode == 0 else "unknown"
