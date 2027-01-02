# SPDX-License-Identifier: MIT
"""Readiness evidence for the offline direct-server stop control only."""

from pathlib import Path
import re

SELECTOR = "/usr/share/deckard/select_steamvr.sh"
SERVER = "/opt/steamvr/bin/linuxarm64/vrserver"
SHUTDOWN = f"{SELECTOR} bin/linuxarm64/vrstartup -shutdown"
AUDIO = ("pipewire", "wireplumber", "pipewire-pulse")


def dependency_matches(service: str, executable: Path, cgroup: str) -> bool:
    """Check the service MainPID against its installed image and own unit."""
    directory = Path("/usr/lib" if service == "steamos-manager" else "/usr/bin")
    return (
        service in (*AUDIO, "steamos-manager")
        and cgroup.strip().endswith(f"/{service}.service")
        and executable == (directory / service).resolve(strict=True)
    )


def observer_ready(log: str) -> bool:
    """Require the connected PICO probe's completed tracking window."""
    lines = log.splitlines()
    if len(lines) != 3 or lines[:2] != [
        "PICO init=0",
        "PICO class=1 modelMatch=1 typeMatch=1 binding=0",
    ]:
        return False
    match = re.fullmatch(
        r"PICO warm n=60 connected=60 valid=(\d+) ok=(\d+) yawSpan=(\d+\.\d+) "
        r"hands=0 active=7 bits=1 error=0",
        lines[2],
    )
    return bool(
        match
        and 30 <= int(match[1]) <= 60
        and 30 <= int(match[2]) <= 60
        and 0.02 <= float(match[3]) <= 2
    )


def pulse_client(clients: str, pid: int) -> bool:
    return pid > 1 and any(
        line.strip() == f'application.process.id = "{pid}"'
        for line in clients.splitlines()
    )


def server_ready(log: str) -> bool:
    """A live client does not rule out an already initiated server quit."""
    return "AUDIO: Pulse context ready" in log and not any(
        marker in log
        for marker in (
            "Args: -shutdown",
            "Sending Quit event",
            "Shutting down server after",
            "Stopping HMD pose update thread",
            "Graceful exit",
            "Pulse context uninitialized",
        )
    )


def running(unit: dict[str, str], pid: int, invocation: str) -> bool:
    return (
        pid > 1
        and bool(re.fullmatch("[0-9a-f]{32}", invocation))
        and invocation != "0" * 32
        and unit.get("InvocationID") == invocation
        and unit.get("MainPID") == str(pid)
        and unit.get("NRestarts") == "0"
        and unit.get("ActiveState") == "active"
        and unit.get("SubState") == "running"
        and unit.get("Result") == "success"
        and unit.get("TimeoutStopUSec") == "20s"
        and f"argv[]={SHUTDOWN} ;" in unit.get("ExecStop", "")
        and unit["ExecStop"].count("pid=0 ;") == 2
    )


def stop_ready(
    unit: dict[str, str],
    pid: int,
    invocation: str,
    clients: str,
    server: str,
    probe: str,
    jobs: str,
    *,
    dependencies_active: bool,
    originals_live: bool,
) -> bool:
    """Call with fresh evidence immediately before the only dispatch."""
    return (
        originals_live
        and dependencies_active
        and "steamvr.service" not in jobs.split()
        and running(unit, pid, invocation)
        and pulse_client(clients, pid)
        and server_ready(server)
        and observer_ready(probe)
    )
