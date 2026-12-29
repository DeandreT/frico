# SPDX-License-Identifier: MIT
"""Bound a single client inside the original pre-stop window."""

from collections.abc import Callable
from pathlib import Path
import re
import subprocess
import time


def messages(logs: Path, name: str, pid: str) -> list[str]:
    if any(logs.glob(f"{name}.previous*")):
        raise ValueError("Rotated log")
    with (logs / f"{name}.txt").open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Incomplete log")
    rows = [line.partition(" - ")[2] for line in data.decode().splitlines()]
    headers = [i for i, row in enumerate(rows) if " startup with PID=" in row]
    if len(headers) != 1 or not re.fullmatch(
        rf"\w+ [\d.]+ startup with PID={re.escape(pid)}, .+", rows[headers[0]]
    ):
        raise ValueError("Unmatched process")
    return rows[headers[0] + 1 :]


def connection_evidence(logs: Path, pid: int, server: str) -> bool:
    # The server may already be gone. Neither log depends on the other.
    labels = {
        "Received success response from vrserver connect": "vrserver",
        "Received success response from vrcompositor connect": "vrcompositor",
    }
    try:
        client = messages(logs, "vrclient_vrreq", str(pid))
        order = [labels[row] for row in client if row in labels]
        print("REQ-CLIENT connections", " ".join(order) or "none")
    except (OSError, ValueError):
        order = []
        print("REQ-CLIENT connections unknown")
    try:
        rows = messages(logs, "vrserver", server)
    except (OSError, ValueError):
        print("REQ-CLIENT startup-requests unknown")
        return False
    requests = sum(f"VRMsg_StartVRCompositor from {pid}:" in row for row in rows)
    print("REQ-CLIENT startup-requests", requests)
    launches = sum(row.startswith("Starting vrcompositor process: ") for row in rows)
    return order == ["vrserver", "vrcompositor"] and launches == 1


def driver_mapped(server: str) -> bool:
    maps = Path("/proc", server, "maps").read_bytes().splitlines()
    plugin = b" /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    return any(b" r-x" in row and row.endswith(plugin) for row in maps)


def observe(
    executable: Path,
    logs: Path,
    original: dict[str, tuple[str, str]],
    snapshot: Callable[[dict[str, tuple[str, str]], str], bool],
    begin: int,
) -> None:
    server = original["vrserver"][0]
    compositor = original["vrcompositor"][0]
    startup = messages(logs, "vrcompositor", compositor)
    if not any(
        re.fullmatch(r"Startup Complete(?: \([\d.]+ seconds\))?", r) for r in startup
    ):
        print("REQ-SKIP no-startup-complete")
        return
    if not driver_mapped(server):
        print("REQ-SKIP driver")
        return
    if (
        not snapshot(original, "attach")
        or time.monotonic_ns() >= begin + 14_000_000_000
    ):
        print("REQ-SKIP pair-or-time")
        return
    print("REQ-LAUNCH", time.monotonic_ns(), flush=True)
    child = subprocess.Popen(
        [executable], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    timed_out = False
    try:
        child.wait(timeout=max(0, 14 - (time.monotonic_ns() - begin) / 1e9))
    except subprocess.TimeoutExpired:
        timed_out = True
        print("REQ-TIMEOUT", time.monotonic_ns())
        child.kill()
        try:
            child.wait(timeout=max(0, 15 - (time.monotonic_ns() - begin) / 1e9))
        except subprocess.TimeoutExpired:
            print("REQ-UNAVAILABLE reap")
    live = False
    if child.returncode is not None:
        print("REQ-EXIT", time.monotonic_ns(), child.returncode)
        try:
            live = snapshot(original, "detached")
            print("REQ-PAIR detached", "live" if live else "unmatched")
        except OSError:
            print("REQ-PAIR detached unknown")
    else:
        print("REQ-PAIR detached unknown")
    connected = connection_evidence(logs, child.pid, server)
    if (
        connected
        and live
        and not timed_out
        and child.returncode == 0
        and driver_mapped(server)
    ):
        print("REQ-MATCH original")


def report(lines: list[bytes]) -> bool:
    """Print partial calls even if the independent first image failed."""
    rows = [line for line in lines if line.startswith((b"REQ ", b"REQ-"))]
    for row in rows:
        print(row.decode("ascii", "replace"))
    try:
        (window,) = [s.split() for s in lines if s.startswith(b"FRAME-WINDOW ")]
        (launch,) = [s.split() for s in rows if s.startswith(b"REQ-LAUNCH ")]
        (exit_,) = [s.split() for s in rows if s.startswith(b"REQ-EXIT ")]
        (start,) = [
            s.split()
            for s in lines
            if s.startswith(b"BOOT-EVENT vrcompositor runtime startup-complete ")
        ]
        events = [s.split() for s in rows if s.startswith(b"REQ ")]
        times = [int(s[1]) for s in events]
        (eligible,) = [int(s[3]) for s in events if s[2] == b"eligible"]
        lists = [int(s[4]) for s in events if s[2] == b"required"]
        (count,) = [int(s[4]) for s in events if s[2] == b"count-return"]
        devices = [(int(s[4]), int(s[3])) for s in events if s[2] == b"api"]
        milestones = [
            (b"init-return", 0, 0),
            (b"IVRCompositor_028-return", 0, 1),
            (b"create-return", 0, 0),
            (b"count-return", 0, count),
            (b"enumerate-return", 0, count),
            (b"lavapipe-mapped", 1, 0),
            (b"destroy-return", 0, 0),
        ]
        keys = {name for name, _, _ in milestones}
        (requests,) = [s for s in rows if s.startswith(b"REQ-CLIENT startup-requests ")]
        matched = (
            window[2] == b"0"
            and 0 < count <= 64
            and [i for i, _ in devices] == list(range(1, count + 1))
            and [i for i, api in devices if api >= 0x00401000] == lists[1:]
            and [(s[2], int(s[3]), int(s[4])) for s in events if s[2] in keys]
            == milestones
            and [(int(s[3]), int(s[4])) for s in events if s[2] == b"advertised-return"]
            == [(0, i) for i in lists[1:]]
            and eligible > 0
            and lists[0] == 0
            and len(lists) == eligible + 1
            and lists == sorted(set(lists))
            and [int(s[4]) for s in events if s[2] == b"unadvertised-count"]
            == lists[1:]
            and all(len(s) == 6 and int(s[5]) == n for n, s in enumerate(events, 1))
            and int(start[-1]) <= int(launch[1])
            and int(window[1]) <= int(launch[1]) <= times[0]
            and times == sorted(times)
            and times[-1] <= int(exit_[1]) <= int(window[1]) + 14_000_000_000
            and exit_[2] == b"0"
            and requests.removeprefix(b"REQ-CLIENT startup-requests ").isdigit()
            and [s for s in rows if s.startswith(b"REQ-CLIENT connections ")]
            == [b"REQ-CLIENT connections vrserver vrcompositor"]
            and [s for s in rows if s.startswith(b"REQ-PAIR ")]
            == [b"REQ-PAIR detached live"]
            and rows.count(b"REQ-MATCH original") == 1
            and not any(
                s.startswith((b"REQ-TIMEOUT", b"REQ-UNAVAILABLE")) for s in rows
            )
            and [s[2:5] for s in events[-3:]]
            == [
                [b"queries-return", b"0", b"0"],
                [b"shutdown-enter", b"0", b"0"],
                [b"shutdown-return", b"0", b"0"],
            ]
        )
    except (ValueError, IndexError):
        matched = False
    print("Native query and client exit:", "matched" if matched else "unqualified")
    return matched
