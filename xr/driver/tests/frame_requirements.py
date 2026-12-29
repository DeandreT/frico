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
    if len(headers) != 1 or f" startup with PID={pid}, " not in rows[headers[0]]:
        raise ValueError("Unmatched process")
    return rows[headers[0] + 1 :]


def connected(rows: list[str]) -> bool:
    server = "Received success response from vrserver connect"
    compositor = "Received success response from vrcompositor connect"
    return [row for row in rows if row in (server, compositor)] == [server, compositor]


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
    try:
        child.wait(timeout=max(0, 14 - (time.monotonic_ns() - begin) / 1e9))
    except subprocess.TimeoutExpired:
        print("REQ-TIMEOUT", time.monotonic_ns())
        child.kill()
        child.wait(timeout=max(0, 15 - (time.monotonic_ns() - begin) / 1e9))
    print("REQ-EXIT", time.monotonic_ns(), child.returncode)
    live = snapshot(original, "detached")
    launches = messages(logs, "vrserver", server)
    requests = sum(
        f"VRMsg_StartVRCompositor from {child.pid}:" in row for row in launches
    )
    print("REQ-CLIENT startup-requests", requests)
    client = messages(logs, "vrclient_vrreq", str(child.pid))
    if (
        live
        and driver_mapped(server)
        and connected(client)
        and sum(row.startswith("Starting vrcompositor process: ") for row in launches)
        == 1
    ):
        print("REQ-MATCH original")
    else:
        print("REQ-UNAVAILABLE connection")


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
        matched = (
            window[2] == b"0"
            and eligible > 0
            and lists[0] == 0
            and len(lists) == eligible + 1
            and lists == sorted(set(lists))
            and [int(s[4]) for s in events if s[2] == b"unadvertised-count"]
            == lists[1:]
            and all(len(s) == 6 and int(s[5]) == n for n, s in enumerate(events, 1))
            and [s[2:5] for s in events if s[2] == b"IVRCompositor_028-return"]
            == [[b"IVRCompositor_028-return", b"0", b"1"]]
            and int(start[-1]) <= int(launch[1])
            and int(window[1]) <= int(launch[1]) <= times[0]
            and times == sorted(times)
            and times[-1] <= int(exit_[1]) <= int(window[1]) + 14_000_000_000
            and exit_[2] == b"0"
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
