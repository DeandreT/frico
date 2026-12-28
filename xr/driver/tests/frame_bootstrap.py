# SPDX-License-Identifier: MIT
"""Classify the fresh guest's ordinary SteamVR files after the commands finish."""

from datetime import datetime
from pathlib import Path
import re

Clocks = dict[str, tuple[int, int, int]]
LIMIT = 1024 * 1024
STAMP = re.compile(
    r"([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{4} \d\d:\d\d:\d\d)\.(\d{3,6}) "
    r"(?:\[\w+\] )?- (.*)"
)
HEADER = re.compile(r"(\w+) [\d.]+ startup with PID=(\d+), .+")
PIPE = r"VR_CompositorPipe_\d+"
RESPONSE = r"(?:501|VRMsg_CompositorConnectResponse) on pipe " + PIPE
RULES = {
    "vrclient_vrstartup": {
        "server-connected": r"Received success response from vrserver connect",
        "connect-attempt": rf"CIPCPipe::ConnectPipe\({PIPE}\) attempting connect to .+",
        "response-timeout": r"Timeout while waiting for message of type " + RESPONSE,
        "response-read-failed": r"GetNextMessage failed while waiting for message of type "
        + RESPONSE,
        "socket-read-error": r"(?:Error reading from socket|Unable to read message from socket: \d+)",
        "invalid-response": r"Invalid response to connect message\. Connect failed",
        "connected": r"Received success response from vrcompositor connect",
    },
    "vrstartup": {
        "ipc-307": r"VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response \(307\)",
        "init-success": r"VR_Init successful",
    },
    "vrcompositor": {
        "mode": r"Selected display mode \[\d+\]: \d+x\d+@[\d.]+Hz, current rate=[\d.]+Hz",
        "surface": r"Direct mode surface: 0x0*[1-9a-fA-F][\da-fA-F]*",
        "swapchain": r"HMD swapchain mode:\d+ count:[1-9]\d*",
        "direct-enabled": r"Direct mode: enabled",
        "startup-complete": r"Startup Complete(?: \([\d.]+ seconds\))?",
        "init-failed": r"Failed to initialize compositor",
        "start-failed": r"Failed to start compositor: VRInitError_\w+",
        "surface-failed": r"CHmdWindow\w+: Failed to create direct mode surface",
        "no-display": r"No direct mode display!",
    },
    "vrserver": {
        "compositor-launch": r"Starting vrcompositor process: .+",
        "compositor-exit": r"vrcompositor exited unexpectedly(?:, .*|\.|!)?",
        "compositor-disconnected": r"Process \d+: vrcompositor disconnected(?: \(.*\))?",
        "launcher-disconnected": r"Process \d+: vrstartup disconnected(?: \(.*\))?",
        "launcher-quit": r"Process \d+: vrstartup has initiated a quit all",
        "compositor-quit": r"Process \d+: vrcompositor has initiated a quit all",
        "monitor-quit": r"Process \d+: vrmonitor has initiated a quit all",
    },
}


def offsets(clocks: Clocks) -> tuple[int, int]:
    expected = ["launch", "returned"]
    if "shutdown" in clocks:
        expected += ["shutdown", "stopped"]
    if list(clocks) != [*expected, "snapshot"]:
        raise ValueError
    previous = 0
    for a, _, b in clocks.values():
        if not previous <= a <= b:
            raise ValueError
        previous = b
    low = min(w - b for a, w, b in clocks.values())
    high = max(w - a for a, w, b in clocks.values())
    if high - low > 5_000_000:
        raise ValueError
    return low, high


def events(
    source: str, data: bytes, clocks: Clocks
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    low, high = offsets(clocks)
    if not data.endswith(b"\n") or len(data) > LIMIT or b"\0" in data:
        raise ValueError
    client = source in ("vrstartup", "vrclient_vrstartup")
    role = "vrstartup" if client else source
    ids: dict[str, str] = {}
    rows: list[tuple[str, str]] = []
    phase = ""
    previous = 0
    for line in data.decode().splitlines():
        match = STAMP.fullmatch(line)
        if not match:
            if "startup with PID=" in line or any(
                re.fullmatch(pattern, line.split(" - ", 1)[-1])
                for pattern in RULES[source].values()
            ):
                raise ValueError
            continue
        date, fraction, body = match[1], match[2], match[3]
        header = HEADER.fullmatch(body)
        label = next((k for k, p in RULES[source].items() if re.fullmatch(p, body)), "")
        if not header and not label:
            if "startup with PID=" in body:
                raise ValueError
            continue
        # Use the guest's own local timezone, never the host's timezone.
        stamp = int(datetime.strptime(date, "%a %b %d %Y %H:%M:%S").timestamp())
        quantum = 10 ** (9 - len(fraction))
        wall = stamp * 10**9 + int(fraction) * quantum
        first, last = wall - high - quantum, wall - low + quantum
        if (
            wall < previous
            or first < clocks["launch"][2]
            or last > clocks["snapshot"][0]
        ):
            raise ValueError
        previous = wall
        if header:
            if header[1] != role or header[2] in ids.values():
                raise ValueError
            phase = "start" if client else "runtime"
            if client and "shutdown" in clocks and first > clocks["shutdown"][2]:
                phase = "stop"
            if phase in ids or (not client and last >= clocks["returned"][0]):
                raise ValueError
            ids[phase] = header[2]
            label = "header"
        if not phase:
            raise ValueError
        if client:
            finish = "returned" if phase == "start" else "stopped"
            if last >= clocks[finish][0]:
                raise ValueError
        origin = body.split()[1][:-1] if label == "launcher-quit" else ""
        rows.append((f"{phase} {label} {first} {last}", origin))
        if len(rows) > 96:
            raise ValueError
    if not ids:
        raise ValueError
    return ids, rows


def report(logs: Path, clocks: Clocks) -> None:
    for name, sample in clocks.items():
        print("BOOT-CLOCK", name, *sample)
    results = {}
    for source in RULES:
        try:
            path = logs / f"{source}.txt"
            if any(logs.glob(f"{source}.previous*")) or path.is_symlink():
                raise ValueError
            with path.open("rb") as f:
                results[source] = events(source, f.read(LIMIT + 1), clocks)
        except (OSError, ValueError, OverflowError):
            print("BOOT-UNKNOWN", source)
    client, launcher = "vrclient_vrstartup", "vrstartup"
    if client in results and launcher in results:
        a, b = results[client][0], results[launcher][0]
        if any((i == j) != (a[i] == b[j]) for i in a for j in b):
            print("BOOT-UNKNOWN mixed-launchers")
            del results[client], results[launcher]
    origins = {
        pid: phase
        for source in (client, launcher)
        if source in results
        for phase, pid in results[source][0].items()
    }
    for source, (ids, rows) in results.items():
        if source in (client, launcher):
            for key in ("start", "stop"):
                if key not in ids and (key == "start" or "shutdown" in clocks):
                    print("BOOT-UNKNOWN", source, key)
        for row, origin in rows:
            attribution = " origin=" + origins.get(origin, "unknown") if origin else ""
            print("BOOT-EVENT", source, row + attribution)
    print("BOOT-END", flush=True)
