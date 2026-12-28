# SPDX-License-Identifier: MIT
"""Guest-only direct-display selection diagnostic. No standalone presentation."""

import ctypes
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import time

HOME = Path("/home/steamos")
STEAM = HOME / ".local/share/Steam"
SELECTOR = ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrstartup"]
TRACE = Path("/run/user/1000/frame-wsi")
RECORD = struct.Struct("<7Qq")


def trace_snapshot() -> None:
    data = TRACE.read_bytes()
    attempts = int.from_bytes(data[:8], "little")
    print("TRACE-SLOTS", attempts, time.monotonic_ns(), time.time_ns())
    for index, record in enumerate(RECORD.iter_unpack(data[8:]), 1):
        if index <= attempts:
            print("TRACE-SLOT", index, *record)
    print("TRACE-END", attempts, flush=True)


def running() -> set[str]:
    # A renamed main thread can hide a live process from pgrep -x.
    live = set()
    for exe in Path("/proc").glob("[0-9]*/exe"):
        try:
            target = exe.readlink()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if target.name in {"vrserver", "vrcompositor", "vrstartup"}:
            live.add(target.name)
    return live


def inspect_display() -> None:
    settings = json.loads((STEAM / "config/steamvr.vrsettings").read_bytes())
    defaults = Path("/opt/steamvr/resources/settings/default.vrsettings")
    direct = json.loads(defaults.read_bytes())["direct_mode"]
    if "direct_mode" in settings or settings["steamvr"]["forcedDriver"] != "monado":
        raise RuntimeError("Unexpected session settings")
    print("FRAME-DEFAULTS", direct["enable"], direct["count"])
    drm = ctypes.CDLL("libdrm.so.2")
    with open("/dev/dri/card0", "r+b", buffering=0) as card:
        if drm.drmIsMaster(card.fileno()) != 1:
            raise RuntimeError("DRM master unavailable")
        print("FRAME-MASTER available")
    # modetest queries the connector and formats the kernel's mode timings.
    report = subprocess.check_output(["modetest", "-M", "virtio_gpu", "-c"], text=True)
    connector = Path("/sys/class/drm/card0-Virtual-1")
    if (connector / "status").read_text().strip() != "connected":
        raise RuntimeError("Missing virtual display")
    edid = (connector / "edid").read_bytes()
    if not edid:
        print("FRAME-EDID absent")
    else:
        if (
            len(edid) < 128
            or len(edid) != 128 * (1 + edid[126])
            or any(sum(edid[i : i + 128]) % 256 for i in range(0, len(edid), 128))
        ):
            raise RuntimeError("Invalid EDID")
        match = any(
            direct[f"edidVid{i}"]
            in {int.from_bytes(edid[8:10], e) for e in ("big", "little")}
            and direct[f"edidPid{i}"] == int.from_bytes(edid[10:12], "little")
            for i in range(direct["count"])
        )
        print("FRAME-EDID", "listed" if match else "unlisted")
    for line in report.splitlines():
        if re.match(r"^\s*(?:#\d+\s+)?\d+x\d+", line):
            print("FRAME-MODE", line.strip())
    if "4320x2160" not in (connector / "modes").read_text().splitlines():
        raise RuntimeError("No matching DRM extent")


def main(*, trace: bool = False) -> None:
    clocks: dict[str, tuple[int, int, int]] = {}

    def mark(label: str) -> None:
        if trace:
            clocks[label] = time.monotonic_ns(), time.time_ns(), time.monotonic_ns()

    if (
        os.getuid() != 1000
        or Path.cwd() != HOME
        or not Path("/run/pico-test").is_file()
        or b"linux,dummy-virt"
        not in Path("/sys/firmware/devicetree/base/compatible")
        .read_bytes()
        .split(b"\0")
    ):
        raise RuntimeError("Expected the isolated virt guest")
    inspect_display()
    env = dict(os.environ, LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0")
    lead = TRACE.with_name("pico4-display-lead-us")
    if trace:
        keys = ("PICO4_FRAMES_AHEAD", "PICO4_VSYNC_LEAD_US", "PICO4_LAZY_DEPTH_CLEAR")
        if tuple(env[k] for k in keys) != ("1", "5000", "1"):
            raise RuntimeError("Unexpected pacing settings")
        if os.path.lexists(lead):
            raise RuntimeError("Stale lead file")
        print("TRACE-START", time.monotonic_ns(), time.time_ns())
    with open("startup.log", "xb") as out:
        mark("launch")
        launch = subprocess.run(
            ["timeout", "-k", "5", "110", *SELECTOR],
            check=False,
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
        mark("returned")
    print("FRAME-STARTUP", launch.returncode)
    if trace:
        print(
            "TRACE-RETURN",
            time.monotonic_ns(),
            lead.is_file() and lead.read_bytes() == b"5000\n",
        )
    if "vrserver" in running():
        mark("shutdown")
        stop = subprocess.run(
            ["timeout", "-k", "4", "40", *SELECTOR, "-shutdown"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        mark("stopped")
        print("FRAME-SHUTDOWN", stop.returncode)
    time.sleep(4)
    mark("snapshot")
    pattern = re.compile(
        r"DIRECT-WSI|FIXTURE SSC|Window Bounds|display frequency|4320|"
        r"direct (mode|display)|selected display|HMD swapchain|WSI|"
        r"Invalid device|SM8650|SM8250|fatal|compositor.*(exit|connect)|"
        r"VR_Init error|IPC|307|Graceful exit|HmdNotFound|vrcompositor.*pid|"
        r"refresh rate|displayfrequency|platform|linux,dummy-virt|failed to load",
        re.IGNORECASE,
    )
    logs = STEAM / "logs"
    if trace:
        runpy.run_path("/run/bootstrap.py")["report"](logs, clocks)
    for path in [
        Path("startup.log"),
        *(logs / f"{name}.txt" for name in ("vrserver", "vrcompositor", "vrstartup")),
    ]:
        if path.is_file():
            for line in path.read_text(errors="replace").splitlines():
                if pattern.search(line) and "edid" not in line.lower():
                    print(path.name, line[:400])
    if running():
        raise RuntimeError("VR process remained")
    print("FRAME-SELECTION-END")


if __name__ == "__main__":
    if Path("/run/trace-display").exists():
        with TRACE.open("xb") as output:
            output.truncate(8 + 128 * RECORD.size)
        try:
            main(trace=True)
        finally:
            trace_snapshot()
    else:
        main()
