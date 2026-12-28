# SPDX-License-Identifier: MIT
"""Independent direct-server guest for raw hand observations."""

import os
from pathlib import Path
import re
import runpy
import subprocess
import time


def main() -> None:
    if os.getuid() != 1000 or not Path("/run/pico-test").exists():
        raise RuntimeError("isolated guest only")
    support = runpy.run_path("/run/pose_support.py")
    mapped, log = support["mapped"], support["LOG"]
    env = dict(
        os.environ, LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0", PICO4_CTRACK="0"
    )
    if any(k.startswith("PICO4_CONTROLLER_AXES") for k in env):
        raise RuntimeError("axis override")
    with Path("server.log").open("xb") as output:
        server = subprocess.Popen(
            ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrserver"],
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    for _ in range(150):
        if log.exists() and b"Initializing Pulse Audio" in log.read_bytes():
            break
        time.sleep(0.1)
    time.sleep(1)
    client = subprocess.Popen(["/run/raw_hands"])
    runtime = "/opt/steamvr/bin/linuxarm64/"
    paired = False
    deadline = time.monotonic() + 35
    while client.poll() is None and time.monotonic() < deadline:
        if not paired and mapped(
            client.pid,
            [runtime + "libopenvr_api.so", runtime + "vrclient.so", "/run/raw_hands"],
        ):
            paired = any(
                mapped(
                    int(p.parent.name),
                    [
                        runtime + "vrserver",
                        "/run/sensors.so",
                        "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                    ],
                )
                for p in Path("/proc").glob("[0-9]*/maps")
            )
        time.sleep(0.1)
    print("HANDS mapped", paired, "client", client.wait(timeout=2))
    print("HANDS passive server", server.wait(timeout=40))
    text = Path("server.log").read_text(errors="replace") + log.read_text(
        errors="replace"
    )
    needed = [
        "Stopping HMD pose update thread",
        "FIXTURE SSC close",
        "FIXTURE station close",
        "Graceful exit",
        "SSC found ble_mcu",
        *[
            f"Controller {side} {state}"
            for side in ("left", "right")
            for state in ("connected", "disconnected")
        ],
    ]
    bad = [
        "IMU stream lost",
        "VRMsg_StartVRCompositor",
        "Controller tracking from the LED exposures",
        "SLAM tracking (",
    ]
    missing = [s for s in needed if s not in text]
    unexpected = [s for s in bad if s in text]
    stops = text.count("Stopping controller pose update thread")
    gone = (
        subprocess.run(
            [
                "pgrep",
                "-x",
                "vrserver|vrcompositor|vrstartup|vrcmd|raw_hands|vrmonitor|vrdashboard|vrwebhelper",
            ],
            stdout=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 1
    )
    print(
        "HANDS missing",
        missing,
        "unexpected",
        unexpected,
        "controller stops",
        stops,
        "gone",
        gone,
    )
    print(
        "HANDS driver samples/rejected",
        re.findall(r"(\d+) IMU samples \((\d+) out of order\)", text),
    )
    runpy.run_path("/run/hand_score.py")["score"]()
    if (
        not paired
        or not gone
        or client.returncode
        or server.returncode
        or missing
        or unexpected
        or stops < 2
        or log.with_name("vrcompositor.txt").exists()
    ):
        raise RuntimeError("lifecycle or mapping")
    print("HANDS coverage and lifecycle complete")


if __name__ == "__main__":
    main()
