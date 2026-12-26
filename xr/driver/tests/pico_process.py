# SPDX-License-Identifier: MIT
"""Guest only: collect independent return codes for the packaged stop path."""

import os
from pathlib import Path
import subprocess
import time

SELECTOR = "/usr/share/deckard/select_steamvr.sh"
RUNTIME = Path("/run/user/1000")


def launch(tool: str, *args: str) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    if tool == "vrserver" and Path("/run/sensors.so").exists():
        env.update(LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0")
    name = "server" if tool == "vrserver" else tool
    with Path(f"{name}.log").open("xb") as log:
        child = subprocess.Popen(
            [SELECTOR, "bin/linuxarm64/" + tool, *args],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
        )
    print("PROCESS start", tool, child.pid, flush=True)
    return child


def main() -> int:
    if os.getuid() != 1000 or not Path("/run/pico-test").exists():
        return 2
    children = {"vrserver": launch("vrserver")}
    try:
        log = Path(".local/share/Steam/logs/vrserver.txt")
        for _ in range(100):
            if log.exists() and b"Initializing Pulse Audio" in log.read_bytes():
                break
            time.sleep(0.1)
        time.sleep(1)
        (RUNTIME / "start").touch()
        held = Path("/run/hold-client").exists()
        done = RUNTIME / "done"
        observed = RUNTIME / "observed" if held else done
        deadline = time.monotonic() + 66
        while not observed.exists():
            if done.exists() or time.monotonic() >= deadline:
                print("PROCESS observer failed before stop", flush=True)
                return 3
            time.sleep(0.05)
        if not Path("observer.log").read_bytes().startswith(b"PICO init=0\n"):
            print("PROCESS no initialized observer", flush=True)
            return 3
        if Path("/run/waiter").exists():
            children["vrcmd"] = launch("vrcmd", "--background", "--waitforquit")
            # Allow compositor startup failure to surface before issuing a stop.
            time.sleep(8)
        early = (held and done.exists()) or any(
            child.poll() is not None for child in children.values()
        )
        start = time.monotonic()
        if early:
            print("PROCESS early exit; no stop issued", flush=True)
        else:
            children["vrstartup"] = launch("vrstartup", "-shutdown")
        failed = early
        # Reap each promptly: waiting for vrstartup first can leave an exited
        # server visible to the shutdown client for its entire polling window.
        while children:
            for name, child in list(children.items()):
                rc = child.poll()
                elapsed = time.monotonic() - start
                if rc is not None:
                    print(
                        f"PROCESS exit {name} rc={rc} elapsed={elapsed:.3f}", flush=True
                    )
                    failed |= rc != 0 or elapsed > 20
                    del children[name]
                elif elapsed >= 20:
                    print("PROCESS timeout", name, flush=True)
                    return 4
            time.sleep(0.025)
        return int(failed)
    finally:
        for child in children.values():
            if child.poll() is None:
                child.kill()
            child.wait()


if __name__ == "__main__":
    raise SystemExit(main())
