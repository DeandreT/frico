# SPDX-License-Identifier: MIT
"""Private PICO guest: distinguish a valid interface from a usable compositor."""

import ctypes
import os
from pathlib import Path
import re
import signal
import subprocess
import time


def require(condition: bool, label: str) -> None:
    if not condition:
        raise RuntimeError(label)


def main() -> None:
    require(os.getuid() == 1000 and Path("/run/pico-test").exists(), "guest")
    # Adopt orphaned runtime children so their exit status survives launcher exit.
    require(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "PR_SET_CHILD_SUBREAPER")
    logs = Path(".local/share/Steam/logs")
    log = logs / "vrserver.txt"
    compositor = logs / "vrcompositor.txt"
    subprocess.run(["/run/overlay", "--absent"], check=True, timeout=10)
    observer = subprocess.Popen(["/run/observer"], stdout=subprocess.PIPE)
    for _ in range(50):
        if Path("/run/keys").exists():
            break
        time.sleep(0.2)
    require(Path("/run/keys").exists(), "keys")
    with Path("server.log").open("xb") as output:
        server = subprocess.Popen(
            ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrserver"],
            env=dict(os.environ, LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0"),
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    for _ in range(100):
        if log.exists() and b"Initializing Pulse Audio" in log.read_bytes():
            break
        time.sleep(0.1)
    time.sleep(1)
    Path("/run/user/1000/start").touch()
    data, _ = observer.communicate(timeout=30)
    require(
        observer.returncode == 0 and data.startswith(b"PICO init=0\n"), "tracking init"
    )
    require(b"PICO class=1 modelMatch=1 typeMatch=1 binding=0\n" in data, "PICO driver")
    require(
        re.search(
            rb"PICO warm .*connected=60 valid=[3-6]\d ok=[3-6]\d .*hands=0 active=7 bits=1 error=0",
            data,
        )
        is not None,
        "tracking",
    )
    require(server.poll() is None and not compositor.exists(), "server-only control")
    require(
        b"VRMsg_StartVRCompositor" not in log.read_bytes(), "early compositor request"
    )
    print("OVERLAY tracking=1 server_only=1", flush=True)
    client = subprocess.Popen(["/run/overlay"])
    result = client.wait(timeout=30)
    print(f"OVERLAY client={result}", flush=True)
    status = server.wait(timeout=25)
    print(f"OVERLAY server={status}", flush=True)
    failed_compositor = False
    signal.alarm(10)
    while True:
        try:
            event = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            break
        if event is None:
            raise RuntimeError("missing wait status")
        if Path(f"/proc/{event.si_pid}/comm").read_text().strip() == "vrcompositor":
            print(
                f"OVERLAY compositor_code={event.si_code} status={event.si_status}",
                flush=True,
            )
            failed_compositor |= event.si_code != os.CLD_EXITED or event.si_status != 0
        os.waitpid(event.si_pid, 0)
    signal.alarm(0)
    require(failed_compositor, "no failed compositor child")
    history = log.read_bytes().splitlines()
    identity = f" {client.pid}: overlay".encode()

    def position(marker: bytes, attributed: bool = False) -> int:
        for i, line in enumerate(history):
            if marker in line and (not attributed or identity in line):
                return i
        raise RuntimeError(marker.decode())

    request = position(b"VRMsg_StartVRCompositor", True)
    loss = position(b"Compositor exited unexpectedly")
    quit_client = position(b"Sending Quit event", True)
    require(request < loss < quit_client < position(b"Graceful exit"), "shutdown order")
    require(position(b"AUDIO: Pulse context ready") < request, "audio")
    require(compositor.stat().st_size > 0 and status == 0, "runtime exit")
    require(
        b"Stopping HMD pose update thread" in Path("server.log").read_bytes()
        or any(b"Stopping HMD pose update thread" in line for line in history),
        "driver stop",
    )
    require(
        subprocess.run(
            ["pgrep", "-x", "vrserver|vrcompositor|vrstartup|vrcmd"], check=False
        ).returncode
        == 1,
        "survivor",
    )
    require(result == 9, "expected repeated compositor IPC failure")
    print("OVERLAY-IPC-307-PASS", flush=True)


if __name__ == "__main__":
    main()
