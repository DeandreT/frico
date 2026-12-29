# SPDX-License-Identifier: MIT
"""Keep runtime logs inside the guest. Report only fixture aggregates."""

from collections.abc import Iterator
import ctypes
import os
from pathlib import Path
import re
import runpy
import subprocess
import time

LOG = Path(".local/share/Steam/logs/vrserver.txt")
RUN = Path("/run/user/1000")


def mapped(pid: int, *files: bytes) -> bool:
    try:
        lines = Path(f"/proc/{pid}/maps").read_bytes().splitlines()
    except OSError:
        return False
    return all(any(line.endswith(name) for line in lines) for name in files)


def servers() -> Iterator[int]:
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            if comm.read_bytes().strip() != b"vrserver":
                continue
        except OSError:
            continue
        pid = int(comm.parent.name)
        if mapped(
            pid, b"/bin/linuxarm64/vrserver", b"/driver_monado.so", b"/run/sensors.so"
        ):
            yield pid


def main() -> int:
    if os.getuid() != 1000 or not Path("/run/pico-test").exists():
        return 2
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        return 3
    with Path("aim.out").open("xb") as out:
        client = subprocess.Popen(
            ["/run/observer"], stdout=out, stderr=subprocess.DEVNULL
        )
    for _ in range(50):
        if Path("/run/keys").exists():
            break
        time.sleep(0.2)
    else:
        return 4
    with Path("server.log").open("xb") as out:
        selector = subprocess.Popen(
            ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrserver"],
            env=dict(os.environ, LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0"),
            stdout=out,
            stderr=subprocess.STDOUT,
        )
    for _ in range(120):
        if LOG.exists() and b"Initializing Pulse Audio" in LOG.read_bytes():
            break
        time.sleep(0.1)
    time.sleep(1)
    (RUN / "start").touch()
    paired = False
    context = False
    found = set()
    deadline = time.monotonic() + 30
    while client.poll() is None and time.monotonic() < deadline:
        if not paired:
            found.update(servers())
            paired = bool(found) and mapped(
                client.pid, b"/libopenvr_api.so", b"/vrclient.so"
            )
        if paired and not context and LOG.exists():
            context = (
                b"AUDIO: Pulse context ready" in LOG.read_bytes()
                and selector.pid in found
                and mapped(selector.pid, b"/bin/linuxarm64/vrserver")
                and client.poll() is None
                and (RUN / "pulse/native").is_socket()
            )
        time.sleep(0.1)
    server = next(iter(found)) if len(found) == 1 else None
    print(
        f"AIM mapped_pair={paired} single={len(found) == 1} selector_is_server={selector.pid == server}"
    )
    # A stalled client remains a failure. Never signal a runtime process for a pass.
    result = client.poll()
    for line in Path("aim.out").read_text(errors="replace").splitlines():
        if re.fullmatch(r"AIM [a-z_0-9= -]{1,220}", line):
            print(line)
    print(f"AIM client={result}")
    print("AIM live Pulse context/socket", context)
    status = None
    compositor = None
    deadline = time.monotonic() + 38
    while time.monotonic() < deadline:
        try:
            event = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            break
        if event is None:
            time.sleep(0.1)
            continue
        pid = event.si_pid
        name = Path(f"/proc/{pid}/comm").read_bytes().strip()
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        if pid == selector.pid:
            selector.returncode = code
        if pid == server:
            status = code
        if name == b"vrcompositor":
            compositor = code
    text = LOG.read_bytes() if LOG.exists() else b""
    requests = re.findall(rb"VRMsg_StartVRCompositor from (\d+):", text)
    count = text.count(b"VRMsg_StartVRCompositor")
    mine = requests.count(str(client.pid).encode())
    loss = text.find(b"Compositor exited unexpectedly")
    quit_at = text.find(b"Sending Quit event")
    request = text.find(b"VRMsg_StartVRCompositor")
    ordered = 0 <= request < loss < quit_at
    launched = LOG.with_name("vrcompositor.txt").exists() or compositor is not None
    print(
        f"AIM requests={count} client_pid_matches={mine} compositor={launched} "
        f"waited_compositor={compositor} loss={loss >= 0} quit={quit_at >= 0} request_loss_quit={ordered}"
    )
    drain = b"Shutting down server after" in text
    graceful = b"Graceful exit" in text
    stopped = b"Stopping HMD pose update thread" in text
    gone = (
        subprocess.run(
            ["pgrep", "-x", "vrserver|vrcompositor|vrstartup|vrcmd"],
            check=False,
            stdout=subprocess.DEVNULL,
        ).returncode
        == 1
    )
    passive = (
        status == selector.returncode == 0
        and gone
        and drain
        and stopped
        and graceful
        and quit_at < 0
        and b"Args: -shutdown" not in text
    )
    print(
        f"AIM selector={selector.returncode} mapped_server={status} drain={drain} "
        f"stopped={stopped} graceful={graceful} gone={gone} passive={passive}"
    )
    stdio = Path("server.log").read_bytes()
    motor = re.findall(rb"^FIXTURE motor calls ([0-9]{1,5})$", stdio, re.MULTILINE)
    print(
        "AIM motor count",
        int(motor[0]) if len(motor) == 1 else None,
        "hand stops",
        text.count(b"Stopping controller pose update thread"),
        "audio clean",
        b"Finished cleaning up audio defaults" in text,
        "station/SSC close",
        b"FIXTURE station close" in stdio,
        b"FIXTURE SSC close" in stdio,
    )
    try:
        diagnostic = runpy.run_path("/run/aim_trace.py")["analyze"](RUN)
    except Exception as exc:  # noqa: BLE001 - do not export private rows
        print("AIM diagnostic unavailable", type(exc).__name__)
        diagnostic = False
    return int(
        not (
            paired
            and context
            and diagnostic
            and selector.pid == server
            and result == 0
            and passive
            and count == 0
            and not launched
            and loss < 0
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
