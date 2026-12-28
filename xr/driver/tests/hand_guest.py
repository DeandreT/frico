# SPDX-License-Identifier: MIT
"""Independent direct-server guest for raw hand observations."""

from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import re
import runpy
import subprocess
import time


def confirmed(waited: int, mapped_pid: int | None, same_exe: bool) -> bool:
    return waited == mapped_pid and same_exe


def executable(pid: int, path: str) -> bool:
    try:
        return os.path.samefile(f"/proc/{pid}/exe", path)
    except OSError:
        return False


def markers(source: str, text: str) -> dict[str, int]:
    # Whitelist labels only. Ordering is local to this stream, never across logs.
    patterns = {
        "pulse-defer-dead": r"assertion\s+['\"`]?!e->dead['\"`]?\s+failed.*\bmainloop\.c:.*\bmainloop_defer_enable\b",
        "pulse-mainloop-assert": r"assertion .*failed.*\bpulse/mainloop\.c:",
        "pulse-init": r"\bInitializing Pulse Audio\b",
        "pulse-ready": "AUDIO: Pulse context ready",
        "pulse-uninit": "Uninitializing Pulse Audio",
        "audio-clean": "Finished cleaning up audio defaults",
        "fixture-radio-assert": r"hand_transport\.c:.*pico4_station_get_controller.*assert",
        "fixture-ssc-assert": r"hand_transport\.c:.*pico4_ssc_read.*assert",
        "fixture-epoch-assert": r"hand_transport\.c:.*epoch.*assert",
        "assertion": r"assertion .*failed|assert failed|assertion failure",
        "double-free": r"double free",
        "allocator": r"corrupted (?:size|double|top)|invalid (?:pointer|next size|free)|malloc\(\):|free\(\):|tcache.*(?:invalid|unaligned)|heap corruption",
        "exception": r"terminate called|uncaught exception|unhandled exception|pure virtual method",
        "signal": r"\b(?:SIGABRT|SIGSEGV|SIGBUS|SIGILL|aborted|segmentation fault|caught signal \d+)\b",
        "hmd-stop": "Stopping HMD pose update thread",
        "hand-stop": "Stopping controller pose update thread",
        "station-close": "FIXTURE station close",
        "ssc-close": "FIXTURE SSC close",
        "graceful": "Graceful exit",
    }
    events = []
    counts = {}
    for line in text.splitlines():
        for label, pattern in patterns.items():
            if re.search(pattern, line, re.IGNORECASE):
                counts[label] = counts.get(label, 0) + 1
                if counts[label] <= 2:
                    events.append(label)
                break
    print("HANDS ordered markers", source, events, "counts", counts)
    return counts


def daemon_state(children: list[subprocess.Popen[bytes]]) -> bool:
    socket = Path("/run/user/1000/pulse/native").is_socket()
    names = ("pipewire", "pipewire-pulse")
    ids = [p.pid for p in children]
    identity = [
        p.poll() is None and executable(p.pid, "/usr/bin/" + n)
        for n, p in zip(names, children)
    ]
    absent = (
        subprocess.run(
            [
                "pgrep",
                "-x",
                "wireplumber"
                if children
                else "wireplumber|pipewire|pipewire-pulse|pulseaudio",
            ],
            stdout=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 1
    )
    print(
        "HANDS audio socket",
        socket,
        "daemon pids",
        ids,
        "exe",
        identity,
        "excluded absent",
        absent,
    )
    return absent and (socket and identity == [True, True] if children else not socket)


@contextmanager
def audio(enabled: bool) -> Iterator[list[subprocess.Popen[bytes]]]:
    children: list[subprocess.Popen[bytes]] = []
    try:
        if not daemon_state(children):
            raise RuntimeError("unexpected audio baseline")
        if enabled:
            for name in ("pipewire", "pipewire-pulse"):
                children.append(
                    subprocess.Popen(
                        ["/usr/bin/" + name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if any(p.poll() is not None for p in children):
                    raise RuntimeError("audio daemon exited during setup")
                if Path("/run/user/1000/pulse/native").is_socket():
                    try:
                        info = subprocess.run(
                            ["pactl", "info"],
                            capture_output=True,
                            timeout=2,
                            check=False,
                        )
                    except subprocess.TimeoutExpired:
                        continue
                    if info.returncode == 0 and b"PipeWire" in info.stdout:
                        break
                time.sleep(0.1)
            else:
                raise RuntimeError("Pulse readiness timeout")
            print("HANDS pactl PipeWire ready")
            if not daemon_state(children):
                raise RuntimeError("audio identity")
        yield children
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
            print("HANDS audio cleanup pid/status", p.pid, p.wait(timeout=3))


def finish(lifecycle: bool, scorer: object) -> None:
    print("HANDS lifecycle", lifecycle, "all aggregates diagnostic until final PASS")
    try:
        if not callable(scorer):
            raise TypeError
        scorer()
    except Exception as exc:  # noqa: BLE001 - keep all private trace contents out of the console
        print("HANDS scoring failed", type(exc).__name__)
        scored = False
    else:
        scored = True
    print(
        "HANDS final",
        "PASS" if scored and lifecycle else "UNQUALIFIED",
        "scoring",
        scored,
        "lifecycle",
        lifecycle,
    )
    if not (scored and lifecycle):
        raise SystemExit(1)
    print("HANDS coverage and lifecycle complete")


def main() -> None:
    if os.getuid() != 1000 or not Path("/run/pico-test").exists():
        raise RuntimeError("isolated guest only")
    with audio(Path("/run/hand-pulse").is_file()) as children:
        observe(children)


def observe(children: list[subprocess.Popen[bytes]]) -> None:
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
    server_pid = None
    server_exe = client_exe = False
    live_context = False
    deadline = time.monotonic() + 35
    while client.poll() is None and time.monotonic() < deadline:
        if server_pid is None and mapped(
            client.pid,
            [runtime + "libopenvr_api.so", runtime + "vrclient.so", "/run/raw_hands"],
        ):
            client_exe = executable(client.pid, "/run/raw_hands")
            for p in Path("/proc").glob("[0-9]*/maps"):
                pid = int(p.parent.name)
                if mapped(
                    pid,
                    [
                        runtime + "vrserver",
                        "/run/sensors.so",
                        "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                    ],
                ):
                    server_pid = pid
                    server_exe = executable(pid, runtime + "vrserver")
                    break
        if (
            not live_context
            and confirmed(server.pid, server_pid, server_exe)
            and log.exists()
        ) and b"AUDIO: Pulse context ready" in log.read_bytes():
            live_context = (
                server.poll() is None
                and client.poll() is None
                and executable(server.pid, runtime + "vrserver")
            )
        time.sleep(0.1)
    print("HANDS live server context", live_context)
    paired = confirmed(server.pid, server_pid, server_exe)
    print(
        "HANDS client pid/exe",
        client.pid,
        client_exe,
        "waited/mapped/exe/confirmed",
        server.pid,
        server_pid,
        server_exe,
        paired,
    )
    for name, process, limit in (("client", client, 2), ("selector child", server, 40)):
        try:
            status = process.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            status = None
        print(
            "HANDS wait",
            name,
            process.pid,
            "status",
            status,
            "signal",
            -status if status is not None and status < 0 else None,
        )
    audio_ok = daemon_state(children)
    streams = []
    faults = False
    for name, path in (("stdio", Path("server.log")), ("runtime", log)):
        stream = path.read_text(errors="replace") if path.exists() else ""
        labels = markers(name, stream)
        faults |= any(
            "assert" in k
            or k
            in ("pulse-defer-dead", "allocator", "double-free", "exception", "signal")
            for k in labels
        )
        streams.append(stream)
    text = "\n".join(streams)
    if children:
        audio_ok &= live_context and "Finished cleaning up audio defaults" in text
    else:
        audio_ok &= "AUDIO: Pulse context ready" not in text
    print(
        "HANDS audio arm",
        bool(children),
        "checks",
        audio_ok,
        "fault marker",
        faults,
        "compositor log",
        log.with_name("vrcompositor.txt").exists(),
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
    failed = (
        not paired
        or not audio_ok
        or faults
        or not client_exe
        or not gone
        or client.returncode != 0
        or server.returncode != 0
        or missing
        or unexpected
        or stops < 2
        or log.with_name("vrcompositor.txt").exists()
    )
    finish(not failed, runpy.run_path("/run/hand_score.py")["score"])


if __name__ == "__main__":
    main()
