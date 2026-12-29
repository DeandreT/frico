# SPDX-License-Identifier: MIT
"""Independent direct-server guest for raw hand observations."""

from collections.abc import Generator
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import re
import runpy
import subprocess
import time


def confirmed(waited: int, mapped_pid: int | None, same_exe: bool) -> bool:
    return waited == mapped_pid and same_exe


def client_receipt(
    status: int | None, identified: bool, home: Path = Path(".")
) -> None:
    if status != 0 or not identified:
        return
    try:
        size = (home / "hands.txt").stat().st_size
        temporary = home / "client.tmp"
        temporary.write_text(f"{size}\n")
        temporary.rename(home / "client.closed")
    except OSError:
        print("HANDS client receipt unavailable")


def executable(pid: int, path: str) -> bool:
    try:
        return os.path.samefile(f"/proc/{pid}/exe", path)
    except OSError:
        return False


SERVER_EVENTS = {
    "main": r"\b(?:entering|starting) (?:the )?(?:vrserver |server )?main (?:loop|thread)\b|\bVRServerMain\b",
    "foreground-wait": r"waiting for (?:a |an )?foreground (?:app|application|process)",
    "idle-shutdown": r"Shutting down server after",
    "quit-all": r"has initiated a quit all",
    "sent-quit": r"Sending Quit event",
    "compositor-request": r"VRMsg_StartVRCompositor",
    "compositor-loss": r"Compositor exited unexpectedly",
    "force-termination": r"\b(?:forced?[- ]?(?:kill|terminat)|forcibly (?:kill|terminat)|killing (?:client|process|application)|terminating (?:client|process|application))",
    "pulse-init": r"\bInitializing Pulse Audio\b",
    "pulse-ready": "AUDIO: Pulse context ready",
    "pulse-uninit": "Uninitializing Pulse Audio",
    "audio-clean": "Finished cleaning up audio defaults",
    "graceful": "Graceful exit",
}


class ServerEvents:
    def __init__(self, log: Path) -> None:
        self.log = log
        self.seen: set[str] = set()
        self.offset = 0

    def observe(self) -> None:
        # Observation times are upper bounds. Only scan newly completed lines.
        if not self.log.exists():
            return
        with self.log.open("rb") as stream:
            stream.seek(self.offset)
            for line in stream:
                if not line.endswith(b"\n"):
                    break
                self.offset += len(line)
                text = line.decode(errors="replace")
                for name, pattern in SERVER_EVENTS.items():
                    if name not in self.seen and re.search(
                        pattern, text, re.IGNORECASE
                    ):
                        self.seen.add(name)
                        print("HANDS server-marker-observed", name, time.monotonic_ns())


def oom_count() -> int | None:
    try:
        for line in Path("/proc/vmstat").read_text().splitlines():
            if line.startswith("oom_kill "):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def kernel_evidence(before: int | None, client: int, server: int) -> None:
    after = oom_count()
    delta = after - before if before is not None and after is not None else None
    print("HANDS guest oom_kill delta", delta)
    # Ordinary unprivileged guest ring access only. A wait status cannot identify a sender.
    try:
        result = subprocess.run(["dmesg"], capture_output=True, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is None or result.returncode:
        print("HANDS kernel evidence unavailable; sender unknown")
        return
    matches = set()
    for line in result.stdout.splitlines():
        match = re.search(
            rb"(?:out of memory|oom-kill).*?killed process (\d+)\b", line, re.IGNORECASE
        )
        if match and int(match[1]) in (client, server):
            matches.add("client" if int(match[1]) == client else "server")
    print(
        "HANDS kernel OOM targets",
        sorted(matches) or "no matching evidence",
        "other sender unknown",
    )


def markers(source: str, text: str) -> dict[str, int]:
    # Whitelist labels only. Ordering is local to this stream, never across logs.
    patterns = {
        "pulse-defer-dead": r"assertion\s+['\"`]?!e->dead['\"`]?\s+failed.*\bmainloop\.c:.*\bmainloop_defer_enable\b",
        "pulse-mainloop-assert": r"assertion .*failed.*\bpulse/mainloop\.c:",
        **SERVER_EVENTS,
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
    }
    events = []
    counts: dict[str, int] = {}
    for line in text.splitlines():
        for label, pattern in patterns.items():
            if re.search(pattern, line, re.IGNORECASE):
                counts[label] = counts.get(label, 0) + 1
                if counts[label] <= 2:
                    events.append(label)
                if label not in SERVER_EVENTS:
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
def audio(enabled: bool) -> Generator[list[subprocess.Popen[bytes]], None, None]:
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


def finish(lifecycle: bool, scorer: object, actions: bool | None = None) -> None:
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
    passed = scored and lifecycle and actions is not False
    if actions is not None:
        print("AIM action score", actions)
    print(
        "HANDS final",
        "PASS" if passed else "UNQUALIFIED",
        "scoring",
        scored,
        "lifecycle",
        lifecycle,
    )
    if not passed:
        raise SystemExit(1)
    print("HANDS coverage and lifecycle complete")


def main() -> None:
    if os.getuid() != 1000 or not Path("/run/pico-test").exists():
        raise RuntimeError("isolated guest only")
    with audio(Path("/run/hand-pulse").is_file()) as children:
        observe(children)


def launch_client(events: ServerEvents, early: bool) -> subprocess.Popen[bytes]:
    matched = False
    for _ in range(150):
        if (
            events.log.exists()
            and b"Initializing Pulse Audio" in events.log.read_bytes()
        ):
            matched = True
            break
        time.sleep(0.1)
    # A line first seen here after the last sleep cannot change the poll result.
    events.observe()
    if not (early and matched):
        time.sleep(1)
    print("HANDS client-launch", time.monotonic_ns())
    client = subprocess.Popen(["/run/raw_hands"])
    if early:
        print("HANDS early-background skipped-delay", matched)
    return client


def action_lifetime(text: str, pid: int, launched: bool) -> bool:
    requests = re.findall(r"VRMsg_StartVRCompositor from (\d+):", text)
    count = text.count("VRMsg_StartVRCompositor")
    loss = "Compositor exited unexpectedly" in text
    quit_sent = "Sending Quit event" in text
    idle = "Shutting down server after" in text
    print(
        "AIM requests/client-matches/launched/loss/quit/idle",
        count,
        requests.count(str(pid)),
        launched,
        loss,
        quit_sent,
        idle,
    )
    return idle and not (
        count
        or launched
        or loss
        or quit_sent
        or "Args: -shutdown" in text
        or re.search(SERVER_EVENTS["force-termination"], text, re.IGNORECASE)
    )


def adopted_compositor() -> bool:
    launched = False
    while True:
        try:
            child = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            return launched
        if child is None:
            return launched
        pid = child.si_pid
        name = Path(f"/proc/{pid}/comm").read_text().strip()
        status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        if name == "vrcompositor":
            launched = True
            print("AIM adopted compositor status", status)


def observe(children: list[subprocess.Popen[bytes]]) -> None:
    action_arm = Path("/run/aim_score.py").is_file()
    if action_arm:
        if (
            children
            or not Path("/run/hand-early-background").is_file()
            or not Path("/run/hand_recovery.py").is_file()
            or not Path("/run/user/1000/hand-manifest-verified").is_dir()
        ):
            raise RuntimeError("unexpected action arm")
        if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
            raise RuntimeError("cannot observe adopted children")
    support = runpy.run_path("/run/pose_support.py")
    mapped, log = support["mapped"], support["LOG"]
    env = dict(
        os.environ, LD_PRELOAD="/run/sensors.so", PICO4_SLAM="0", PICO4_CTRACK="0"
    )
    if any(k.startswith("PICO4_CONTROLLER_AXES") for k in env):
        raise RuntimeError("axis override")
    before = oom_count()
    events = ServerEvents(log)
    with Path("server.log").open("xb") as output:
        launch = time.monotonic_ns()
        print("HANDS server-launch", launch)
        server = subprocess.Popen(
            ["/usr/share/deckard/select_steamvr.sh", "bin/linuxarm64/vrserver"],
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    print("HANDS selector-started", time.monotonic_ns())
    client = launch_client(events, Path("/run/hand-early-background").is_file())
    runtime = "/opt/steamvr/bin/linuxarm64/"
    server_pid = None
    server_exe = client_exe = False
    live_context = False
    deadline = time.monotonic() + 35
    while client.poll() is None and time.monotonic() < deadline:
        events.observe()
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
                    print("HANDS server-mapped", time.monotonic_ns())
                    break
        if (
            not live_context
            and confirmed(server.pid, server_pid, server_exe)
            and "pulse-ready" in events.seen
        ):
            live_context = (
                server.poll() is None
                and client.poll() is None
                and executable(server.pid, runtime + "vrserver")
            )
        time.sleep(0.1)
    print("HANDS live server context", live_context)
    paired = confirmed(server.pid, server_pid, server_exe)
    recovery = Path("/run/hand_recovery.py").is_file()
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
        until = time.monotonic() + limit
        while process.poll() is None and time.monotonic() < until:
            events.observe()
            time.sleep(0.1)
        try:
            status = process.wait(timeout=0)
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
            "observed-ns",
            time.monotonic_ns(),
        )
        if recovery and process is client:
            client_receipt(status, paired and client_exe)
    events.observe()
    kernel_evidence(before, client.pid, server.pid)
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
    counts = re.findall(r"^FIXTURE motor calls ([0-9]{1,5})$", streams[0], re.MULTILINE)
    print("HANDS motor calls at close", counts[0] if len(counts) == 1 else "unknown")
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
        or stops < 2
        or log.with_name("vrcompositor.txt").exists()
    )
    if recovery and (
        not paired or server.returncode is None or client.returncode is None
    ):
        print("HANDS unconfirmed writer exit; deferring to closed traces only")
        raise SystemExit(1)
    score_closed(failed, missing, unexpected, text, client.pid, action_arm, log)


def score_closed(
    failed: bool,
    missing: list[str],
    unexpected: list[str],
    text: str,
    pid: int,
    action_arm: bool,
    log: Path,
) -> None:
    failed = failed or bool(missing or unexpected)
    if Path("/run/wake_score.py").is_file():
        passive = action_lifetime(text, pid, log.with_name("vrcompositor.txt").exists())
        finish(not failed and passive, runpy.run_path("/run/wake_score.py")["score"])
        return
    actions = None
    if action_arm:
        launched = adopted_compositor() or log.with_name("vrcompositor.txt").exists()
        passive = action_lifetime(text, pid, launched)
        failed = failed or not passive
        try:
            runpy.run_path("/run/aim_score.py")["score"](pid)
        except Exception as exc:  # noqa: BLE001 - never export private rows
            print("AIM unavailable or failed", type(exc).__name__)
            actions = False
        else:
            actions = True
    finish(not failed, runpy.run_path("/run/hand_score.py")["score"], actions)


if __name__ == "__main__":
    main()
