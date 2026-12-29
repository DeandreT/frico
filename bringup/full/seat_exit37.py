# SPDX-License-Identifier: MIT
"""One offline installed Frame launch, with a shell instead of a game."""

import ctypes
import hashlib
import os
from pathlib import Path
import re
import resource
import secrets
import select
import socket
import struct
import subprocess as sp
import time

from seat_xlib import launch_history
import seat_xlib_guest as seat
from seat_xlib_guest import ENV, PROVIDER, RT, WORK, check, stage

TRACE = Path("/sys/kernel/tracing/instances/exit37")
PROGRAMS = [
    str(WORK / "linuxarm64/steam-launch-wrapper"),
    str(WORK / "steamrtarm64/reaper"),
    str(RT / "_v2-entry-point"),
]
INNER = r"""
set -eu
printf 'INNER_START %s\n' "$3"
. /usr/lib/os-release
test "$HOSTTYPE:$EUID:$ID:$VERSION_ID" = x86_64:1000:steamrt:4
test "$VARIANT_ID" = com.valvesoftware.steamruntime.platform-amd64_i386-steamrt4
test "$BUILD_ID" = 4.0.20261110.268882
actual=$(sha256sum /usr/bin/bash)
test "${actual%% *}" = "$2"
ns=$(readlink /proc/self/ns/mnt)
test -n "$ns" && test "$ns" != "$1" || exit 39
test -r /run/host/usr/lib/os-release
printf 'PROBE_PASS %s\n' "$3"
exit 37
"""


def enable(pid: int) -> None:
    if not TRACE.parent.is_dir():
        seat.command("mount", "-t", "tracefs", "tracefs", "/sys/kernel/tracing")
    TRACE.mkdir()
    for name, value in (
        ("tracing_on", "0"),
        ("trace_clock", "global"),
        ("buffer_size_kb", "4096"),
        ("set_event_pid", str(pid)),
        ("options/event-fork", "1"),
    ):
        (TRACE / name).write_text(value)
    # AArch64 exit, exit_group, execve and execveat. Keep no syscall arguments in reports.
    for event, condition in (
        ("sys_enter", "id == 93 || id == 94"),
        ("sys_exit", "id == 221 || id == 281"),
    ):
        (TRACE / "events/raw_syscalls" / event / "filter").write_text(condition)
    for name in (
        "sched/sched_process_fork",
        "sched/sched_process_exec",
        "sched/sched_process_exit",
        "signal/signal_generate",
        "signal/signal_deliver",
        "raw_syscalls/sys_enter",
        "raw_syscalls/sys_exit",
    ):
        (TRACE / "events" / name / "enable").write_text("1")
    (TRACE / "tracing_on").write_text("1")


def receive(sock: socket.socket) -> tuple[int, bytes]:
    data, aux, flags, _ = sock.recvmsg(65536, socket.CMSG_SPACE(12))
    if not data:
        return 0, b""
    check(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "truncated diagnostic")
    creds = [
        struct.unpack("3i", buf)
        for level, kind, buf in aux
        if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
    ]
    check(len(creds) == 1 and creds[0][0] > 0, "missing sender")
    return creds[0][0], data


def observe(
    pid: int, sock: socket.socket, limit: int
) -> tuple[int | None, dict[int, bytes]]:
    deadline = time.monotonic() + limit
    result = None
    eof = False
    logs: dict[int, bytes] = {}
    total = 0
    while time.monotonic() < deadline:
        if result is None:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                result = os.waitstatus_to_exitcode(status)
                stage(f"outer status {result}")
        if eof and result is not None:
            break
        if not select.select([] if eof else [sock], [], [], 0.25)[0]:
            continue
        sender, data = receive(sock)
        if not data:
            eof = True
            continue
        total += len(data)
        check(total <= 524288, "diagnostic byte limit")
        logs[sender] = logs.get(sender, b"") + data
        stage(f"output sender={sender} bytes={len(data)}")
        proc = Path("/proc") / str(sender)
        try:
            exe = (proc / "exe").readlink().name
            namespace = (proc / "ns/mnt").readlink() != Path(
                "/proc/self/ns/mnt"
            ).readlink()
            print("sender live", sender, exe, "different mount namespace", namespace)
        except OSError:
            print("sender no live identity", sender)
    check(eof and result is not None, "output or launcher timeout")
    return result, logs


def report(
    trace: str, root: int, programs: list[str], logs: dict[int, bytes], token: str
) -> bool:
    _, depth, _ = launch_history(trace, root, programs)
    stage(f"ordered launch prefix {depth}/{len(programs)}")
    stages: dict[int, int] = {root: 0}
    images: dict[int, str] = {root: "gate"}
    translated: set[int] = set()
    exits = {}
    ended = set()
    faults = set()
    for line in trace.splitlines():
        match = re.search(r"-(\d+)\s+.*?(\d+\.\d+): (\w+): (.*)", line)
        if not match:
            continue
        pid = int(match[1])
        stamp, event, detail = match.groups()[1:]
        if event == "sched_process_fork":
            parent, child = map(int, re.findall(r"pid=(\d+)", detail))
            if parent in stages:
                check(child not in stages, "pid reuse")
                stages[child] = stages[parent]
                images[child] = images[parent]
                if parent in translated:
                    translated.add(child)
                print("fork", stamp, parent, child)
        elif event == "sched_process_exec":
            exec_info = re.fullmatch(r"filename=(.*?) pid=(\d+) old_pid=(\d+)", detail)
            if not exec_info or int(exec_info[3]) not in stages:
                continue
            path = exec_info[1]
            pid = int(exec_info[2])
            level = stages[int(exec_info[3])]
            if level < len(programs) and path == programs[level]:
                level += 1
            stages[pid] = level
            images[pid] = Path(path).name
            if level == len(programs) and images[pid] in ("FEX", "FEXInterpreter"):
                translated.add(pid)
            print("exec", stamp, pid, images[pid], level)
        elif pid in stages:
            if event == "sys_enter":
                status = re.match(r"NR (93|94) \(([0-9a-f]+),", detail)
                if status:
                    exits[pid] = int(status[2], 16) & 255
                    print(
                        "exit request", stamp, pid, images[pid], status[1], exits[pid]
                    )
            elif event == "sys_exit" and " = -" in detail:
                print("exec error", stamp, pid, images[pid], detail)
            elif event in ("signal_generate", "signal_deliver"):
                sig = re.search(r"sig=(\d+)", detail)
                if sig and sig[1] != "17":
                    print(
                        event,
                        stamp,
                        pid,
                        images[pid],
                        detail.partition(" sa_handler=")[0],
                    )
                    if (
                        event == "signal_deliver"
                        and "sa_handler=0 " in detail
                        and int(sig[1])
                        in (
                            4,
                            6,
                            7,
                            8,
                            9,
                            11,
                            31,
                        )
                    ):
                        faults.add(pid)
            elif event == "sched_process_exit":
                ended.add(pid)
                print("ended", stamp, pid, images[pid])
    passed = []
    failure = False
    for sender, data in logs.items():
        print("sender", sender, images.get(sender, "unresolved"), "bytes", len(data))
        if b"Fatal glibc error" in data or b"assertion failed" in data:
            print(
                "allocator/assertion diagnostic",
                sender,
                "sysmalloc",
                b"sysmalloc" in data,
            )
            failure = True
        for sig in re.findall(rb"Child process killed by signal (\d+)", data):
            print("child signal report", sender, int(sig))
            failure = True
        markers = data.splitlines()
        if f"INNER_START {token}".encode() in markers:
            print("inner start", sender)
            if f"PROBE_PASS {token}".encode() in markers:
                print("inner platform, hash and namespace verified", sender)
                passed.append(sender)
    return (
        not failure
        and depth == len(programs)
        and len(passed) == 1
        and passed[0] in translated
        and stages.get(passed[0]) == len(programs)
        and exits.get(passed[0]) == 37
        and passed[0] in ended
        and passed[0] not in faults
    )


def run_probe(env: dict[str, str], *, direct: bool = False) -> bool:
    token = secrets.token_hex(16)
    shell = next(RT.glob("steamrt4_platform_*/files/bin/bash"))
    digest = hashlib.sha256(shell.read_bytes()).hexdigest()
    programs = ["./_v2-entry-point"] if direct else PROGRAMS
    prefix = (
        programs
        if direct
        else [PROGRAMS[0], "--", PROGRAMS[1], "SteamLaunch", "--", PROGRAMS[2]]
    )
    args = [
        *prefix,
        "--verb=waitforexitandrun",
        "--",
        "/usr/bin/bash",
        "-ec",
        INNER,
        "probe",
        os.readlink("/proc/self/ns/mnt"),
        digest,
        token,
    ]
    reader, writer = socket.socketpair()
    reader.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            os.close(write_fd)
            reader.close()
            os.dup2(writer.fileno(), 1)
            os.dup2(writer.fileno(), 2)
            os.setgroups([])
            os.setgid(1000)
            os.setuid(1000)
            os.chdir(RT)
            if os.read(read_fd, 1) == b"G":
                os.execve(args[0], args, env)
        finally:
            os._exit(126)
    os.close(read_fd)
    writer.close()
    enable(pid)
    stage(f"launch pid={pid}")
    os.write(write_fd, b"G")
    os.close(write_fd)
    try:
        result, logs = observe(pid, reader, 350 if direct else 500)
    finally:
        reader.close()
        (TRACE / "tracing_on").write_text("0")
        trace = (TRACE / "trace").read_text()
        with (WORK / "lifecycle").open("x") as output:
            for line in trace.splitlines():
                if "sys_enter:" in line:
                    line = line.partition(",")[0] + ")"
                print(line, file=output)
    for sender, data in logs.items():
        with (WORK / f"output-{sender}").open("xb") as output:
            output.write(data)
    stats = list((TRACE / "per_cpu").glob("cpu*/stats"))
    loss = len(stats) != 4 or "LOST " in trace
    for path in stats:
        counters = [
            int(line.split(":")[1])
            for line in path.read_text().splitlines()
            if "overrun" in line or "dropped" in line
        ]
        print("loss", path.parent.name, counters)
        loss |= len(counters) < 3 or any(counters)
    matched = report(trace, pid, programs, logs, token)
    stage(f"inner evidence={matched} trace loss={loss}")
    return matched and result == (37 if direct else 0) and not loss


def main() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    identity = seat.ready(graphical_client=False)
    check(
        "exit37=1" in Path("/proc/cmdline").read_text().split(),
        "expected dedicated shell seat",
    )
    Path("/proc/sys/kernel/core_pattern").write_text("core")
    check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "subreaper")
    env = dict(
        ENV,
        STEAM_LAUNCH_WRAPPER_AUDIO_NAMESPACE="0",
        STEAM_COMPAT_MACHINE_ARCHITECTURE="aarch64-linux-gnu",
        STEAM_COMPAT_EMULATOR=str(WORK / "local-fex/emulator.json"),
        STEAM_COMPAT_GRAPHICS_PROVIDER=PROVIDER + "/graphics_provider.json",
    )
    with (WORK / "server.log").open("xb") as log:
        server = sp.Popen(
            ["FEXServer", "--foreground", "--persistent", "420"],
            cwd=WORK,
            stdout=log,
            stderr=sp.STDOUT,
            user=1000,
            group=1000,
            extra_groups=[],
            env=dict(env, FEX_ROOTFS=PROVIDER),
        )
        time.sleep(2)
        check(server.poll() is None, "early server return")
        stage("server active")
        matched = run_probe(env)
        stage(f"probe qualified={matched}")
        result = server.wait(timeout=500)
        stage(f"server return {result}")
        end = time.monotonic() + 60
        while time.monotonic() < end:
            try:
                child, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if child:
                print("adopted", child, os.waitstatus_to_exitcode(status))
            time.sleep(0.2)
        else:
            raise TimeoutError("passive drain")
        seat.seat(identity)
        seat.screens()
        stage("drained, same seat")
        check(matched and result == 0, "unqualified shell comparison")


if __name__ == "__main__":
    main()
