# SPDX-License-Identifier: MIT
"""Opt-in only. No shutdown job, service control or journal synchronization."""

import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).parent))
import association as c
from late_result import FAILURE, Window, classify
from receipt import NAME, consume, state, store

UNITS = ("steam.service", "steamvr.service")
RESULT = Path("/run/frico-late.result")
SOCKET = "/run/frico-late.sock"
RECEIPT = Path("/var") / NAME


def now() -> int:
    return time.monotonic_ns() // 1000


def query(cmd: list[str], limit: int, user: int = 0) -> bytes:
    with sp.Popen(
        cmd,
        stdout=sp.PIPE,
        user=user,
        group=user,
        extra_groups=[],
        env={
            "PATH": "/usr/bin",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/systemd/private",
        },
    ) as p:
        assert p.stdout is not None
        try:
            signal.alarm(5)
            data = p.stdout.read(limit + 1)
            c.check(len(data) <= limit and p.wait(timeout=1) == 0)
            return data
        finally:
            signal.alarm(0)
            p.kill()


def anchor(unit: str) -> tuple[str, int]:
    fields = "InvocationID,ActiveState,SubState,MainPID,ExecMainPID"
    data = query(
        ["/usr/bin/systemctl", "--user", "show", "-p", fields, unit], 1024, 1000
    )
    props = c.unique(
        [(k, v) for k, v in (line.split("=", 1) for line in data.decode().splitlines())]
    )
    c.check(props["ActiveState"] == "active" and props["SubState"] == "running")
    pid = c.number(props["MainPID"])
    c.check(pid > 1 and props["MainPID"] == props["ExecMainPID"])
    return c.identity(props["InvocationID"]), os.pidfd_open(pid)


def message(sock: socket.socket) -> tuple[int, bytes]:
    data, ancillary, flags, _ = sock.recvmsg(8, socket.CMSG_SPACE(12))
    ((level, kind, cred),) = ancillary
    pid, uid, _ = struct.unpack("3i", cred)
    c.check(
        not flags
        and level == socket.SOL_SOCKET
        and kind == socket.SCM_CREDENTIALS
        and uid == 0
    )
    return pid, data


def capture(boot: str) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        sock.bind(SOCKET)
        sock.settimeout(3300)
        sender, request = message(sock)
        c.check(request == b"prepare")
        manager = c.number(
            query(
                [
                    "/usr/bin/systemctl",
                    "show",
                    "user@1000.service",
                    "-p",
                    "MainPID",
                    "--value",
                ],
                32,
            )
            .decode()
            .strip()
        )
        manager_fd = os.pidfd_open(manager)
        anchors = {}
        for unit in UNITS:
            try:
                anchors[unit] = anchor(unit)
            except (ValueError, KeyError, OSError, sp.SubprocessError):
                continue
        c.check(anchors)
        ready = now()
        with RESULT.open("xb") as f:
            f.write(b"arm")
        try:
            sock.settimeout(60)
            pid, stamp = message(sock)
        finally:
            RESULT.unlink()
        (lower,) = struct.unpack("<q", stamp)
        c.check(pid == sender and ready < lower <= now() <= ready + 60_000_000)
        dead = select.select(
            [manager_fd, *(a[1] for a in anchors.values())], [], [], 0
        )[0]
        c.check(manager_fd not in dead)
        c.check(select.select([manager_fd], [], [], 125)[0])
        c.check(not select.select([sock], [], [], 0)[0])
    data = query(
        [
            "/usr/bin/journalctl",
            "-b",
            "-q",
            "--no-pager",
            "-o",
            "json",
            "--lines=512",
            "--output-fields=_UID,_PID,_COMM,_TRANSPORT,USER_UNIT,USER_INVOCATION_ID,COMMAND,EXIT_CODE,EXIT_STATUS,MESSAGE_ID,UNIT_RESULT",
            "_UID=1000",
            f"_PID={manager}",
            *(f"USER_UNIT={u}" for u in UNITS),
            "MESSAGE_ID=" + c.EXIT,
            "MESSAGE_ID=" + FAILURE,
        ],
        c.LIMIT,
    )
    upper = now()
    c.check(upper - lower <= 130_000_000)
    result = bytearray(4)
    for i, unit in enumerate(UNITS):
        if unit in anchors and anchors[unit][1] not in dead:
            pair = classify(
                data, Window(boot, manager, unit, anchors[unit][0], lower, upper)
            )
            if pair and pair[0] in ("main", "stop", "post"):
                result[2 * i : 2 * i + 2] = bytes(
                    ({"main": 1, "stop": 2, "post": 3}[pair[0]], pair[1])
                )
    return bytes(result)


def main() -> None:
    c.check(os.getuid() == 0)
    os.umask(0o077)

    def timeout(*_: object) -> None:
        raise TimeoutError

    signal.signal(signal.SIGALRM, timeout)
    mode, pair, pin = Path(__file__).with_name("selection").read_text().split()
    key = state(pair, pin)
    boot = c.identity(
        Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    )
    if mode == "read":
        result = consume(RECEIPT, key, bytes.fromhex(boot))
        with RESULT.open("xb") as output:
            output.write(result)
    elif mode == "capture" and not os.path.lexists(RECEIPT):
        result = capture(boot)
        c.check(state(pair, pin) == key)
        store(RECEIPT, key, bytes.fromhex(boot), result)


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        KeyError,
        IndexError,
        OSError,
        sp.SubprocessError,
        struct.error,
    ):
        # Missing or rejected evidence must not mark the system degraded.
        pass
