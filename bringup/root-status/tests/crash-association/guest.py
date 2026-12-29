# SPDX-License-Identifier: MIT
"""Synthetic guest controller and user command. No record leaves the VM."""

import os
from pathlib import Path
import socket
import struct
import subprocess as sp
import sys
import time
from typing import TypedDict

sys.path.insert(0, "/fixture")
import association as c

RUNTIME = "/run/user/1000"
ADDRESS = RUNTIME + "/test.socket"
stage = "setup"


def barrier(role: str, marker: str) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(30)
        peer.connect(ADDRESS)
        os.write(1, marker.encode() + b"\n")
        peer.sendall((role + " " + os.environ["INVOCATION_ID"]).encode())
        return peer.recv(1)


def command(role: str) -> None:
    assert os.getuid() == 1000
    if role == "post":
        sys.exit(23 if barrier("post", c.CONTROL) == b"A" else 0)
    child = os.fork()
    if child == 0:
        os._exit(0 if barrier("child", c.LOSS) == b"G" else 1)
    assert os.waitpid(child, 0)[1] == 0
    if barrier("main", c.MISMATCH) == b"A":
        os.abort()


class UserOptions(TypedDict, total=False):
    user: int
    group: int
    extra_groups: list[int]
    env: dict[str, str]


def ctl(*args: str, user: bool = True) -> str:
    cmd = ["systemctl", "--no-ask-password"]
    options: UserOptions = {}
    if user:
        cmd.append("--user")
        options = {
            "user": 1000,
            "group": 1000,
            "extra_groups": [],
            "env": {
                "HOME": "/home/test",
                "XDG_RUNTIME_DIR": RUNTIME,
                "PATH": "/usr/bin",
                "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + RUNTIME + "/systemd/private",
            },
        }
    return sp.check_output([*cmd, *args], timeout=4, **options).decode().strip()


def prop(name: str) -> str:
    return ctl("show", c.UNIT, "--value", "-p", name)


def us() -> int:
    return time.monotonic_ns() // 1000


def receive(server: socket.socket, role: str) -> tuple[socket.socket, int, str]:
    conn, _ = server.accept()
    conn.settimeout(5)
    pid, uid, _ = struct.unpack(
        "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    label, inv = conn.recv(128).decode().split()
    assert uid == 1000 and label == role
    # Keep the writer alive until journald can acquire its credentials.
    sp.run(["journalctl", "--sync"], check=True, timeout=4)
    return conn, pid, inv


def invocation(
    server: socket.socket, boot: str, action: bytes
) -> tuple[c.Anchor, int, int]:
    global stage
    stage = "dispatch"
    ctl("start", "--no-block", c.UNIT)
    stage = "child"
    conn, child, generation = receive(server, "child")
    with conn:
        conn.sendall(b"G")
    stage = "main"
    conn, pid, inv = receive(server, "main")
    with conn:
        stage = "properties"
        before = prop("InvocationID")
        props = dict(
            line.split("=", 1)
            for line in ctl(
                "show",
                c.UNIT,
                "-p",
                "MainPID,ExecMainPID,ExecMainStartTimestampMonotonic",
            ).splitlines()
        )
        after = prop("InvocationID")
        assert before == after == inv == generation
        assert int(props["MainPID"]) == int(props["ExecMainPID"]) == pid != child
        start = int(props["ExecMainStartTimestampMonotonic"])
        witness = us()
        wall = time.time_ns() // 1000
        conn.sendall(action)
    stage = "post"
    conn, control, post_inv = receive(server, "post")
    with conn:
        anchor = c.Anchor(
            boot,
            before,
            after,
            pid,
            int(props["ExecMainPID"]),
            start,
            witness,
            us(),
            wall,
            time.time_ns() // 1000,
        )
        assert post_inv == inv and control not in (pid, child)
        assert int(prop("ExecMainStatus")) == (6 if action == b"A" else 0)
        code = int(prop("ExecMainCode"))
        assert code in ((2, 3) if action == b"A" else (1,))
        conn.sendall(action)
    # Let the control process exit by itself. No restart or stop request
    # may interrupt the post command.
    time.sleep(1)
    assert prop("ActiveState") == ("failed" if action == b"A" else "inactive")
    print("ASSOC outcome", {1: "ordinary", 2: "signal", 3: "dumped"}[code])
    return anchor, child, control


def journal(fields: str, *matches: str) -> bytes:
    start = us()
    cmd = [
        "journalctl",
        "-b",
        "-q",
        "--no-pager",
        "-o",
        "json",
        "--lines=512",
        "--output-fields=" + fields,
        *matches,
    ]
    with sp.Popen(
        ["/usr/bin/busybox", "timeout", "-k", "1", "4", *cmd],
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
    ) as p:
        assert p.stdout is not None
        data = p.stdout.read(c.LIMIT + 1)
        p.stdout.close()
        assert p.wait(timeout=5) == 0 and len(data) <= c.LIMIT
    elapsed = us() - start
    assert elapsed <= 5_000_000
    print("ASSOC query-ms", elapsed // 1000)
    return data


def inspect(
    anchors: tuple[c.Anchor, ...],
    children: tuple[int, ...],
    controls: tuple[int, ...],
    manager: int,
) -> None:
    out = journal(
        "_UID,_PID,_EXE,_SYSTEMD_USER_UNIT,_SYSTEMD_INVOCATION_ID,"
        "_TRANSPORT,_STREAM_ID,_LINE_BREAK,MESSAGE",
        "_UID=1000",
        "_SYSTEMD_USER_UNIT=" + c.UNIT,
        "_TRANSPORT=stdout",
    )
    meta = journal(
        "_UID,_PID,_COMM,_TRANSPORT,USER_UNIT,USER_INVOCATION_ID,COMMAND,"
        "EXIT_CODE,EXIT_STATUS,MESSAGE_ID,COREDUMP_PID,COREDUMP_USER_UNIT,"
        "COREDUMP_UID,COREDUMP_SIGNAL,COREDUMP_TIMESTAMP,COREDUMP_EXE,"
        "COREDUMP_INVOCATION_ID,COREDUMP_FILENAME",
        "_UID=1000",
        "USER_UNIT=" + c.UNIT,
        "MESSAGE_ID=" + c.EXIT,
        "+",
        "COREDUMP_USER_UNIT=" + c.UNIT,
        "MESSAGE_ID=" + c.CORE,
    )
    output = [r for r, _ in c.rows(out, anchors[0].boot)] if out else []
    metadata = [r for r, _ in c.rows(meta, anchors[0].boot)] if meta else []
    for a, child, control in zip(anchors, children, controls, strict=True):
        group = [r for r in output if r.get("_SYSTEMD_INVOCATION_ID") == a.before]
        writers = [(r.get("MESSAGE"), r.get("_PID")) for r in group]
        shared = {
            r.get("_STREAM_ID")
            for r in group
            if r.get("MESSAGE") in (c.LOSS, c.MISMATCH)
        }
        print(
            "ASSOC writer",
            int((c.MISMATCH, str(a.main)) in writers),
            int((c.LOSS, str(child)) in writers),
            int((c.CONTROL, str(control)) in writers),
            int(len(shared) == 1 and None not in shared),
        )
    exits = [r for r in metadata if r.get("MESSAGE_ID") == c.EXIT]
    cores = [r for r in metadata if r.get("MESSAGE_ID") == c.CORE]
    assert all("COREDUMP_FILENAME" not in r for r in cores)
    second = [
        r
        for r in exits
        if r.get("USER_INVOCATION_ID") == anchors[1].before
        and r.get("_PID") == str(manager)
    ]
    print(
        "ASSOC exits",
        len(exits),
        len(second),
        sum(r.get("COMMAND") == "ExecStart" for r in second),
        sum(r.get("COMMAND") == "ExecStopPost" for r in second),
    )
    print(
        "ASSOC reports",
        len(cores),
        sum("COREDUMP_INVOCATION_ID" in r for r in cores),
        sum(r.get("COREDUMP_PID") == str(anchors[1].main) for r in cores),
    )
    assert c.classify(out, meta, anchors, 0, manager) == "unknown"
    print("ASSOC association", c.classify(out, meta, anchors, 1, manager))
    print(
        "ASSOC fields",
        len(output),
        sum("_EXE" in r for r in output),
        sum("_SYSTEMD_INVOCATION_ID" in r for r in output),
        sum(
            r.get("EXIT_CODE") == "dumped"
            and r.get("EXIT_STATUS") == "6"
            and r.get("COMMAND") == "ExecStart"
            for r in second
        ),
        sum(
            "COREDUMP_TIMESTAMP" in r and r.get("COREDUMP_SIGNAL") == "6" for r in cores
        ),
    )


def run() -> None:
    global stage
    assert os.getuid() == 0 and Path("/fixture/test-only").is_file()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    manager = int(
        ctl("show", "user@1000.service", "-p", "MainPID", "--value", user=False)
    )
    assert manager > 1
    dumps = Path("/var/lib/systemd/coredump")
    assert not list(dumps.iterdir())
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.settimeout(20)
        server.bind(ADDRESS)
        os.chown(ADDRESS, 1000, 1000)
        server.listen()
        results = [invocation(server, boot, action) for action in (b"G", b"A")]
    anchors, children, controls = zip(*results)
    assert anchors[0].before != anchors[1].before and anchors[0].end < anchors[1].start
    stage = "settle"
    # Allow the asynchronous socket-activated reporter to finish.
    time.sleep(2)
    assert not ctl(
        "list-units",
        "--state=active,activating,deactivating",
        "--no-legend",
        "systemd-coredump@*.service",
        user=False,
    )
    sp.run(["journalctl", "--sync"], timeout=4, check=True)
    stage = "storage"
    names = sp.check_output(["journalctl", "-N"], timeout=4).splitlines()
    assert b"COREDUMP" not in names and b"COREDUMP_FILENAME" not in names
    assert not list(dumps.iterdir())
    print("ASSOC storage empty")
    stage = "journal"
    inspect(anchors, children, controls, manager)
    print("ASSOC done")


if __name__ == "__main__":
    assert __debug__ and Path("/fixture/test-only").is_file()
    if len(sys.argv) == 2:
        command(sys.argv[1])
    else:
        try:
            run()
        except Exception as exc:
            print("ASSOC failed", stage)
            tb = exc.__traceback__
            if tb is not None and tb.tb_next is not None:
                print("ASSOC failure-line", tb.tb_next.tb_lineno)
            raise
