# SPDX-License-Identifier: MIT
"""Fail closed at a QMP barrier. The kernel-free control never starts CPUs."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from typing import Any

PROFILE = (  # noqa: SIM905 - keep the command line readable
    "qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 "
    "-accel tcg,thread=single -icount shift=0,align=off,sleep=off -smp 4 -m 1536 "
    "-nodefaults -no-user-config -no-reboot -display none -monitor none "
    "-serial stdio -nic none -S -qmp unix:profile.sock"
).split()
QEMU = Path("/usr/bin/qemu-system-aarch64").resolve(strict=True)


def check(ok: bool, field: str) -> None:
    if not ok:
        raise ValueError(field)


def compare(expected: list[str], raw: bytes) -> list[str]:
    # Compare the terminating NUL too. Never print untrusted values or paths.
    items = raw.split(b"\0")
    errors = []
    if items[-1] != b"":
        errors.append("missing-terminator")
    else:
        items.pop()
    for i in range(max(len(expected), len(items))):
        a = os.fsencode(expected[i]) if i < len(expected) else None
        b = items[i] if i < len(items) else None
        if a == b:
            continue
        field = "executable" if not i else "extra"
        if 0 < i < len(expected):
            field = expected[i] if expected[i].startswith("-") else expected[i - 1]
        if a is None or b is None:
            reason = "missing" if b is None else "unexpected"
        else:
            pos = next(
                (k for k, (x, y) in enumerate(zip(a, b, strict=False)) if x != y),
                min(len(a), len(b)),
            )
            reason = f"bytes={len(a)}/{len(b)} first-difference={pos}"
        errors.append(f"argv[{i}] {field} {reason}")
    return errors


def observe(pid: int, expected: list[str], phase: str) -> list[str]:
    proc = Path("/proc") / str(pid)
    errors = compare(expected, (proc / "cmdline").read_bytes())
    if not (proc / "exe").samefile(QEMU) or (proc / "exe").resolve() != QEMU:
        errors.append("resolved executable")
    print(
        phase, "; ".join(errors) if errors else "exact executable and argv", flush=True
    )
    return errors


class Monitor:
    def __init__(self, conn: socket.socket) -> None:
        conn.settimeout(10)
        self.stream = conn.makefile("rwb", buffering=0)
        self.events: list[str] = []
        check("QMP" in self.read(), "QMP greeting")
        self.call("qmp_capabilities")

    def read(self) -> dict[str, Any]:
        line = self.stream.readline(65536)
        check(line.endswith(b"\n"), "QMP framing")
        return json.loads(line)

    def call(self, name: str, **args: str) -> Any:  # noqa: ANN401 - QMP return type depends on command
        self.stream.write(
            json.dumps({"execute": name, "arguments": args, "id": name}).encode()
            + b"\n"
        )
        while True:
            msg = self.read()
            if "event" in msg:
                self.events.append(msg["event"])
                continue
            check(msg.get("id") == name and "return" in msg, f"QMP {name}")
            return msg["return"]


def verify(state: dict[str, Any]) -> None:
    check(state["status"] == "prelaunch" and state["running"] is False, "not stopped")
    check(state["memory"] == 1536 * 1024**2, "memory")
    check(state["indices"] == [0, 1, 2, 3], "CPU indices")
    check(state["threads"] == 1, "TCG thread count")
    check(state["hz"] == [19200000] * 4, "CNTFRQ")
    check(sorted(state["topology"]) == [(0, 0, i, 0) for i in range(4)], "CPU topology")


def snapshot(q: Monitor) -> dict[str, Any]:
    cpus = q.call("query-cpus-fast")
    topology = [
        tuple(
            c["props"].get(k, -1)
            for k in ("socket-id", "cluster-id", "core-id", "thread-id")
        )
        for c in cpus
    ]
    return dict(
        q.call("query-status"),
        memory=q.call("query-memory-size-summary")["base-memory"],
        indices=sorted(c["cpu-index"] for c in cpus),
        threads=len({c["thread-id"] for c in cpus}),
        topology=topology,
        hz=[q.call("qom-get", path=c["qom-path"], property="cntfrq") for c in cpus],
    )


def controls(state: dict[str, Any]) -> None:
    for key, value in (
        ("running", True),
        ("status", "running"),
        ("memory", 0),
        ("indices", [0, 1]),
        ("threads", 4),
        ("topology", [(0, 0, 0, 0)] * 4),
        ("topology", [(i, 0, 0, 0) for i in range(4)]),
        ("hz", [24000000] * 4),
    ):
        try:
            verify({**state, key: value})
        except ValueError:
            continue
        raise ValueError("accepted wrong " + key)
    raw = b"\0".join(map(os.fsencode, PROFILE)) + b"\0"
    check(not compare(PROFILE, raw), "positive argv")
    for bad in (
        raw[:-1],
        raw + b"\0",
        raw.replace(b"shift=0", b"shift=1"),
        raw.replace(b"thread=single", b"thread=multi"),
        b"/usr/bin/" + raw,
        raw.replace(b"1536", b"4096"),
        raw.replace(b"-S\0", b""),
    ):
        check(bool(compare(PROFILE, bad)), "accepted wrong argv")
    print("Rejected wrong state, topology, memory, frequency, flags and argv bytes")


def main() -> None:
    argv = sys.argv[1:]
    measured = argv[:1] == ["--measure"]
    expected = PROFILE.copy()
    if measured:
        argv = argv[1:]
        expected[-3:-3] = [
            "-kernel",
            str(Path.cwd().parent / "Image"),
            "-initrd",
            "initrd",
            "-append",
            "rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 loglevel=5",
        ]
        check(Path("isolated").is_file(), "missing isolation preflight")
    request_errors = compare(expected, b"\0".join(map(os.fsencode, argv)) + b"\0")
    check(not request_errors, "requested fixed profile: " + "; ".join(request_errors))
    check(Path(shutil.which(argv[0]) or "").resolve() == QEMU, "PATH executable")
    print("Resolved", QEMU, "argv fields", len(argv), flush=True)
    endpoint = Path("profile.sock")
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(endpoint))
        try:
            server.listen(1)
            server.settimeout(15)
            with (
                open("result.25" if measured else "control.log", "xb") as log,
                subprocess.Popen(
                    argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT
                ) as guest,
            ):
                try:
                    if not measured:
                        observe(guest.pid, argv, "early diagnostic")
                    conn, _ = server.accept()
                    with conn:
                        q = Monitor(conn)
                        try:
                            state = snapshot(q)
                            print("QMP", state, flush=True)
                            errors = observe(guest.pid, argv, "QMP ready")
                            check(not errors, "profile mismatch")
                            verify(state)
                            controls(state)
                            final = q.call("query-status")
                            check(
                                "RESUME" not in q.events
                                and not final["running"]
                                and final["status"] == "prelaunch",
                                "unexpected resume",
                            )
                        except BaseException:
                            q.call("quit")
                            raise
                        if measured:
                            q.call("cont")
                            print("QMP cont acknowledged", flush=True)
                            check(guest.wait(timeout=190) == 0, "system exit")
                            print(
                                "System reaped; checking guest shutdown in serial capture"
                            )
                        else:
                            q.call("quit")
                            check(guest.wait(timeout=10) == 0, "QEMU exit")
                            print("Stopped control quit and reaped")
                        q.stream.close()
                finally:
                    if guest.poll() is None:
                        guest.kill()
                        guest.wait()
        finally:
            endpoint.unlink()


if __name__ == "__main__":
    main()
