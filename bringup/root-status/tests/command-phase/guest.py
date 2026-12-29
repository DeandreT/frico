# SPDX-License-Identifier: MIT
"""Disposable guest only. Never print D-Bus replies or command observations."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
import ctypes as c
import errno
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess as sp
import sys
import time

RUNTIME = "/run/user/1000"
PRIVATE = RUNTIME + "/systemd/private"
REPORT = RUNTIME + "/phase.socket"
UNIT = b"/org/freedesktop/systemd1/unit/phase_2eservice"
MANAGER = b"org.freedesktop.systemd1"
COMMAND = b"sasbttttuii"
PROPS = {
    "pre": "ExecStartPre",
    "main": "ExecStart",
    "stop": "ExecStop",
    "post": "ExecStopPost",
}
lib = c.CDLL("libsystemd.so.0")


def check(n: int) -> int:
    if n < 0:
        raise OSError(-n, "bus")
    return n


def enter(m: c.c_void_p, kind: bytes, shape: bytes) -> int:
    return check(lib.sd_bus_message_enter_container(m, ord(kind), shape))


def leave(m: c.c_void_p) -> None:
    assert check(lib.sd_bus_message_exit_container(m)) > 0


def basic(m: c.c_void_p, kind: str) -> int | bytes:
    value = {
        "s": c.c_char_p,
        "b": c.c_int,
        "t": c.c_uint64,
        "u": c.c_uint32,
        "i": c.c_int,
        "y": c.c_ubyte,
    }[kind]()
    assert check(lib.sd_bus_message_read_basic(m, ord(kind), c.byref(value))) == 1
    result = value.value
    assert isinstance(result, (int, bytes))
    return result


def unique(matches: list[list[int]]) -> list[int]:
    if len(matches) != 1 or len(matches[0]) != 7:
        raise ValueError
    return matches[0]


def commands(m: c.c_void_p, role: str) -> list[int]:
    assert enter(m, b"a", b"(" + COMMAND + b")")
    matches = []
    count = 0
    while enter(m, b"r", COMMAND):
        count += 1
        assert count <= 16
        path = basic(m, "s")
        assert enter(m, b"a", b"s")
        args = []
        while not check(lib.sd_bus_message_at_end(m, 0)):
            assert len(args) < 16
            args.append(basic(m, "s"))
        leave(m)
        status = [int(basic(m, k)) for k in "bttttuii"]
        leave(m)
        if path == b"/usr/bin/sh" and args == [path, b"/run/phase", role.encode()]:
            matches.append(status[1:])
    leave(m)
    return unique(matches)


Decoder = Callable[[c.c_void_p, str], list[int]]


@contextmanager
def property_reply(
    bus: c.c_void_p, path: bytes, interface: bytes, prop: bytes, shape: bytes
) -> Generator[c.c_void_p, None, None]:
    request, reply = c.c_void_p(), c.c_void_p()
    try:
        check(
            lib.sd_bus_message_new_method_call(
                bus,
                c.byref(request),
                MANAGER,
                path,
                b"org.freedesktop.DBus.Properties",
                b"Get",
            )
        )
        check(lib.sd_bus_message_set_auto_start(request, 0))
        check(lib.sd_bus_message_append(request, b"ss", interface, prop))
        check(lib.sd_bus_call(bus, request, c.c_uint64(500_000), None, c.byref(reply)))
        assert enter(reply, b"v", shape)
        yield reply
        leave(reply)
    finally:
        lib.sd_bus_message_unref(request)
        lib.sd_bus_message_unref(reply)


def get(
    bus: c.c_void_p,
    role: str,
    path: bytes,
    decode: Decoder,
    *,
    allow_unset: bool = False,
) -> list[int]:
    generation = role == "generation"
    interface = MANAGER + (b".Unit" if generation else b".Service")
    prop = b"InvocationID" if generation else PROPS[role].encode()
    with property_reply(
        bus, path, interface, prop, b"ay" if generation else b"a(" + COMMAND + b")"
    ) as reply:
        if generation:
            assert enter(reply, b"a", b"y")
            if allow_unset and check(lib.sd_bus_message_at_end(reply, 0)):
                result = []
            else:
                result = [int(basic(reply, "y")) for _ in range(16)]
            leave(reply)
        else:
            result = decode(reply, role)
        return result


def snapshot(
    bus: c.c_void_p, path: bytes, roles: tuple[str, ...], decode: Decoder
) -> tuple[str, dict[str, list[int]]]:
    before = get(bus, "generation", path, decode)
    rows = {role: get(bus, role, path, decode) for role in roles}
    after = get(bus, "generation", path, decode)
    if before != after or not any(before):
        raise ValueError
    return bytes(before).hex(), rows


def fixture(bus: c.c_void_p) -> tuple[str, dict[str, list[int]]]:
    return snapshot(bus, UNIT, tuple(PROPS), commands)


@contextmanager
def connection(mode: str) -> Generator[c.c_void_p, None, None]:
    bus = c.c_void_p()
    check(lib.sd_bus_new(c.byref(bus)))
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(0.5)
        sock.connect(PRIVATE if mode in ("sample", "missing") else RUNTIME + "/" + mode)
        sock.setblocking(True)
        peer, uid, _ = struct.unpack(
            "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        assert uid == os.geteuid() == 1000
        if mode in ("sample", "missing"):
            assert (
                sock.getpeername() == PRIVATE
                and peer == int(Path("/run/manager.pid").read_text()) > 1
            )
        check(lib.sd_bus_set_fd(bus, sock.fileno(), sock.fileno()))
        sock.detach()
    try:
        check(lib.sd_bus_start(bus))
        yield bus
    finally:
        lib.sd_bus_close_unref(bus)


def read(
    mode: str,
    capture: Callable[[c.c_void_p], tuple[str, dict[str, list[int]]]] = fixture,
) -> None:
    with connection(mode) as bus:
        if mode == "missing":
            get(
                bus,
                "pre",
                b"/org/freedesktop/systemd1/unit/absent791_2eservice",
                commands,
            )
            raise RuntimeError
        # Private pipe to the checker only.
        print(json.dumps(capture(bus)))


def sample(mode: str = "sample") -> tuple[str, dict[str, list[int]]]:
    start = time.monotonic_ns()
    try:
        result = sp.run(
            [sys.executable, "-IB", __file__, "read", mode],
            capture_output=True,
            timeout=3.5,
            check=True,
        )
    except sp.TimeoutExpired:
        # sd_bus_call's method timeout starts *after* peer authentication.
        assert mode == "silent" and time.monotonic_ns() - start < 4_500_000_000
        print("PHASE silent watchdog")
        return "", {}
    except sp.CalledProcessError as err:
        category = "transport" if b"OSError" in err.stderr else "structure"
        print("PHASE unknown", category)
        raise
    elapsed = (time.monotonic_ns() - start) // 1_000_000
    assert elapsed < 4500 and len(result.stdout) < 2048
    if mode == "sample":
        print("PHASE sample-ms", elapsed, flush=True)
        generation, commands = json.loads(result.stdout)
        return str(generation), dict(commands)
    assert result.stdout == b"unknown\n"
    print("PHASE", mode, "unknown", flush=True)
    return "", {}


def command(role: str) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(35)
        client.connect(REPORT)
        client.sendall(
            json.dumps(
                [
                    role,
                    os.environ["INVOCATION_ID"],
                    os.getpid(),
                    time.time_ns() // 1000,
                    time.monotonic_ns() // 1000,
                ]
            ).encode()
        )
        answer = client.recv(1)
        if answer == b"F":
            sys.exit(23)
        assert answer == b"G"


Witness = tuple[str, str, int, int, int]


def receive(server: socket.socket, role: str) -> tuple[socket.socket, Witness]:
    conn, _ = server.accept()
    conn.settimeout(10)
    pid, uid, _ = struct.unpack(
        "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    row = json.loads(conn.recv(512))
    assert row[0] == role and row[2] == pid and uid == 1000
    return conn, (role, str(row[1]), pid, int(row[3]), int(row[4]))


def agrees(
    sample_id: str, status: list[int], witness: Witness, outcome: int | None
) -> bool:
    start, mono, end, exit_mono, pid, code, value = status
    _, identity, actual, wall, observed = witness
    if not (
        identity == sample_id
        and pid == actual > 0
        and 0 < start <= wall
        and 0 < mono <= observed
    ):
        return False
    if outcome is None:
        return end == exit_mono == code == value == 0
    return (
        wall <= end
        and observed <= exit_mono
        and code == os.CLD_EXITED
        and value == outcome
    )


def run() -> None:
    assert os.getuid() == os.geteuid() == 1000
    assert Path("/usr/lib/systemd/libsystemd-shared-257.7-2.2.so").is_file()
    for bad in ([], [[0]], [[0] * 7, [0] * 7]):
        try:
            unique(bad)
        except ValueError:
            continue
        raise AssertionError
    print("PHASE malformed ambiguous unknown")
    ctl = ["systemctl", "--user", "--no-ask-password"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(REPORT)
        server.listen(4)
        server.settimeout(30)
        sp.run([*ctl, "start", "--no-block", "phase.service"], check=True)
        pre, a = receive(server, "pre")
        pre.sendall(b"G")
        pre.close()
        main, b = receive(server, "main")
        first, rows = sample()
        assert agrees(first, rows["pre"], a, 0) and agrees(first, rows["main"], b, None)
        assert a[2] != b[2] and not any(rows["stop"])
        print("PHASE pre-main distinct")
        job = sp.Popen(
            [*ctl, "restart", "phase.service"], stdout=sp.DEVNULL, stderr=sp.DEVNULL
        )
        stop, c = receive(server, "stop")
        stop.sendall(b"G")
        stop.close()
        post, d = receive(server, "post")
        main.close()
        current, rows = sample()
        assert (
            current == first
            and agrees(first, rows["stop"], c, 0)
            and agrees(first, rows["post"], d, None)
        )
        assert agrees(first, rows["pre"], a, 0) and len({a[2], b[2], c[2], d[2]}) == 4
        print("PHASE stop complete")
        post.sendall(b"G")
        post.close()
        retry, e = receive(server, "pre")
        second, rows = sample()
        assert second != first and agrees(second, rows["pre"], e, None)
        assert all(not any(rows[k]) for k in ("main", "stop", "post"))
        print("PHASE restart reset")
        retry.sendall(b"F")
        retry.close()
        cleanup, f = receive(server, "post")
        pidfd = os.pidfd_open(f[2])
        cleanup.sendall(b"G")
        cleanup.close()
        assert select.select([pidfd], [], [], 10)[0]
        os.close(pidfd)
        assert job.wait(timeout=15) != 0
        last, rows = sample()
        assert (
            last == second
            and agrees(last, rows["pre"], e, 23)
            and agrees(last, rows["post"], f, 0)
        )
        assert not any(rows["stop"]) and not any(rows["main"])
        print("PHASE failed-pre skipped-stop post-complete")
        assert not agrees(first, rows["pre"], e, 23) and not agrees(
            last, rows["pre"], e, None
        )
        assert not agrees(last, rows["pre"], (*e[:4], 0), 23)
        print("PHASE generation coverage unknown")
        sample("missing")
        sample("absent")
        with socket.socket(socket.AF_UNIX) as silent:
            silent.bind(RUNTIME + "/silent")
            silent.listen(1)
            sample("silent")
        print("PHASE done")


if __name__ == "__main__":
    assert __debug__ and os.getuid() == 1000 and Path(__file__) == Path("/run/guest.py")
    if len(sys.argv) == 1:
        print("PHASE fixture")
        run()
    elif sys.argv[1] == "command":
        command(sys.argv[2])
    else:
        mode = sys.argv[2]
        try:
            read(mode)
        except (OSError, ValueError) as error:
            if mode == "silent":
                assert isinstance(error, OSError) and error.errno == errno.ETIMEDOUT
            elif mode == "absent":
                assert isinstance(error, FileNotFoundError)
            elif mode == "missing":
                assert isinstance(error, ValueError) or error.errno in (
                    errno.ENOENT,
                    errno.ENXIO,
                    errno.EBADR,
                )
            else:
                raise
            print("unknown")
