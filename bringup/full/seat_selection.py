# SPDX-License-Identifier: MIT
"""Coordinate the single simulated HOGP movement in an existing SDDM seat."""

import asyncio
from collections.abc import Awaitable, Callable
import errno
import fcntl
from importlib import import_module
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys

import seat_pointer as seat

CONTROL = "/usr/libexec/seat-selection"
NOTIFY = Callable[[tuple[int, int, int]], Awaitable[None]]


def check(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def identity() -> tuple[int, str, int, str]:
    check(os.getuid() == os.geteuid() == 1000, "expected steamos")
    pid, invocation, inode = seat.verify()
    for unit in ("steam.service", "steamvr.service"):
        check(
            seat.manager("show", unit, "-p", "ActiveState", "--value") == "inactive",
            "active client",
        )
    session = subprocess.check_output(
        ["loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value"],
        text=True,
    ).strip()
    check(bool(session), "no active session")
    state = subprocess.check_output(["loginctl", "show-session", session], text=True)
    check(
        {"User=1000", "Name=steamos", "Seat=seat0", "Active=yes", "Remote=no"}
        <= set(state.splitlines()),
        "not active local steamos",
    )
    adapters = {
        p.name
        for p in Path("/sys/class/bluetooth").glob("hci*")
        if p.name[3:].isdigit()
    }
    check(adapters == {"hci0", "hci1"}, "unexpected adapters")
    return pid, invocation, inode, session


def device(node: Path, peer: str, fd: int) -> None:
    parent = Path("/sys/class/input") / node.name
    info = os.fstat(fd)
    dev = info.st_rdev
    props = subprocess.check_output(
        ["udevadm", "info", "-q", "property", node], text=True
    ).splitlines()
    check(
        stat.S_ISCHR(info.st_mode)
        and os.path.samestat(info, node.lstat())
        and (parent / "dev").read_text().strip() == f"{os.major(dev)}:{os.minor(dev)}"
        and (parent / "device/device/driver").resolve(strict=True).name == "hid-generic"
        and (parent / "device/id/bustype").read_text().strip() == "0005"
        and "ID_INPUT_JOYSTICK=1" in props
        and all(p == "ID_SEAT=seat0" for p in props if p.startswith("ID_SEAT="))
        and bool(peer)
        and fcntl.ioctl(fd, 0x80804508, bytes(128)).split(b"\0")[0].decode().lower()
        == peer.lower(),
        "wrong Bluetooth joystick",
    )


async def marker(child: asyncio.subprocess.Process, expected: str) -> None:
    assert child.stdout
    while line := await child.stdout.readline():
        print(line.decode().rstrip())
        if line.strip() == expected.encode():
            return
    raise RuntimeError(f"missing {expected}")


async def measure(node: Path, peer: str, fd: int, notify: NOTIFY) -> None:
    original = identity()
    device(node, peer, fd)
    print("verified seat0 steamos", node.name, "Bluetooth hid-generic joystick")
    child = await asyncio.create_subprocess_exec(
        CONTROL,
        str(fd),
        pass_fds=(fd,),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    try:
        assert child.stdin
        for phase in ("BASE", "HELD", "NEUTRAL"):
            await marker(child, phase)
            await asyncio.sleep(5)
            check(identity() == original, "seat changed")
            await asyncio.to_thread(seat.composition, CONTROL, phase)
            check(identity() == original, "seat changed during capture")
            device(node, peer, fd)
            child.stdin.write(b"v")
            await child.stdin.drain()
            await marker(child, "VERIFIED")
            if phase != "NEUTRAL":
                await notify((0, 127 if phase == "BASE" else 0, 0))
        check(await child.wait() == 0, "application failed")
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


async def observe(
    node: Path, peer: str, notify: NOTIFY, disconnect: Callable[[], Awaitable[None]]
) -> None:
    reader = os.open(node, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        await measure(node, peer, reader, notify)
        await disconnect()
        poll = select.poll()
        poll.register(reader, select.POLLHUP)
        events = await asyncio.to_thread(poll.poll, 10000)
        check(any(mask & select.POLLHUP for _, mask in events), "missing hangup")
        try:
            os.read(reader, 24)
        except OSError as exc:
            if exc.errno != errno.ENODEV:
                raise
        else:
            raise RuntimeError("no ENODEV")
        await asyncio.to_thread(
            subprocess.run, ["udevadm", "settle", "--timeout=15"], check=True
        )
        check(not node.exists(), "stale device")
        print("REMOVED hangup ENODEV")
    finally:
        os.close(reader)


def main() -> None:
    check(
        b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes().split(b"\0")
        and "frico.selection=once" in Path("/proc/cmdline").read_text().split()
        and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"},
        "offline guest only",
    )
    hogp = import_module("hogp")
    if sys.argv[1:] == ["transport"] and os.getuid() == 0:
        check(not list(Path("/sys/class/bluetooth").glob("hci*")), "existing adapter")
        _links = hogp.attach()
        subprocess.run(["systemd-notify", "--ready"], check=True)
        signal.pause()
        return
    check(sys.argv[1:] == ["user"], "expected user")
    start = identity()
    (socket,) = [
        line.split("=", 1)[1]
        for line in seat.manager("show-environment").splitlines()
        if line.startswith("GAMESCOPE_WAYLAND_DISPLAY=")
    ]
    os.environ["GAMESCOPE_WAYLAND_DISPLAY"] = socket
    asyncio.run(hogp.gamepad("first", graphical=True))
    check(identity() == start, "identity changed")
    print("SELECTION COMPLETE")


if __name__ == "__main__":
    main()
