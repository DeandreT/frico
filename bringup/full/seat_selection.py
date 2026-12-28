# SPDX-License-Identifier: MIT
"""Coordinate the single simulated HOGP movement in an existing SDDM seat."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import suppress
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
        timeout=10,
    ).strip()
    check(bool(session), "no active session")
    state = subprocess.check_output(
        ["loginctl", "show-session", session], text=True, timeout=10
    )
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
        ["udevadm", "info", "-q", "property", node], text=True, timeout=10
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


async def marker(
    child: asyncio.subprocess.Process, expected: str, seconds: float = 45
) -> None:
    assert child.stdout
    stage = "exec" if expected == "BASE" else "await-" + expected
    try:
        async with asyncio.timeout(seconds):
            while line := await child.stdout.readline():
                text = line.decode().rstrip()
                print(text)
                if text.startswith("STAGE "):
                    stage = text[6:]
                elif text in {"BASE", "HELD", "NEUTRAL", "VERIFIED"}:
                    required = (
                        "empty-queue" if expected == "VERIFIED" else "named-pixmap"
                    )
                    check(
                        text == expected and line.endswith(b"\n") and stage == required,
                        f"unexpected {text} waiting for {expected} stage={stage}",
                    )
                    return
    except TimeoutError:
        raise RuntimeError(f"timeout waiting for {expected} stage={stage}") from None
    raise RuntimeError(f"missing {expected} EOF stage={stage}")


async def finish(child: asyncio.subprocess.Process) -> int:
    if child.stdin:
        child.stdin.close()
    try:
        result = await asyncio.wait_for(child.wait(), 3)
    except TimeoutError:
        print("child timeout during exit; killing")
        with suppress(ProcessLookupError):
            child.kill()
        result = await child.wait()
    print(f"child signal={-result}" if result < 0 else f"child exit={result}")
    return result


def application(child: asyncio.subprocess.Process) -> None:
    binary = Path(CONTROL).lstat()
    check(
        child.returncode is None
        and stat.S_ISREG(binary.st_mode)
        and binary.st_uid == 0
        and not binary.st_mode & 0o022
        and os.path.samestat(binary, Path(f"/proc/{child.pid}/exe").stat()),
        "application replaced",
    )


async def measure(node: Path, peer: str, fd: int, notify: NOTIFY) -> None:
    original = identity()
    device(node, peer, fd)
    print("verified seat0 steamos", node.name, "Bluetooth hid-generic joystick")
    try:
        child = await asyncio.create_subprocess_exec(
            CONTROL,
            str(fd),
            pass_fds=(fd,),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
    except OSError as exc:
        print("child stage=exec failed errno", exc.errno)
        raise
    step = "start"
    try:
        assert child.stdin
        for phase in ("BASE", "HELD", "NEUTRAL"):
            step = phase
            await marker(child, phase)
            await asyncio.sleep(5)
            step = phase + "-identity"
            check(identity() == original, "seat changed")
            application(child)
            step = phase + "-composition"
            await asyncio.to_thread(seat.composition, CONTROL, phase)
            step = phase + "-recheck"
            check(identity() == original, "seat changed during capture")
            device(node, peer, fd)
            application(child)
            step = phase + "-verify"
            child.stdin.write(b"v")
            await child.stdin.drain()
            await marker(child, "VERIFIED")
            if phase != "NEUTRAL":
                check(child.returncode is None, "application exited before report")
                step = phase + "-notify"
                await notify((0, 127 if phase == "BASE" else 0, 0))
        step = "close-window"
    except BaseException as exc:
        print("observation failed at", step, type(exc).__name__, str(exc))
        raise
    finally:
        result = await finish(child)
    check(result == 0, "application failed during close-window")


async def observe(
    node: Path, peer: str, notify: NOTIFY, disconnect: Callable[[], Awaitable[None]]
) -> None:
    reader = None
    try:
        try:
            reader = os.open(node, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            async with asyncio.timeout(330):
                await measure(node, peer, reader, notify)
        finally:
            async with asyncio.timeout(35):
                await disconnect()
            print("HOGP disconnected")
    finally:
        if reader is not None:
            await removed(node, reader)


async def removed(node: Path, reader: int) -> None:
    try:
        poll = select.poll()
        poll.register(reader, select.POLLHUP)
        events = await asyncio.to_thread(poll.poll, 10000)
        check(any(mask & select.POLLHUP for _, mask in events), "missing hangup")
        print("device HUP")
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
