# SPDX-License-Identifier: MIT
"""Guest-only TestPad connection. Never send a characteristic notification."""

import asyncio
from contextlib import redirect_stdout
import fcntl
from importlib import import_module
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys

from seat_selection import check, device, removed

MARKER = "frico.neutral=once"


def isolated() -> None:
    check(
        b"linux,dummy-virt"
        in Path("/sys/firmware/devicetree/base/compatible").read_bytes().split(b"\0")
        and MARKER in Path("/proc/cmdline").read_text().split()
        and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
        and not Path("/sys/module/mac80211_hwsim").exists()
        and not Path("/usr/libexec/seat-selection").exists(),
        "expected isolated neutral guest",
    )


def adapters() -> set[str]:
    return {
        p.name
        for p in Path("/sys/class/bluetooth").glob("hci*")
        if p.name[3:].isdigit()
    }


def centered(fd: int) -> None:
    for axis in (0, 1):
        data = fcntl.ioctl(fd, 0x80184540 + axis, bytes(24))
        check(struct.unpack("6i", data)[:3] == (0, -127, 127), "axis")
    check(not any(fcntl.ioctl(fd, 0x80604518, bytes(96))), "button")
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    check(not poll.poll(0), "unexpected input")


async def connected() -> None:
    check(os.getuid() == os.geteuid() == 1000, "expected steamos")
    check(adapters() == {"hci0", "hci1"}, "unexpected adapters")
    opened: tuple[Path, int] | None = None
    output = sys.stdout

    async def hold(node: Path, peer: str) -> None:
        nonlocal opened
        reader = os.open(node, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        opened = node, reader
        device(node, peer, reader)
        centered(reader)
        print("NEUTRAL", node.name, file=output, flush=True)
        # Service D-Bus throughout observation. EOF also releases on observer error.
        ready, _, _ = await asyncio.to_thread(select.select, [0], [], [], 150)
        check(bool(ready) and os.read(0, 1) == b"x", "observer ended")
        device(node, peer, reader)
        centered(reader)

    # The root observer redirects stderr to /dev/null; stdout is protocol only.
    with redirect_stdout(sys.stderr):
        try:
            async with asyncio.timeout(320):
                await import_module("hogp").gamepad("first", neutral=hold)
        finally:
            if opened is not None:
                await removed(*opened)
                print("HUP ENODEV REMOVED", file=output, flush=True)
    print("DISCONNECTED", flush=True)


def main() -> None:
    isolated()
    if sys.argv[1:] == ["transport"] and os.getuid() == 0:
        check(not adapters(), "existing adapter")
        links = import_module("hogp").attach()
        check(len(links) == 2 and adapters() == {"hci0", "hci1"}, "transport")
        subprocess.run(["systemd-notify", "--ready"], check=True, timeout=10)
        signal.pause()
        return
    check(sys.argv[1:] == ["user"], "mode")
    asyncio.run(connected())


if __name__ == "__main__":
    main()
