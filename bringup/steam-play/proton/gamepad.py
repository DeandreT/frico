# SPDX-License-Identifier: MIT
"""Run only inside the dedicated offline ARM64 guest."""

import fcntl
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time

EVENT = struct.Struct("qqHHi")
NAME = b"Frico VM gamepad"


def register(fd: int) -> int:
    # Linux uinput: BUS_VIRTUAL, no vendor or product identity.
    for kind in (1, 3):
        fcntl.ioctl(fd, 0x40045564, kind)  # UI_SET_EVBIT
    for key in (304, 305, 307, 308, 310, 311, 314, 315, 316, 317, 318):
        fcntl.ioctl(fd, 0x40045565, key)  # UI_SET_KEYBIT
    for axis in (0, 1, 2, 3, 4, 5, 16, 17):
        low, high = (
            (-1, 1) if axis >= 16 else (0, 255) if axis in (2, 5) else (-32768, 32767)
        )
        fcntl.ioctl(fd, 0x40045567, axis)  # UI_SET_ABSBIT
        fcntl.ioctl(fd, 0x401C5504, struct.pack("H2x6i", axis, 0, low, high, 0, 0, 0))
    fcntl.ioctl(fd, 0x405C5503, struct.pack("4H80sI", 6, 0, 0, 1, NAME, 0))
    fcntl.ioctl(fd, 0x5501)  # UI_DEV_CREATE
    name = bytearray(64)
    fcntl.ioctl(fd, 0x8040552C, name)  # UI_GET_SYSNAME
    node = Path("/sys/devices/virtual/input") / name.split(b"\0")[0].decode()
    subprocess.run(["udevadm", "settle", "--timeout=15"], check=True)
    (event,) = node.glob("event*")
    device = Path("/dev/input") / event.name
    props = subprocess.check_output(
        ["udevadm", "info", "-q", "property", device], text=True
    )
    if (
        "ID_INPUT_JOYSTICK=1" not in props.splitlines()
        or (node / "name").read_bytes().strip() != NAME
    ):
        raise SystemExit("Missing guest joystick classification")
    info = device.stat()
    print("LINUX-GAMEPAD", device, node, "ID_INPUT_JOYSTICK=1")
    print("EVENT", info.st_uid, info.st_gid, oct(info.st_mode), info.st_rdev)
    os.environ["FRICO_EVENT"] = str(device)
    os.environ["FRICO_RDEV"] = str(info.st_rdev)
    return os.open(device, os.O_RDONLY)


def send(fd: int, reader: int, pressed: int, x: int) -> None:
    events = [(1, 304, pressed), (3, 0, x), (0, 0, 0)]
    data = b"".join(EVENT.pack(0, 0, *event) for event in events)
    if os.write(fd, data) != len(data) or not select.select([reader], [], [], 3)[0]:
        raise SystemExit("No native input")
    actual = [row[2:] for row in EVENT.iter_unpack(os.read(reader, 4096))]
    expected = events if x else events[1:]
    if actual != expected:
        raise SystemExit(f"Unexpected evdev events: {actual}")
    print("EVDEV", actual)


def main() -> None:
    home = Path("/home/steamos")
    installed = sys.argv[1:] in (["seed"], ["readback"])
    reuse = sys.argv[1:] == ["readback"]
    if (
        Path.cwd() != home
        or os.getuid() != 1000
        or not Path("/run/frico-proton-guest").is_file()
        or (not installed and os.listdir("/sys/class/net") != ["lo"])
        or (home / "compat").exists() != reuse
    ):
        raise SystemExit("Unexpected guest or prefix")
    if installed:
        subprocess.run(["bash", "/run/no-network"], check=True)
        fd = 3  # Opened by the VM observer before dropping privileges.
        os.set_inheritable(fd, False)
    else:
        fd = os.open("/dev/uinput", os.O_WRONLY)
    reader = register(fd)
    changes = [(1, 32767), (0, -32768), (0, 0)]
    for state in changes:
        send(fd, reader, *state)
    print("NATIVE-PASS")
    drive = home / "compat/pfx/drive_c"
    if reuse:
        for name in ("idle", "pressed", "released", "centered", "pad.log"):
            (drive / name).rename(drive / f"seed-{name}")
    mode = "gamepad-reuse" if reuse else "gamepad"
    session = ["dbus-run-session", "--"] if installed else []
    with subprocess.Popen([*session, "/run/check", mode]) as check:
        for marker, state in zip(("idle", "pressed", "released"), changes, strict=True):
            while not (drive / marker).is_file():
                if check.poll() is not None:
                    raise SystemExit(f"Missing Windows state: {marker}")
                time.sleep(0.1)
            print("WINDOWS", marker)
            send(fd, reader, *state)
        if check.wait() or not (drive / "centered").is_file():
            raise SystemExit("Windows controller check failed")
    os.close(reader)
    os.close(fd)
    print("GAMEPAD-PASS")


if __name__ == "__main__":
    main()
