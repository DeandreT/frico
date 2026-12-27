# SPDX-License-Identifier: MIT
"""Guest-only generic gamepad: root writes UHID; the active seat opens evdev."""

from collections.abc import Callable
import errno
import fcntl
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time

NAME = "Frico synthetic HID pad"
RESULT = Path("/run/uhid-result")
EVENT = struct.Struct("<qqHHi")
# Generic Desktop / Game Pad: eight buttons followed by signed X and Y.
DESCRIPTOR = bytes.fromhex(
    "05 01 09 05 a1 01 "
    "05 09 19 01 29 08 15 00 25 01 75 01 95 08 81 02 "
    "05 01 09 30 09 31 15 81 25 7f 75 08 95 02 81 02 c0"
)
REPORTS = ((1, 127, -127), (0, -127, 127), (0, 0, 0))


def device(peer: str = "") -> Path:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        for event in Path("/sys/class/input").glob("event*"):
            parent = event / "device"
            field, expected = ("uniq", peer) if peer else ("name", NAME)
            if (parent / field).read_text().strip().lower() == expected.lower():
                driver = (parent / "device/driver").resolve(strict=True)
                if driver.name != "hid-generic":
                    raise RuntimeError("unexpected HID driver")
                return Path("/dev/input") / event.name
        time.sleep(0.1)
    raise TimeoutError("no HID event device")


def read_pad(
    peer: str = "",
    signal: Callable[[str], None] = print,
    *,
    runtime: bool = False,
    windows: bool = False,
    held: bool = False,
) -> None:
    if runtime:
        node = Path(os.environ["FRICO_EVENT"])
    else:
        node = seat_node(peer)
    with node.open("rb", buffering=0) as reader:
        if windows:
            dev = os.fstat(reader.fileno()).st_rdev
            if dev != int(os.environ["FRICO_RDEV"]):
                raise RuntimeError("event device changed")
            for axis in (0, 1):
                state = fcntl.ioctl(reader, 0x80184540 + axis, bytes(24))
                if struct.unpack("6i", state)[:3] != (0, -127, 127):
                    raise RuntimeError("unexpected neutral or logical range")
            print("CONTAINER" if runtime else "NATIVE", node, dev, "XY 0 [-127,127]")
        signal("OPEN")
        frames = []
        changes: list[tuple[int, int, int]] = []
        while len(frames) < (1 if held else 3):
            if not select.select([reader], [], [], 100 if windows else 10)[0]:
                raise TimeoutError("missing gamepad frame")
            for _, _, kind, code, value in EVENT.iter_unpack(
                os.read(reader.fileno(), 4096)
            ):
                if kind in (1, 3):
                    changes.append((kind, code, value))
                elif kind == 0 and code == 0:
                    frames.append(sorted(changes))
                    changes = []
        print(f"EVDEV {frames}")
        expected = [
            [(1, 304, 1), (3, 0, 127), (3, 1, -127)],
            [(1, 304, 0), (3, 0, -127), (3, 1, 127)],
            [(3, 0, 0), (3, 1, 0)],
        ]
        if frames != (expected[:1] if held else expected):
            raise RuntimeError("unexpected button, stick or release events")
        signal("HELD" if held else "CENTERED")
        if runtime and not held:
            return
        poller = select.poll()
        poller.register(reader, select.POLLHUP)
        if not any(
            mask & select.POLLHUP
            for _, mask in poller.poll(240000 if windows else 10000)
        ):
            raise TimeoutError("missing evdev hangup")
        try:
            os.read(reader.fileno(), EVENT.size)
        except OSError as exc:
            if exc.errno != errno.ENODEV:
                raise
        else:
            raise RuntimeError("evdev still live after destroy")
        print("REMOVED")
        if held:
            signal("GONE")


def seat_node(peer: str) -> Path:
    session = subprocess.check_output(["loginctl", "show-session", "self"], text=True)
    if os.getuid() != 1000 or not {"Active=yes", "Remote=no", "Seat=seat0"}.issubset(
        session.splitlines()
    ):
        raise RuntimeError("expected active local steamos")
    node = device(peer)
    props = subprocess.check_output(
        ["udevadm", "info", "-q", "property", node], text=True
    )
    if "ID_INPUT_JOYSTICK=1" not in props.splitlines():
        raise RuntimeError("udev did not classify a joystick")
    return node


def produce() -> None:
    # UHID_CREATE2: BUS_BLUETOOTH, no vendor or product-specific identity.
    create = struct.pack(
        "<I128s128xHH4I", 11, NAME.encode(), len(DESCRIPTOR), 5, 0, 0, 1, 0
    )
    with open("/dev/uhid", "wb", buffering=0) as pad:
        pad.write(create + DESCRIPTOR)
        node = device()
        subprocess.run(["udevadm", "settle", "--timeout=15"], check=True)
        with subprocess.Popen(["systemctl", "start", "uhid-user.service"]) as client:
            for marker in ("OPEN", "CENTERED"):
                while client.poll() is None:
                    if RESULT.exists() and marker in RESULT.read_text().splitlines():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError(f"reader stopped before {marker}")
                if marker == "OPEN":
                    for report in REPORTS:
                        packet = struct.pack("<IH3b", 12, 3, *report)  # UHID_INPUT2
                        if pad.write(packet) != len(packet):
                            raise RuntimeError("short UHID report")
            pad.write(struct.pack("<I", 1))  # UHID_DESTROY
            if client.wait() or "REMOVED" not in RESULT.read_text().splitlines():
                raise RuntimeError("reader did not observe disconnect")
        subprocess.run(["udevadm", "settle", "--timeout=15"], check=True)
        if node.exists():
            raise RuntimeError("stale event node")


if __name__ == "__main__":
    if "uhid.phase=first" not in Path("/proc/cmdline").read_text().split():
        raise SystemExit("dedicated guest only")
    if sys.argv[1:] == ["read"]:
        read_pad()
    else:
        try:
            produce()
        finally:
            if RESULT.exists():
                print(RESULT.read_text())
        print("UHID: PASS first")
