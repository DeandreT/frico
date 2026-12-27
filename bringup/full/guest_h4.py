# SPDX-License-Identifier: MIT
"""Guest-only H4 test vectors: one LE controller and a single unbonded peer."""

import os
from pathlib import Path
import select
import struct
import subprocess

ADAPTER = bytes.fromhex("34 12 00 00 50 02")
PEER = bytes.fromhex("78 56 00 00 50 02")
# Flags, gamepad appearance and a local name. No HID reports or pairing.
AD = bytes.fromhex("02 01 06 03 19 c4 03 08 09") + b"TestPad"


def read(fd: int, count: int) -> bytes:
    data = b""
    while len(data) < count:
        part = os.read(fd, count - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def event(fd: int, code: int, data: bytes) -> None:
    os.write(fd, bytes([4, code, len(data)]) + data)


def command(fd: int, scanning: bool) -> bool:
    opcode, length = struct.unpack("<HB", read(fd, 3))
    params = read(fd, length)
    op = struct.pack("<H", opcode)
    print(f"H4: {opcode:04x}", flush=True)
    if opcode in (0x200D, 0x2016, 0x041D, 0x0406):
        event(fd, 0x0F, b"\x00\x01" + op)
        if opcode == 0x200D:  # LE Create Connection
            assert params[6:12] == PEER
            event(
                fd,
                0x3E,
                bytes.fromhex("01 00 01 00 00 00")
                + PEER
                + bytes.fromhex("18 00 00 00 c8 00 00"),
            )
        elif opcode == 0x2016:
            event(fd, 0x3E, bytes.fromhex("04 00 01 00") + bytes(8))
        elif opcode == 0x041D:
            event(fd, 0x0C, bytes.fromhex("00 01 00 06 ff ff 00 00"))
        else:
            event(fd, 5, bytes.fromhex("00 01 00 16"))
        return False
    # Core 4.0, LE-only. Advertise no optional HCI extensions.
    replies = {
        0x1001: bytes.fromhex("06 00 00 06 ff ff 00 00"),
        0x1002: bytes(64),
        0x1003: bytes.fromhex("00 00 00 00 60 00 00 00"),
        0x1005: bytes.fromhex("fb 00 00 08 00 00 00"),
        0x1009: ADAPTER,
        0x0C14: bytes(248),
        0x0C23: bytes(3),
        0x2002: bytes.fromhex("fb 00 08"),
        0x2003: bytes(8),
        0x2007: bytes(1),
        0x200F: bytes(1),
        0x201C: bytes(8),
    }
    status = (
        0
        if opcode in replies
        or opcode
        in {
            0x0C01,
            0x0C03,
            0x0C13,
            0x0C16,
            0x0C24,
            0x0C33,
            0x0C6D,
            0x2001,
            0x2005,
            0x2006,
            0x2008,
            0x2009,
            0x200A,
            0x200B,
            0x200C,
            0x2010,
        }
        else 1
    )
    event(fd, 0x0E, b"\x01" + op + bytes([status]) + replies.get(opcode, b""))
    return bool(params[0]) if opcode == 0x200C else scanning


def acl(fd: int) -> None:
    _, length = struct.unpack("<HH", read(fd, 4))
    data = read(fd, length)
    event(fd, 0x13, bytes.fromhex("01 01 00 01 00"))
    if data[2:4] != b"\x04\x00":
        return
    # Default ATT MTU; end service discovery with Attribute Not Found.
    if data[4] == 2:
        reply = bytes.fromhex("03 17 00")
    elif data[4] in (4, 6, 8, 16):
        reply = b"\x01" + data[4:7] + b"\x0a"
    else:
        return
    os.write(
        fd, struct.pack("<BHHHH", 2, 0x2001, 4 + len(reply), len(reply), 4) + reply
    )


if __name__ == "__main__":
    if "bt.phase=" not in Path("/proc/cmdline").read_text():
        raise SystemExit("guest only")
    master, slave = os.openpty()
    scanning = False
    with subprocess.Popen(
        ["btattach", "-B", os.ttyname(slave), "-P", "h4", "-N"]
    ) as child:
        while child.poll() is None:
            if scanning and not select.select([master], [], [], 0.4)[0]:
                event(
                    master,
                    0x3E,
                    bytes.fromhex("02 01 00 00")
                    + PEER
                    + bytes([len(AD)])
                    + AD
                    + b"\xd8",
                )
                event(master, 0x3E, bytes.fromhex("02 01 04 00") + PEER + b"\x00\xd8")
                continue
            kind = read(master, 1)
            if kind == b"\x01":
                scanning = command(master, scanning)
            elif kind == b"\x02":
                acl(master)
            else:
                raise ValueError("unexpected H4 packet")
