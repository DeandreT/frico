# SPDX-License-Identifier: MIT
"""Host-only protocol tests. Synthetic frames never enter the guest."""

from __future__ import annotations

import base64
import struct
import unittest
import zlib

from frico_vm import guest_fex_present as present
from frico_vm.guest_gamescope import SmokeError, sha256


def chunk(name: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + name
        + data
        + struct.pack(">I", zlib.crc32(name + data))
    )


def fixture() -> bytes:
    red = b"\xff\x00\x00" * 40
    blue = b"\x00\x00\xff" * 40
    rows = ((b"\0" + (red + blue) * 4) * 40 + (b"\0" + (blue + red) * 4) * 40) * 3
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 320, 240, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


class Presentation(unittest.TestCase):
    def test_receipts(self) -> None:
        png = fixture()
        challenge = b"\x55\xaa" * 3
        lines = [
            b"FRICO_KERNEL=7.2.0-pico4",
            b"FRICO_NO_NETWORK_OR_GPU=yes",
            b"FRICO_UDMABUF_NODE=0:992:660",
            b"FRICO_IDENTITY=12345:992:0000000000000000",
            b"FRICO_UDMABUF_RW=yes",
            b"FRICO_STOCK_MEMBERS=yes",
            b"FRICO_DRIVER_WITHHELD=42",
            b"FRICO_PRESENTED_XID=123",
            b"FRICO_FEX_XCB_LAVAPIPE=live",
            b"FRICO_PRESENT_CLIENT_EXIT=0",
            f"FRICO_PNG_SIZE={len(png)}".encode(),
            f"FRICO_PNG_SHA256={sha256(png)}".encode(),
            b"FRICO_PNG_BEGIN",
            base64.encodebytes(png).rstrip(),
            b"FRICO_PNG_END",
            b"FRICO_GAMESCOPE_REAPED=yes",
            b"FRICO_GUEST_SUCCESS=yes",
            b"FRICO_INIT_RESULT=0",
            b"FRICO_SHUTDOWN=poweroff",
            b"[  2.0] reboot: Power down",
        ]
        log = b"\n".join(lines)
        self.assertEqual(present.evaluate(0, log, challenge)["png_sha256"], sha256(png))
        for line in lines:
            with self.subTest(line=line[:30]), self.assertRaises(SmokeError):
                present.evaluate(0, log.replace(line, b""), challenge)
        for old, new in (
            (b"XID=123", b"XID=0"),
            (b"WITHHELD=42", b"WITHHELD=0"),
            (sha256(png).encode(), b"0" * 64),
            (lines[6], lines[6] + b"\n" + lines[6]),
        ):
            with self.subTest(field=old), self.assertRaises(SmokeError):
                present.evaluate(0, log.replace(old, new), challenge)
        with self.assertRaises(SmokeError):
            present.evaluate(1, log, challenge)
        for bit in range(48):
            wrong = (int.from_bytes(challenge, "little") ^ (1 << bit)).to_bytes(
                6, "little"
            )
            with (
                self.subTest(bit=bit),
                self.assertRaisesRegex(SmokeError, "challenge_mismatch"),
            ):
                present.evaluate(0, log, wrong)

    def test_invalid_frame(self) -> None:
        for png in (b"", fixture()[:-1], fixture() + b"x", bytes(524289)):
            with self.assertRaises(SmokeError):
                present.frame(png, bytes(6))
