# SPDX-License-Identifier: MIT
"""Offline synthetic Android v2 layout and recovery projection controls."""

import gzip
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from recovery_fit import PAGE, compare


def sample(*, recovery: bool, compressed: bool = False, extra: int = 0) -> bytes:
    kernel = bytearray(PAGE + 1)
    struct.pack_into("<QQ", kernel, 8, 0, 0x600000)
    kernel[56:60] = b"ARMd"
    image = gzip.compress(kernel, mtime=0) if compressed else bytes(kernel)
    dtb = b"\xd0\r\xfe\xed" + bytes(36)
    overlay = b""
    if recovery:
        overlay = struct.pack(">8I", 0xD7B7AB1E, 104, 32, 32, 1, 32, PAGE, 0)
        overlay += struct.pack(">8I", 40, 64, 0, 0, 0, 0, 0, 0) + dtb
    ramdisk = b"\x1f\x8b" + bytes(extra)
    data = bytearray(PAGE)
    struct.pack_into(
        "<8s9I",
        data,
        0,
        b"ANDROID!",
        len(image),
        0x8000,
        len(ramdisk),
        0x1000000,
        0,
        0,
        0x100,
        PAGE,
        2,
    )
    legacy = hashlib.sha1(usedforsecurity=False)
    for part in (image, ramdisk, b"", overlay, dtb):
        if recovery and part == overlay:
            struct.pack_into("<IQ", data, 1632, len(part), len(data))
        legacy.update(part + struct.pack("<I", len(part)))
        data += part + bytes(-len(part) % PAGE)
    data[576:596] = legacy.digest()
    struct.pack_into("<IIQ", data, 1644, 1660, len(dtb), 0x1F00000)
    if recovery:
        end = len(data)
        data += b"AVB0" + bytes(4 * PAGE - 4)
        struct.pack_into(">4sIIQQQ", data, len(data) - 64, b"AVBf", 1, 0, end, end, 256)
    return bytes(data)


class RecoveryFitTests(unittest.TestCase):
    def test_recalculate_overlay_offset_and_keep_signed_boundary_separate(self) -> None:
        reference = sample(recovery=True)
        raw = compare(reference, sample(recovery=False))
        packed = compare(reference, sample(recovery=False, compressed=True))
        self.assertEqual(raw["decoded_image_sha256"], packed["decoded_image_sha256"])
        self.assertEqual(
            packed["projected_offsets"],
            {
                "kernel": PAGE,
                "ramdisk": 2 * PAGE,
                "recovery_dtbo": 3 * PAGE,
                "dtb": 4 * PAGE,
                "end": 5 * PAGE,
            },
        )
        larger = compare(reference, sample(recovery=False, extra=PAGE))
        self.assertEqual(larger["bytes_before_original_vbmeta"], -PAGE)
        self.assertEqual(larger["bytes_after_reserving_metadata_pages"], PAGE)
        self.assertIs(larger["signature_verified"], False)

    def test_reject_wrong_roles_and_corrupt_offsets(self) -> None:
        stock, candidate = sample(recovery=True), sample(recovery=False)
        for a, b in ((stock, stock), (candidate, candidate), (stock, candidate + b"x")):
            with self.assertRaises(ValueError):
                compare(a, b)
        for index in (1636, -44, PAGE + 20):
            damaged = bytearray(stock)
            damaged[index] ^= 1
            with self.assertRaises(ValueError):
                compare(bytes(damaged), candidate)
