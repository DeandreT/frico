# SPDX-License-Identifier: MIT
"""Kernel memfd seal checks with an invented, in-memory vendor image."""

import errno
import fcntl
import hashlib
import io
import os
import struct
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from containers import ImageReference, Refused
from test_stage import compressed
import vendor

_ADD_SEALS = 1033
_GET_SEALS = 1034
_REQUIRED = 0x000F


def _vendor_image() -> bytes:
    data = bytearray(vendor.BLOCK)
    # One block and the ext4 extent feature, sufficient for the bounded header probe.
    struct.pack_into("<I", data, 1024 + 4, 1)
    struct.pack_into("<I", data, 1024 + 24, 2)
    struct.pack_into("<H", data, 1024 + 56, 0xEF53)
    struct.pack_into("<I", data, 1024 + 96, 0x40)
    return bytes(data)


def _archive(data: bytes) -> ZipFile:
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as ota:
        ota.writestr("vendor.patch.dat", b"")
        ota.writestr("vendor.transfer.list", b"4\n1\n0\n0\nnew 2,0,1\n")
        ota.writestr(vendor.VENDOR_DATA, compressed(data))
    return ZipFile(buffer)


class VendorSealTests(unittest.TestCase):
    def test_kernel_blocks_write_grow_shrink_and_post_lock_sealing(self) -> None:
        data = _vendor_image()
        with _archive(data) as ota, vendor.vendor_fs(ota) as fs:
            fd = fs.fd
            mask = fcntl.fcntl(fd, _GET_SEALS)
            self.assertEqual(mask & _REQUIRED, _REQUIRED)
            with self.assertRaises(OSError) as write:
                os.pwrite(fd, b"x", 0)
            self.assertEqual(write.exception.errno, errno.EPERM)
            for size in (len(data) + 1, len(data) - 1):
                with self.assertRaises(OSError) as resize:
                    os.ftruncate(fd, size)
                self.assertEqual(resize.exception.errno, errno.EPERM)
            with self.assertRaises(OSError) as reseal:
                fcntl.fcntl(fd, _ADD_SEALS, _REQUIRED)
            self.assertEqual(reseal.exception.errno, errno.EPERM)
            self.assertEqual(fcntl.fcntl(fd, _GET_SEALS), mask)
            self.assertEqual(os.pread(fd, len(data), 0), data)

    def test_missing_seal_or_kernel_refusal_stops_before_vendor_reads(self) -> None:
        data = _vendor_image()
        expected = ImageReference(len(data), hashlib.sha256(data).hexdigest())
        refused = OSError(errno.EPERM, "synthetic seal error", "/synthetic/private-name")
        cases: list[tuple[tuple[int | OSError, ...], str]] = [
            ((refused,), "Could not apply or read back"),
            ((0, refused), "Could not apply or read back"),
        ]
        cases.extend(((0, _REQUIRED ^ bit), "missing required memfd seals") for bit in (1, 2, 4, 8))
        for results, message in cases:
            with (
                self.subTest(results=results),
                _archive(data) as ota,
                patch.object(fcntl, "fcntl", side_effect=results),
                patch.object(vendor.hashlib, "file_digest") as hash_image,
                patch.object(vendor, "_ext4_extent") as read_header,
                self.assertRaisesRegex(Refused, message) as failure,
                vendor.vendor_fs(ota, expected=expected),
            ):
                self.fail("Vendor filesystem was exposed without all seals")
            self.assertNotIn("private-name", str(failure.exception))
            hash_image.assert_not_called()
            read_header.assert_not_called()

    def test_unavailable_memfd_is_a_clean_refusal(self) -> None:
        error = OSError(errno.ENOSYS, "synthetic memfd error", "/synthetic/private-name")
        with (
            _archive(_vendor_image()) as ota,
            patch.object(vendor.os, "memfd_create", side_effect=error),
            self.assertRaisesRegex(Refused, "Could not create a sealable vendor image") as failure,
            vendor.vendor_fs(ota),
        ):
            self.fail("Vendor filesystem was exposed without a memfd")
        self.assertNotIn("private-name", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
