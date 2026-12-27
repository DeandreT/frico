# SPDX-License-Identifier: MIT
"""Small regular-file controls for the installed handoff fixture."""

from pathlib import Path
import struct
import tempfile
import unittest

from installed_guest import USERDATA, prefill
from sparse_peer import MIB, sparse


class Capacity(unittest.TestCase):
    def test_profiles(self) -> None:
        self.assertEqual(set(USERDATA), {16 << 30, 106 << 30})
        self.assertEqual(USERDATA[16 << 30] - (16 << 30), MIB)
        self.assertEqual(USERDATA[106 << 30] - (106 << 30), 69_017_600)
        for length in USERDATA.values():
            self.assertEqual(length % 4096, 0)

    def test_partial_mebibyte_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lun"
            guard = b"X" * 4096
            length = MIB + 4096
            path.write_bytes(bytes(MIB + length) + guard)
            prefill(path, length)
            data = path.read_bytes()
            self.assertNotIn(0, data[MIB : MIB + length])
            self.assertEqual(data[MIB + length :], guard)

    def test_explicit_zero_across_four_gib(self) -> None:
        length = (4 << 30) + 2 * MIB
        start = length - 2 * MIB
        header = struct.pack(
            "<I4H4I", 0xED26FF3A, 1, 0, 28, 12, 4096, length // 4096, 2, 0
        )
        skip = struct.pack("<2H2I", 0xCAC3, 0, start // 4096, 12)
        fill = struct.pack("<2H3I", 0xCAC2, 0, 2 * MIB // 4096, 16, 0)
        with tempfile.TemporaryFile() as disk:
            disk.seek(MIB + start - 1)
            disk.write(b"A" + b"B" * (2 * MIB) + b"C")
            self.assertEqual(
                sparse(memoryview(header + skip + fill), disk, length, start), length
            )
            disk.seek(MIB + start - 1)
            self.assertEqual(disk.read(), b"A" + bytes(2 * MIB) + b"C")
            with self.assertRaises(ValueError):
                sparse(memoryview(header + skip + fill), disk, length, 0)
