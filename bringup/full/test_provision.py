# SPDX-License-Identifier: MIT
"""Offline capacity and interruption checks for the Phoenix media workflow."""

from pathlib import Path
import tempfile
import unittest

from parts import split, transfer
from provision import GIB, MIB, inspect, layout


class ProvisionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.geometry = self.work / "geometry.txt"
        self.rows = "sda 3 2048 131072 boot\nsdb 1 2048 16777217 userdata\n"
        self.geometry.write_text(self.rows)

    def test_luns_and_scope(self) -> None:
        plan = layout(self.geometry, None)
        self.assertEqual(plan.boot_bytes, 64 * MIB)
        self.assertEqual(plan.state_bytes, 8 * GIB + 512)
        self.assertIn("ERASES", plan.effect)
        self.geometry.write_text("sdab 4 2048 131072 boot\nsda 1 2048 67108864 other\n")
        with self.assertRaisesRegex(ValueError, "userdata"):
            layout(self.geometry, None)
        self.assertEqual(layout(self.geometry, 9 * GIB).state_bytes, 9 * GIB)

    def test_invalid_inventory(self) -> None:
        for extra in (
            "sda 5 2049 1 other",
            "sda 3 200000 1 other",
            "sdc 4 10 0 boot",
            "sdc 4 1 20 userdata",
            "sdc 1 1 10 boot",
            "sdc 4 -1 20 userdata",
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.geometry.write_text(self.rows + extra)
                layout(self.geometry, None)

    def test_reject_oversized_artifacts_before_inspection(self) -> None:
        for file in ("state.ext4", "boot.img"):
            for name in ("state.ext4", "boot.img"):
                (self.work / name).write_bytes(b"x")
            with (self.work / file).open("r+b") as out:
                out.truncate(9 * GIB)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                inspect(self.work, self.work, layout(self.geometry, None), 0)

    def test_missing_corrupt_and_retried_parts(self) -> None:
        source = self.work / "data"
        source.write_bytes(bytes(4096) + b"A" * 4096 + b"tail")
        pieces = self.work / "parts"
        pin = split(source, pieces, 4096)
        self.assertFalse((pieces / "000000000000.part").exists())
        target = self.work / "restored"
        last = pieces / "000000002000.part"
        last.unlink()
        with self.assertRaises(FileNotFoundError):
            transfer(pieces, pin, target)
        last.write_bytes(b"fail")
        with self.assertRaisesRegex(ValueError, "002000.part"):
            transfer(pieces, pin, target)
        self.assertFalse(target.exists())
        last.write_bytes(b"tail")
        with self.assertRaisesRegex(ValueError, "index"):
            transfer(pieces, "f" * 64, target)
        transfer(pieces, pin, target)
        self.assertEqual(target.read_bytes(), source.read_bytes())
        with self.assertRaises(FileExistsError):
            transfer(pieces, pin, target)
        with target.open("ab") as out:
            out.write(b"partition padding")
        transfer(pieces, pin, readback=target)
        with target.open("r+b") as out:
            out.write(b"X")
        with self.assertRaisesRegex(ValueError, "000000.part"):
            transfer(pieces, pin, readback=target)
