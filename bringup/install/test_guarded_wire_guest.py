# SPDX-License-Identifier: MIT
"""Small generated guard and wire controls; no supplied media."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from full_wire_guest import MIB, Waits, placement
from full_wire_guest import SIZE as FULL
from guarded_wire_guest import (
    CAPACITY,
    START,
    capture,
    exercise,
    final_chunk,
    surroundings,
)
import installer
from installer import BLOCK, HEADER, sha
from state_spec import GUARD, StateSpec
from test_prefix import SIZE, pair, wrap_fixture


class Capacity(unittest.TestCase):
    def test_full_geometry(self) -> None:
        self.assertEqual(CAPACITY[SIZE], SIZE + MIB)
        self.assertEqual(CAPACITY[16 << 30], (16 << 30) + MIB)
        self.assertEqual(CAPACITY[FULL], 113_885_650_944)
        self.assertEqual(CAPACITY[FULL] - FULL, 69_017_600)
        recovery = START + 113_885_650_944

        def sparse_fill(disk: Path, length: int) -> None:
            # Leave the entire state extent sparse. Populate only the capture
            # and the complete real tail, including its partial final MiB.
            self.assertEqual(length, recovery + 6 * MIB - MIB)
            with disk.open("r+b") as f:
                f.seek(MIB)
                for _ in range(96):
                    f.write(b"B" * MIB)
                f.seek(START + FULL)
                while f.tell() < recovery:
                    f.write(b"T" * min(MIB, recovery - f.tell()))

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            disk = work / "disk.raw"
            with patch("guarded_wire_guest.prefill", sparse_fill):
                capture(work, FULL)
            parts = json.loads(subprocess.check_output(["sfdisk", "--json", disk]))[
                "partitiontable"
            ]["partitions"]
            expected = [
                ("boot", MIB, 96 * MIB),
                ("userdata", START, 113_885_650_944),
                ("recovery", recovery, 2 * MIB),
                ("dtbo", recovery + 2 * MIB, 2 * MIB),
                ("vbmeta", recovery + 4 * MIB, 2 * MIB),
            ]
            self.assertEqual(
                [(p["name"], p["start"] * 512, p["size"] * 512) for p in parts],
                expected,
            )
            self.assertEqual(
                (work / "images/geometry.txt").read_text(),
                "".join(
                    f"sda {i} {start // 512} {length // 512} {role}\n"
                    for i, (role, start, length) in enumerate(expected, 1)
                ),
            )
            baseline = surroundings(disk, FULL)
            with disk.open("r+b", buffering=0) as f:
                for offset in (
                    recovery - 1,
                    recovery,
                    recovery + 2 * MIB,
                    recovery + 4 * MIB,
                ):
                    f.seek(offset)
                    byte = f.read(1)
                    f.seek(offset)
                    f.write(b"X")
                    self.assertNotEqual(surroundings(disk, FULL), baseline)
                    f.seek(offset)
                    f.write(byte)
                f.seek(recovery - 1)
                f.write(b"\0")
                with self.assertRaisesRegex(RuntimeError, "userdata tail"):
                    surroundings(disk, FULL)

    def test_guard_chunk(self) -> None:
        self.assertEqual(FULL, 113_816_633_344)
        self.assertEqual(FULL - len(GUARD), 113_816_629_248)
        self.assertEqual(FULL // BLOCK - 1, 27_135)
        spec = StateSpec("a" * 32, "b" * 64, FULL).encode()
        table = bytearray(32 * (FULL // BLOCK))
        # Model #719's last data index (26,624) before adding the guard.
        for index in range(0, FULL // BLOCK, 512):
            table[index * 32 : (index + 1) * 32] = sha(b"data")
        table[-32:] = bytes.fromhex(
            "959b58d2c7dc8cdcffc5e812231e4b17ff32fd6d2244cf3b44f687d7efd81629"
        )
        header = HEADER.pack(b"FRICOI02", 0, FULL, bytes(32), bytes.fromhex("a" * 32))
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "sparse-block"
            with image.open("xb") as f:
                f.seek(FULL - len(GUARD))
                f.write(GUARD)
            raw = header + table + spec
            self.assertEqual(placement(raw), (54, 511, 52, 0))
            self.assertEqual(final_chunk(image, raw), 510)
            for bad in (bytes(32), sha(b"wrong")):
                with self.assertRaisesRegex(RuntimeError, "wrong final chunk"):
                    final_chunk(image, header + table[:-32] + bad + spec)
            with image.open("r+b") as f:
                f.seek(FULL - 1)
                f.write(b"X")
            with self.assertRaisesRegex(RuntimeError, "final guard"):
                final_chunk(image, raw)

    def test_last_writable_wait(self) -> None:
        waits = Waits()
        block = bytes(BLOCK)
        with (
            patch.object(installer, "select", waits),
            patch(
                "full_wire_guest.select.select", return_value=([], [3], [])
            ) as select,
            patch("installer.os.write", side_effect=lambda fd, data: len(data)),
            patch(
                "full_wire_guest.time.monotonic",
                side_effect=[
                    value
                    for i in range(33)
                    for value in (i * 200, i * 200 + {0: 12, 17: 175, 32: 1}.get(i, 0))
                ],
            ),
        ):
            waits.send(3, block)
            waits.send(3, block)
            waits.send(3, b".")
        self.assertEqual(waits.longest, 175)
        self.assertEqual(waits.last_block, 175)
        self.assertTrue(all(c.args[-1] == 180 for c in select.call_args_list))


@unittest.skipUnless(
    "WIRE_KERNEL" in os.environ and "WIRE_INIT" in os.environ,
    "needs reflink scratch, Debian guest kernel and ARM64 wire fixture",
)
class GuardedWire(unittest.TestCase):
    def test_tail_and_companions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            capture(work, SIZE)
            disk = work / "disk.raw"
            baseline = surroundings(disk, SIZE)
            with disk.open("r+b") as f:
                for pos in (
                    512,
                    START + SIZE,
                    START + SIZE + (1 << 20),
                    disk.stat().st_size - 1,
                ):
                    f.seek(pos)
                    byte = f.read(1)
                    f.seek(pos)
                    f.write(b"X" if byte != b"X" else b"Y")
                    f.flush()
                    self.assertNotEqual(surroundings(disk, SIZE), baseline)
                    f.seek(pos)
                    f.write(byte)
                    f.flush()
                    self.assertEqual(surroundings(disk, SIZE), baseline)

    def test_three_boots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            media = work / "media"
            media.mkdir()
            pair(media, True)
            path = media / "state.spec"
            identity, measurement = path.read_text().splitlines()[:2]
            spec = StateSpec(identity, measurement, SIZE).encode()
            path.write_bytes(spec)
            wrap_fixture(media, spec)
            exercise(
                work,
                Path(os.environ["WIRE_KERNEL"]),
                Path(os.environ["WIRE_INIT"]),
                media,
                media / "seed/frame.btrfs",
                sha(spec).hex(),
            )
