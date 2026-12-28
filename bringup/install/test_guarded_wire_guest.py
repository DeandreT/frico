# SPDX-License-Identifier: MIT
"""Small generated guard and wire controls; no supplied media."""

import os
from pathlib import Path
import tempfile
import unittest

from guarded_wire_guest import START, capture, exercise, surroundings
from installer import sha
from state_spec import StateSpec
from test_prefix import SIZE, pair, wrap_fixture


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
