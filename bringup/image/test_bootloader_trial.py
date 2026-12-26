# SPDX-License-Identifier: MIT
"""Isolation and Android v2 checks for the opt-in trial only."""

import gzip
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_fixture import _elf
import bootloader_trial as trial
from recovery_fit import parse


class TrialTests(unittest.TestCase):
    def test_physical_marker_and_static_loads(self) -> None:
        binary = _elf(trial.MARKER)
        trial.check_init(binary, trial.digest(binary))
        with self.assertRaisesRegex(ValueError, "digest"):
            trial.check_init(binary, "0" * 64)
        for data in (
            _elf(),
            _elf(b"FRICO_ARM64_ACM_BOOTLOADER_V1"),
            binary + b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1",
            binary + b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1",
            _elf(b"") + trial.MARKER,
            _elf(trial.MARKER, extra_segment=3),
            _elf(trial.MARKER, machine=62),
            binary[:-1],
        ):
            with self.assertRaises(ValueError):
                trial.check_init(data, trial.digest(data))

    @unittest.skipUnless(
        shutil.which("mkbootimg") and shutil.which("unpack_bootimg"),
        "AOSP tools required",
    )
    def test_aosp_roundtrip_and_existing_output(self) -> None:
        init = _elf(trial.MARKER)
        archive = trial.ramdisk(init)
        image = bytes(4097)
        dtb = b"\xd0\r\xfe\xed" + bytes(36)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trial.img"
            pin = trial.publish(path, image, archive, dtb)
            raw = path.read_bytes()
            self.assertEqual(trial.digest(raw), pin)
            self.assertEqual(raw[64:576].rstrip(b"\0"), b"rdinit=/init debugfs=off")
            self.assertEqual(struct.unpack_from("<IQ", raw, 1632), (0, 0))
            body = parse(raw, recovery=False)
            self.assertEqual((body.kernel, body.dtb), (image, dtb))
            self.assertEqual(gzip.decompress(body.ramdisk).count(init), 1)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                trial.publish(path, image + b"x", archive, dtb)
            self.assertEqual(path.read_bytes(), raw)
