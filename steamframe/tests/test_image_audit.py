# SPDX-License-Identifier: MIT
"""Unit tests for bounded streaming GPT recovery image auditing."""

from __future__ import annotations

import bz2
from pathlib import Path
import tempfile
import unittest

from frico_steamframe.image_audit import (
    LINUX_FS_TYPE_GUID,
    ImageAuditError,
    audit_recovery_image,
)
from tests.fixtures import build_gpt_image_bytes, write_steamframe_gpt_fixture


class TestImageAudit(unittest.TestCase):
    def test_valid_steamframe_raw_and_bz2_streaming_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw_path = write_steamframe_gpt_fixture(
                Path(td) / "steamframe-repair.img", compress_bz2=False
            )
            bz2_path = write_steamframe_gpt_fixture(
                Path(td) / "steamframe-repair.img.bz2", compress_bz2=True
            )

            rep_raw = audit_recovery_image(raw_path)
            rep_bz2 = audit_recovery_image(bz2_path)

        for rep, is_bz2 in ((rep_raw, False), (rep_bz2, True)):
            self.assertEqual(rep.compressed_bz2, is_bz2)
            self.assertEqual(rep.sector_size, 512)
            self.assertTrue(rep.protective_mbr_valid)
            self.assertTrue(rep.gpt_header_crc32_valid)
            self.assertTrue(rep.gpt_entries_crc32_valid)
            self.assertEqual(rep.partition_count, 7)
            self.assertEqual(rep.layout_classification, "steamos_recovery_or_ab")
            self.assertFalse(rep.direct_flash_supported_on_pico4)
            self.assertFalse(rep.boot_ready)
            self.assertTrue(any("Qualcomm ABL" in g for g in rep.compatibility_gaps))

    def test_ufs_4096_sector_android_ab_layout_detected(self) -> None:
        parts = [
            ("boot_a", LINUX_FS_TYPE_GUID, 100, 1100),
            ("boot_b", LINUX_FS_TYPE_GUID, 1101, 2101),
            ("dtbo_a", LINUX_FS_TYPE_GUID, 2102, 2200),
            ("super", LINUX_FS_TYPE_GUID, 2201, 3000),
        ]
        raw = build_gpt_image_bytes(parts, sector_size=4096)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pico4-ufs-lun.img"
            p.write_bytes(raw)
            rep = audit_recovery_image(p)

        self.assertEqual(rep.sector_size, 4096)
        self.assertTrue(rep.gpt_header_crc32_valid)
        self.assertTrue(rep.gpt_entries_crc32_valid)
        self.assertEqual(rep.layout_classification, "android_ab_ufs")

    def test_corrupted_crc32_detected_and_reported(self) -> None:
        parts = [("rootfs-A", LINUX_FS_TYPE_GUID, 2048, 4000)]
        bad_hdr = build_gpt_image_bytes(parts, corrupt_header_crc=True)
        bad_ent = build_gpt_image_bytes(parts, corrupt_entries_crc=True)
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "bad_hdr.img"
            p2 = Path(td) / "bad_ent.img"
            p1.write_bytes(bad_hdr)
            p2.write_bytes(bad_ent)
            r1 = audit_recovery_image(p1)
            r2 = audit_recovery_image(p2)

        self.assertFalse(r1.gpt_header_crc32_valid)
        self.assertTrue(r1.gpt_entries_crc32_valid)
        self.assertTrue(
            any("GPT header CRC32 mismatch" in g for g in r1.compatibility_gaps)
        )

        self.assertTrue(r2.gpt_header_crc32_valid)
        self.assertFalse(r2.gpt_entries_crc32_valid)
        self.assertTrue(
            any(
                "GPT partition array CRC32 mismatch" in g for g in r2.compatibility_gaps
            )
        )

    def test_bounded_bz2_streaming_stops_at_cap_and_rejects_non_gpt(self) -> None:
        # 2 MiB of zeros compresses to ~100 bytes in bz2; enforce a small cap (64 KiB) to prove bounded read
        payload = bz2.compress(b"\x00" * (2 * 1024 * 1024), compresslevel=1)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "zeros.img.bz2"
            p.write_bytes(payload)
            with self.assertRaises(ImageAuditError) as ctx:
                audit_recovery_image(p, max_scan_bytes=65536)
            self.assertIn("No GPT 'EFI PART' header found", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
