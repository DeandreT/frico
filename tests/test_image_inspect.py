# SPDX-License-Identifier: MIT
"""Unit tests for offline GPT, ARM64 Linux Image, FDT/DTB, and Android boot.img inspection."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest
import uuid
import zlib

from frico.image_inspect import ImageInspectionError, inspect_local_artifact


def _build_gpt_image(
    lba_size: int = 512,
    *,
    root_type_guid: str = "b921b045-1df0-41c3-af44-4c6f280d3fae",
    root_name: str = "steamos-root",
    corrupt_header_crc: bool = False,
    corrupt_array_crc: bool = False,
) -> bytes:
    total_lbas = 64
    buf = bytearray(total_lbas * lba_size)

    num_entries = 128
    entry_size = 128
    entries = bytearray(num_entries * entry_size)

    def write_entry(
        idx: int, type_guid: str, first_lba: int, last_lba: int, name: str
    ) -> None:
        off = idx * entry_size
        entries[off : off + 16] = uuid.UUID(type_guid).bytes_le
        entries[off + 16 : off + 32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQQ", entries, off + 32, first_lba, last_lba, 0)
        encoded = name.encode("utf-16-le")[:72]
        entries[off + 56 : off + 56 + len(encoded)] = encoded

    write_entry(0, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", 34, 40, "esp")
    write_entry(1, root_type_guid, 41, 60, root_name)

    array_lba = 2
    array_offset = array_lba * lba_size
    buf[array_offset : array_offset + len(entries)] = entries

    array_crc = zlib.crc32(entries) & 0xFFFFFFFF
    if corrupt_array_crc:
        array_crc ^= 0xDEADBEEF

    disk_guid = uuid.uuid4().bytes_le
    hdr = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        1,
        total_lbas - 1,
        34,
        total_lbas - 2,
        disk_guid,
        array_lba,
        num_entries,
        entry_size,
        array_crc,
    )
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    if corrupt_header_crc:
        hdr_crc ^= 0x12345678
    struct.pack_into("<I", hdr, 16, hdr_crc)

    buf[lba_size : lba_size + 92] = hdr
    return bytes(buf)


def _build_fdt_blob(model: str, compatibles: list[str]) -> bytes:
    strings = b"model\x00compatible\x00"
    off_model_name = 0
    off_compat_name = len(b"model\x00")

    def pad4(b: bytes) -> bytes:
        rem = len(b) % 4
        return b if rem == 0 else b + b"\x00" * (4 - rem)

    model_val = model.encode("utf-8") + b"\x00"
    compat_val = b"\x00".join(c.encode("utf-8") for c in compatibles) + b"\x00"

    struct_block = bytearray()
    struct_block += struct.pack(">I", 1) + pad4(b"\x00")  # BEGIN_NODE ""
    struct_block += struct.pack(">III", 3, len(model_val), off_model_name) + pad4(
        model_val
    )
    struct_block += struct.pack(">III", 3, len(compat_val), off_compat_name) + pad4(
        compat_val
    )
    struct_block += struct.pack(">I", 2)  # END_NODE
    struct_block += struct.pack(">I", 9)  # END

    header_size = 40
    rsvmap = b"\x00" * 16
    off_rsv = header_size
    off_struct = off_rsv + len(rsvmap)
    off_strings = off_struct + len(struct_block)
    totalsize = off_strings + len(strings)

    header = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        totalsize,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        len(strings),
        len(struct_block),
    )
    return header + rsvmap + bytes(struct_block) + strings


class ImageInspectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="frico-img-test-")
        self.root = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _warnings(self, inspection: dict[str, object]) -> list[str]:
        warnings = inspection["warnings"]
        if not isinstance(warnings, list):
            self.fail(f"expected warning list, got {type(warnings).__name__}")
        result: list[str] = []
        for item in warnings:
            if not isinstance(item, str):
                self.fail(f"expected warning string, got {type(item).__name__}")
            result.append(item)
        return result

    def test_valid_arm64_gpt_512_and_4096_lba(self) -> None:
        for lba_size in (512, 4096):
            with self.subTest(lba_size=lba_size):
                p = self.root / f"frame-gpt-{lba_size}.img"
                p.write_bytes(_build_gpt_image(lba_size=lba_size))
                res = inspect_local_artifact(p)
                insp = res["inspection"]
                self.assertEqual(insp["format"], "gpt_disk_image")
                self.assertEqual(insp["lba_size"], lba_size)
                self.assertTrue(insp["header_crc32_valid"])
                self.assertTrue(insp["partition_array_crc32_valid"])
                self.assertEqual(insp["partition_count"], 2)
                self.assertTrue(insp["has_arm64_root_guid"])
                self.assertFalse(insp["has_x86_64_root_guid"])
                self.assertEqual(insp["warnings"], [])
                self.assertTrue(res["hash"]["computed"])
                sha256 = res["hash"]["sha256"]
                if not isinstance(sha256, str):
                    self.fail(f"expected sha256 string, got {sha256!r}")
                self.assertEqual(len(sha256), 64)

    def test_gpt_detects_x86_64_mismatch_and_crc_corruption(self) -> None:
        deck_like = self.root / "x86-image.img"
        deck_like.write_bytes(
            _build_gpt_image(
                root_type_guid="4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
                root_name="rootfs-A",
                corrupt_header_crc=True,
                corrupt_array_crc=True,
            )
        )
        res = inspect_local_artifact(deck_like)
        insp = res["inspection"]
        self.assertFalse(insp["header_crc32_valid"])
        self.assertFalse(insp["partition_array_crc32_valid"])
        self.assertTrue(insp["has_x86_64_root_guid"])
        warnings = self._warnings(insp)
        self.assertGreaterEqual(len(warnings), 3)
        self.assertTrue(any("x86-64" in w for w in warnings))

    def test_arm64_linux_kernel_image_le_and_be(self) -> None:
        # Realistic LE ARM64 Image: in-memory image_size (e.g. 16 MiB including .bss)
        # exceeds on-disk length (4096 B) and must NOT trigger a false truncation warning.
        le_img = bytearray(4096)
        struct.pack_into(
            "<QQQ", le_img, 0x08, 0x0, 16 * 1024 * 1024, (1 << 1)
        )  # LE + 4K pages
        le_img[0x38:0x3C] = b"ARM\x64"
        p_le = self.root / "Image"
        p_le.write_bytes(le_img)
        res = inspect_local_artifact(p_le)
        insp = res["inspection"]
        self.assertEqual(insp["format"], "linux_arm64_image")
        self.assertEqual(insp["endianness"], "little")
        self.assertEqual(insp["page_size_hint"], "4K")
        self.assertEqual(insp["declared_image_size"], 16 * 1024 * 1024)
        self.assertEqual(insp["image_size_semantics"], "effective_memory_footprint")
        self.assertTrue(insp["compatible_with_arm64_le"])
        self.assertEqual(insp["warnings"], [])

        # Big-endian flags trigger endianness warning only (not a false image_size truncation warning).
        be_img = bytearray(128)
        struct.pack_into("<QQQ", be_img, 0x08, 0x0, 4096, 1)  # Big endian
        be_img[0x38:0x3C] = b"ARM\x64"
        p_be = self.root / "Image.be"
        p_be.write_bytes(be_img)
        res_be = inspect_local_artifact(p_be)
        self.assertFalse(res_be["inspection"]["compatible_with_arm64_le"])
        be_warnings = self._warnings(res_be["inspection"])
        self.assertEqual(len(be_warnings), 1)
        self.assertIn("big-endian", be_warnings[0])

        # Non-zero reserved flag bits (bits 4-63) should warn.
        resv_img = bytearray(128)
        struct.pack_into("<QQQ", resv_img, 0x08, 0x0, 8192, (1 << 1) | (1 << 5))
        resv_img[0x38:0x3C] = b"ARM\x64"
        p_resv = self.root / "Image.resv"
        p_resv.write_bytes(resv_img)
        res_resv = inspect_local_artifact(p_resv)
        self.assertTrue(
            any("reserved" in w for w in self._warnings(res_resv["inspection"]))
        )

    def test_fdt_dtb_and_android_boot_v0_to_v2_parsing_alignment_and_truncation(
        self,
    ) -> None:
        dtb = self.root / "pico4-test.dtb"
        dtb.write_bytes(
            _build_fdt_blob(
                "PICO 4 Fixture", ["pico,phoenix", "qcom,sxr2130p", "qcom,sm8250"]
            )
        )
        res_dtb = inspect_local_artifact(dtb)
        insp_dtb = res_dtb["inspection"]
        self.assertEqual(insp_dtb["format"], "flattened_device_tree")
        self.assertEqual(insp_dtb["root_model"], "PICO 4 Fixture")
        self.assertEqual(
            insp_dtb["root_compatible"],
            ["pico,phoenix", "qcom,sxr2130p", "qcom,sm8250"],
        )
        self.assertEqual(insp_dtb["warnings"], [])

        # Realistic page-aligned Android boot v2 (4096B hdr + 4096B kernel + 4096B ramdisk + 4096B dtb = 16384B).
        boot_v2 = bytearray(16384)
        boot_v2[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v2, 8, 1024)  # kernel_size
        struct.pack_into("<I", boot_v2, 16, 512)  # ramdisk_size (offset 16 for v0-v2)
        struct.pack_into("<I", boot_v2, 36, 4096)  # page_size
        struct.pack_into("<I", boot_v2, 40, 2)  # header_version=2
        struct.pack_into("<I", boot_v2, 1644, 1660)  # header_size
        struct.pack_into("<I", boot_v2, 1648, 256)  # dtb_size
        p_boot_v2 = self.root / "boot-v2.img"
        p_boot_v2.write_bytes(boot_v2)
        res_v2 = inspect_local_artifact(p_boot_v2)
        insp_v2 = res_v2["inspection"]
        self.assertEqual(insp_v2["format"], "android_boot_image")
        self.assertEqual(insp_v2["header_version"], 2)
        self.assertEqual(insp_v2["kernel_size"], 1024)
        self.assertEqual(insp_v2["ramdisk_size"], 512)
        self.assertEqual(insp_v2["dtb_size"], 256)
        self.assertEqual(insp_v2["page_size"], 4096)
        self.assertEqual(insp_v2["expected_aligned_size"], 16384)
        self.assertEqual(insp_v2["warnings"], [])

        # Truncated v2: header page only (4096B) despite non-zero kernel/ramdisk/dtb -> truncation warning.
        p_boot_v2_trunc = self.root / "boot-v2-trunc.img"
        p_boot_v2_trunc.write_bytes(boot_v2[:4096])
        res_v2_trunc = inspect_local_artifact(p_boot_v2_trunc)
        self.assertTrue(
            any("truncated" in w for w in self._warnings(res_v2_trunc["inspection"]))
        )

        # Unpadded trailing DTB on v2 (4096+4096+4096+256 = 12544B < 16384B) -> alignment warning.
        p_boot_v2_unaligned = self.root / "boot-v2-unaligned.img"
        p_boot_v2_unaligned.write_bytes(boot_v2[:12544])
        res_v2_unaligned = inspect_local_artifact(p_boot_v2_unaligned)
        self.assertTrue(
            any(
                "alignment" in w for w in self._warnings(res_v2_unaligned["inspection"])
            )
        )

        # Realistic v0 with 2048-byte pages (hdr 2048 + kernel 4096 (2 pages for 2500B) + ramdisk 2048 = 8192B).
        boot_v0 = bytearray(8192)
        boot_v0[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v0, 8, 2500)  # kernel_size
        struct.pack_into("<I", boot_v0, 16, 1000)  # ramdisk_size
        struct.pack_into("<I", boot_v0, 36, 2048)  # page_size
        struct.pack_into("<I", boot_v0, 40, 0)  # header_version=0
        p_boot_v0 = self.root / "boot-v0.img"
        p_boot_v0.write_bytes(boot_v0)
        res_v0 = inspect_local_artifact(p_boot_v0)
        self.assertEqual(res_v0["inspection"]["expected_aligned_size"], 8192)
        self.assertEqual(res_v0["inspection"]["warnings"], [])

    def test_android_boot_v3_and_v4_ramdisk_offset_alignment_and_truncation(
        self,
    ) -> None:
        # Defect (4): v3 ramdisk_size is at byte 12 (byte 16 is os_version).
        # 4096B header + 8192B kernel (5000B padded to 2 pages) + 4096B ramdisk (2048B) = 16384B.
        boot_v3 = bytearray(16384)
        boot_v3[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v3, 8, 5000)  # kernel_size
        struct.pack_into("<I", boot_v3, 12, 2048)  # ramdisk_size at byte 12
        struct.pack_into(
            "<I", boot_v3, 16, 0x1800018A
        )  # os_version at byte 16 (must NOT be read as ramdisk)
        struct.pack_into("<I", boot_v3, 20, 1580)  # header_size
        struct.pack_into("<I", boot_v3, 40, 3)  # header_version=3
        p_v3 = self.root / "boot-v3.img"
        p_v3.write_bytes(boot_v3)
        res_v3 = inspect_local_artifact(p_v3)
        insp_v3 = res_v3["inspection"]
        self.assertEqual(insp_v3["format"], "android_boot_image")
        self.assertEqual(insp_v3["header_version"], 3)
        self.assertEqual(insp_v3["kernel_size"], 5000)
        self.assertEqual(insp_v3["ramdisk_size"], 2048)
        self.assertEqual(insp_v3["page_size"], 4096)
        self.assertEqual(insp_v3["expected_aligned_size"], 16384)
        self.assertEqual(insp_v3["warnings"], [])

        # v3 unpadded trailing ramdisk (4096 + 8192 + 2048 = 14336B < 16384B) -> alignment warning.
        p_v3_unpadded = self.root / "boot-v3-unpadded.img"
        p_v3_unpadded.write_bytes(boot_v3[:14336])
        res_v3_unpadded = inspect_local_artifact(p_v3_unpadded)
        self.assertTrue(
            any("alignment" in w for w in self._warnings(res_v3_unpadded["inspection"]))
        )

        # v3 truncated ramdisk (14335B) -> truncation warning.
        p_v3_trunc = self.root / "boot-v3-trunc.img"
        p_v3_trunc.write_bytes(boot_v3[:14335])
        res_v3_trunc = inspect_local_artifact(p_v3_trunc)
        self.assertTrue(
            any("truncated" in w for w in self._warnings(res_v3_trunc["inspection"]))
        )

        # v4 adds signature_size at byte 1580 (4096 hdr + 4096 kernel + 4096 ramdisk + 4096 sig = 16384B).
        boot_v4 = bytearray(16384)
        boot_v4[:8] = b"ANDROID!"
        struct.pack_into("<I", boot_v4, 8, 4096)  # kernel_size
        struct.pack_into("<I", boot_v4, 12, 2048)  # ramdisk_size at byte 12
        struct.pack_into("<I", boot_v4, 16, 0)  # os_version=0 (GKI v4)
        struct.pack_into("<I", boot_v4, 20, 1584)  # header_size
        struct.pack_into("<I", boot_v4, 40, 4)  # header_version=4
        struct.pack_into("<I", boot_v4, 1580, 1024)  # signature_size
        p_v4 = self.root / "boot-v4.img"
        p_v4.write_bytes(boot_v4)
        res_v4 = inspect_local_artifact(p_v4)
        insp_v4 = res_v4["inspection"]
        self.assertEqual(insp_v4["header_version"], 4)
        self.assertEqual(insp_v4["ramdisk_size"], 2048)
        self.assertEqual(insp_v4["signature_size"], 1024)
        self.assertEqual(insp_v4["expected_aligned_size"], 16384)
        self.assertEqual(insp_v4["warnings"], [])

        # v4 with missing boot_signature (12288B) -> truncation warning.
        p_v4_trunc = self.root / "boot-v4-trunc.img"
        p_v4_trunc.write_bytes(boot_v4[:12288])
        res_v4_trunc = inspect_local_artifact(p_v4_trunc)
        self.assertTrue(
            any("truncated" in w for w in self._warnings(res_v4_trunc["inspection"]))
        )

        # v4 with unpadded signature (13312B) -> alignment warning.
        p_v4_unpadded = self.root / "boot-v4-unpadded.img"
        p_v4_unpadded.write_bytes(boot_v4[:13312])
        res_v4_unpadded = inspect_local_artifact(p_v4_unpadded)
        self.assertTrue(
            any("alignment" in w for w in self._warnings(res_v4_unpadded["inspection"]))
        )

        # Truncated header (< 44 bytes) must warn cleanly without crashing.
        p_short = self.root / "boot-short.img"
        p_short.write_bytes(b"ANDROID!" + b"\x00" * 16)
        res_short = inspect_local_artifact(p_short)
        self.assertEqual(res_short["inspection"]["format"], "android_boot_image")
        self.assertTrue(
            any("truncated" in w for w in self._warnings(res_short["inspection"]))
        )

    def test_unsafe_and_invalid_paths_rejected(self) -> None:
        with self.assertRaises(ImageInspectionError):
            inspect_local_artifact(self.root / "does-not-exist.img")

        empty = self.root / "empty.img"
        empty.write_bytes(b"")
        with self.assertRaises(ImageInspectionError):
            inspect_local_artifact(empty)

        with self.assertRaises(ImageInspectionError):
            inspect_local_artifact(self.root)  # directory

        if Path("/dev/null").exists():
            with self.assertRaises(ImageInspectionError):
                inspect_local_artifact("/dev/null")  # non-regular char device


if __name__ == "__main__":
    unittest.main()
