# SPDX-License-Identifier: MIT
"""Unit tests for pure-stdlib ELF64/ELF32 binary ABI analyzer."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from frico_steamframe.elf_audit import (
    ELFParseError,
    EM_AARCH64,
    EM_X86_64,
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI,
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
    analyze_elf,
)
from tests.fixtures import build_elf64_bytes


class TestElfAudit(unittest.TestCase):
    def test_valid_aarch64_steamframe_binary_with_bti_pac_and_glibc(self) -> None:
        raw = build_elf64_bytes(
            machine=EM_AARCH64,
            little_endian=True,
            interp="/usr/lib/ld-linux-aarch64.so.1",
            needed_libs=["libc.so.6", "libvulkan.so.1", "libdrm.so.2"],
            glibc_versions=["GLIBC_ABI_DT_RELR", "GLIBC_2.17", "GLIBC_2.38", "GLIBC_2.44"],
            aarch64_feature_mask=GNU_PROPERTY_AARCH64_FEATURE_1_BTI | GNU_PROPERTY_AARCH64_FEATURE_1_PAC,
            load_align=0x10000,  # 64 KiB max-page-size alignment is valid on 4 KiB kernels
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "gamescope"
            p.write_bytes(raw)
            res = analyze_elf(p)

        self.assertEqual(res.elf_class, 64)
        self.assertEqual(res.endian, "little")
        self.assertEqual(res.machine_name, "aarch64")
        self.assertEqual(res.interp, "/usr/lib/ld-linux-aarch64.so.1")
        self.assertEqual(res.needed_libs, ["libc.so.6", "libdrm.so.2", "libvulkan.so.1"])
        self.assertEqual(res.max_glibc_version, "2.44")
        self.assertEqual(res.aarch64_features, ["BTI", "PAC"])
        self.assertTrue(res.page_4k_compatible)
        self.assertEqual(res.abi_verdict, "compatible")

    def test_x86_64_fex_shard_classified_distinctly(self) -> None:
        raw = build_elf64_bytes(
            machine=EM_X86_64,
            interp="/lib64/ld-linux-x86-64.so.2",
            needed_libs=["libc.so.6"],
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "libvulkan_freedreno_x86_64.so"
            p.write_bytes(raw)
            res = analyze_elf(p)

        self.assertEqual(res.machine_name, "x86_64")
        self.assertEqual(res.abi_verdict, "fex_x86_shard")

    def test_android_bionic_and_kgsl_flagged_as_warning(self) -> None:
        raw = build_elf64_bytes(
            machine=EM_AARCH64,
            interp="/system/bin/linker64",
            needed_libs=["libc.so", "libgsl.so"],
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "android_vr_app"
            p.write_bytes(raw)
            res = analyze_elf(p)

        self.assertEqual(res.abi_verdict, "warning")
        self.assertTrue(any("Lepton" in n for n in res.notes))
        self.assertTrue(any("KGSL" in n for n in res.notes))

    def test_big_endian_and_4k_misaligned_load_rejected_as_incompatible(self) -> None:
        be_raw = build_elf64_bytes(machine=EM_AARCH64, little_endian=False)
        misaligned_raw = build_elf64_bytes(
            machine=EM_AARCH64,
            little_endian=True,
            load_offset=0x1200,
            load_vaddr=0x1000,
            load_align=0x1000,
        )
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "be.elf"
            p2 = Path(td) / "misaligned.elf"
            p1.write_bytes(be_raw)
            p2.write_bytes(misaligned_raw)
            r1 = analyze_elf(p1)
            r2 = analyze_elf(p2)

        self.assertEqual(r1.abi_verdict, "incompatible")
        self.assertEqual(r2.abi_verdict, "incompatible")
        self.assertFalse(r2.page_4k_compatible)

    def test_truncated_and_non_elf_files_raise_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_short = Path(td) / "short"
            p_short.write_bytes(b"\x7fELF\x02\x01")
            p_txt = Path(td) / "readme.txt"
            p_txt.write_text("not an elf binary at all " * 10, encoding="utf-8")

            with self.assertRaises(ELFParseError):
                analyze_elf(p_short)
            with self.assertRaises(ELFParseError):
                analyze_elf(p_txt)


if __name__ == "__main__":
    unittest.main()
