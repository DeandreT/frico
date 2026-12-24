# SPDX-License-Identifier: MIT
"""Offline image-format tests. All synthetic operand bytes are intentionally nonbootable."""

import gzip
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bootimg
from layout import MAX_EVIDENCE, compare_handoff, read_handoff
from paths import ImageError, read_file, write_fresh
from payload import (
    DEFAULT_ARGS,
    FIXTURE_MARKER,
    PRODUCTION_MARKER,
    boot_args,
    check_config,
    check_dtb,
    check_init,
    compress_ramdisk,
    digest,
    gunzip_one,
    kernel_header,
    ramdisk_bytes,
)

from vm.frico_vm.initramfs import CpioEntry, encode_cpio_newc

CONFIG = b"""CONFIG_ARM64=y
CONFIG_ARM64_4K_PAGES=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_BINFMT_ELF=y
CONFIG_DEBUG_FS=y
CONFIG_DEBUG_FS_ALLOW_NONE=y
# CONFIG_DEBUG_FS_ALLOW_ALL is not set
# CONFIG_BLOCK is not set
CONFIG_I2C_MUX_PCA954x=y
CONFIG_INITRAMFS_SOURCE=""
CONFIG_CMDLINE=""
"""


def synthetic_elf(marker=PRODUCTION_MARKER, machine=183, extra_segment=0):
    data = bytearray(256)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQI6H", data, 16, 2, machine, 1, 0x4000C0, 64, 0, 0,
                     64, 56, 1 + bool(extra_segment), 0, 0, 0)
    struct.pack_into("<II6Q", data, 64, 1, 5, 0, 0x400000, 0, len(data), len(data), 4096)
    if extra_segment:
        struct.pack_into("<I", data, 120, extra_segment)
    data[192:192 + len(marker)] = marker
    return bytes(data)


def synthetic_kernel(efi=False):
    data = bytearray(1024)
    struct.pack_into("<6Q2I", data, 8, 0x80000, 4 << 20, 10, 0, 0, 0,
                     0x644D5241, 64 if efi else 0)
    if efi:
        data[:2] = b"MZ"
        data[64:68] = b"PE\0\0"
        struct.pack_into("<HH", data, 68, 0xAA64, 1)
        struct.pack_into("<H", data, 84, 112)
        struct.pack_into("<H", data, 88, 0x20B)
        struct.pack_into("<I", data, 120, 4096)
        struct.pack_into("<I", data, 144, 8 << 20)
    return bytes(data)


def synthetic_dtb(
    *, board=b"pico,phoenix", status=b"disabled", args=None, reservations=(),
    ram=None, duplicate=False, reserve_regs=(), dynamic=False,
):
    # A small raw v17 FDT exercises the tree parser without dtc or a kernel tree.
    strings = bytearray()
    body = bytearray()

    def cells(*values):
        return struct.pack(">" + "I" * len(values), *values)

    def emit(value):
        body.extend(value.ljust(bootimg.aligned(len(value), 4), b"\0"))

    def begin(name):
        emit(cells(1) + name + b"\0")

    def prop(name, value):
        offset = len(strings)
        strings.extend(name + b"\0")
        emit(cells(3, len(value), offset) + value)

    begin(b"")
    prop(b"compatible", board + b"\0qcom,sm8250\0")
    if duplicate:
        prop(b"compatible", b"qcom,sm8250\0")
    prop(b"#address-cells", cells(2))
    prop(b"#size-cells", cells(2))
    if args is not None:
        begin(b"chosen")
        prop(b"bootargs", args + b"\0")
        emit(cells(2))
    if ram:
        begin(b"memory@2000000")
        prop(b"device_type", b"memory\0")
        prop(b"reg", b"".join(struct.pack(">QQ", *pair) for pair in ram))
        emit(cells(2))
    if reserve_regs or dynamic:
        begin(b"reserved-memory")
        prop(b"#address-cells", cells(2))
        prop(b"#size-cells", cells(2))
        prop(b"ranges", b"")
        if reserve_regs:
            begin(b"example@4000000")
            prop(b"reg", b"".join(struct.pack(">QQ", *pair) for pair in reserve_regs))
            emit(cells(2))
        if dynamic:
            begin(b"dynamic-heap")
            prop(b"size", cells(0, 0x200000))
            emit(cells(2))
        emit(cells(2))
    begin(b"soc@0")
    begin(b"ufshc@1d84000")
    prop(b"compatible", b"qcom,sm8250-ufshc\0jedec,ufs-2.0\0")
    prop(b"status", status + b"\0")
    emit(cells(2))
    begin(b"phy@1d87000")
    prop(b"compatible", b"qcom,sm8250-qmp-ufs-phy\0")
    prop(b"status", b"disabled\0")
    emit(cells(2, 2, 2, 9))
    reserve = b"".join(struct.pack(">QQ", *pair) for pair in (*reservations, (0, 0)))
    structure_offset = 40 + len(reserve)
    strings_offset = structure_offset + len(body)
    return cells(0xD00DFEED, strings_offset + len(strings), structure_offset, strings_offset,
                 40, 17, 16, 0, len(strings), len(body)) + reserve + body + strings


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.parts = {
            "Image": synthetic_kernel(),
            "Image.gz": gzip.compress(synthetic_kernel(), mtime=0),
            bootimg.DTB_NAME: synthetic_dtb(),
            "config": CONFIG,
        }
        self.init = synthetic_elf()
        self.sha = digest(self.init)
        self.layout = bootimg.read_layout(None, 0x80000)

    def payload(self, kernel_format="raw"):
        return bootimg.make_payloads(self.parts, self.init, self.sha, kernel_format)

    def test_exact_round_trip_both_kernel_formats(self):
        for mode in ("raw", "gzip"):
            with self.subTest(mode=mode):
                payload = self.payload(mode)
                image = bootimg.pack(payload, self.layout, DEFAULT_ARGS)
                self.assertEqual(image, bootimg.pack(self.payload(mode), self.layout, DEFAULT_ARGS))
                self.assertEqual(bootimg.HEADER.size, 1660)
                result = bootimg.verify(image, payload, self.layout, DEFAULT_ARGS, mode)
                self.assertEqual(result["Image"], self.parts["Image"])
                self.assertEqual(result[bootimg.DTB_NAME], self.parts[bootimg.DTB_NAME])
                self.assertEqual(result["initramfs.cpio.gz"], payload.ramdisk)
                self.assertEqual("Image.gz" in result, mode == "gzip")
                if mode == "gzip":
                    self.assertEqual(result["Image.gz"], self.parts["Image.gz"])

    def test_independent_cpio_field_readback(self):
        data = gzip.decompress(self.payload().ramdisk)
        pos = 0
        entries = []
        while pos < len(data):
            self.assertEqual(data[pos:pos + 6], b"070701")
            numbers = [int(data[pos + 6 + i * 8:pos + 14 + i * 8], 16) for i in range(13)]
            _, mode, uid, gid, links, time, size, major, minor, rmajor, rminor, name_len, check = numbers
            self.assertEqual((uid, gid, links, time, major, minor, check), (0, 0, 1, 0, 0, 0, 0))
            begin = pos + 110
            end = begin + name_len
            self.assertEqual(data[end - 1], 0)
            name = data[begin:end - 1]
            begin = bootimg.aligned(end, 4)
            end = begin + size
            entries.append((name, mode, rmajor, rminor, data[begin:end]))
            pos = bootimg.aligned(end, 4)
        self.assertEqual(entries, [
            (b"dev", 0o040755, 0, 0, b""),
            (b"dev/console", 0o020600, 5, 1, b""),
            (b"dev/null", 0o020666, 1, 3, b""),
            (b"proc", 0o040755, 0, 0, b""),
            (b"sys", 0o040755, 0, 0, b""),
            (b"init", 0o100755, 0, 0, self.init),
            (b"TRAILER!!!", 0, 0, 0, b""),
        ])

    def test_bad_boot_args(self):
        self.assertEqual(boot_args(DEFAULT_ARGS), b"rdinit=/init debugfs=off loglevel=7")
        self.assertEqual(boot_args("rdinit=/init debugfs=off"), b"rdinit=/init debugfs=off")
        for args in (
            "root=/dev/sda", "rdinit=/bin/sh", "init=/init", "bootconfig", "rw", "console=tty0",
            "androidboot.serialno=not-allowed", "loglevel=7 loglevel=0", "rdinit=/init\tloglevel=7",
            "rdinit=/init ", "loglevel=９", "x" * 512,
        ):
            with self.subTest(args=args), self.assertRaises(ImageError):
                boot_args(args)

    def test_pack_and_verify_require_unique_debugfs_off_and_rdinit(self):
        payload = self.payload()
        valid = bootimg.pack(payload, self.layout, DEFAULT_ARGS)
        for args in (
            "", "rdinit=/init loglevel=7", "debugfs=off loglevel=7",
            "rdinit=/init debugfs=on", 'rdinit=/init debugfs="off"',
            "rdinit=/init debugfs=off debugfs=on", "rdinit=/init debugfs=off debugfs=off",
            "rdinit=/init debugfs=off loglevel=9",
        ):
            with self.subTest(args=args):
                with self.assertRaises(ImageError):
                    bootimg.pack(payload, self.layout, args)
                with self.assertRaises(ImageError):
                    bootimg.verify(valid, payload, self.layout, args, "raw")
                malformed = valid[:64] + args.encode("ascii").ljust(512, b"\0") + valid[576:]
                with self.assertRaisesRegex(ImageError, "cmdline"):
                    bootimg.verify(malformed, payload, self.layout, DEFAULT_ARGS, "raw")

    def test_dtb_and_config_cannot_contribute_debugfs_settings(self):
        check_dtb(synthetic_dtb(args=b""))
        check_config(CONFIG)
        for args in (b"debugfs=on", b'debugfs="off"', b"debugfs=off", b"debugfs=off debugfs=off"):
            with self.subTest(args=args):
                with self.assertRaisesRegex(ImageError, "debugfs"):
                    check_config(CONFIG.replace(b'CONFIG_CMDLINE=""', b'CONFIG_CMDLINE="' + args + b'"'))
                with self.assertRaisesRegex(ImageError, "debugfs"):
                    check_dtb(synthetic_dtb(args=args))

    def test_config_requires_silent_debugfs_access_policy(self):
        for config in (
            CONFIG.replace(b"CONFIG_DEBUG_FS=y", b"CONFIG_DEBUG_FS=n"),
            CONFIG.replace(b"CONFIG_DEBUG_FS_ALLOW_NONE=y\n", b""),
            CONFIG.replace(b"# CONFIG_DEBUG_FS_ALLOW_ALL is not set", b"CONFIG_DEBUG_FS_ALLOW_ALL=y"),
            CONFIG + b"CONFIG_DEBUG_FS_DISALLOW_MOUNT=y\n",
            CONFIG + b"CONFIG_CMDLINE_FORCE=y\n",
            CONFIG + b"CONFIG_CMDLINE_EXTEND=y\n",
        ):
            with self.subTest(config=config), self.assertRaisesRegex(ImageError, "DEBUG_FS|CMDLINE"):
                check_config(config)

    def test_bad_or_alternate_init(self):
        for bad in (
            b"#!/bin/sh\n", synthetic_elf(machine=62), synthetic_elf(extra_segment=2),
            synthetic_elf(extra_segment=3), synthetic_elf(marker=FIXTURE_MARKER),
            synthetic_elf(marker=PRODUCTION_MARKER + FIXTURE_MARKER), synthetic_elf()[:125],
        ):
            with self.subTest(bad=bad[:7]), self.assertRaises(ImageError):
                check_init(bad, digest(bad))
        with self.assertRaisesRegex(ImageError, "SHA-256"):
            check_init(self.init, "0" * 64)

    def test_init_entry_needs_one_aligned_file_backed_instruction(self):
        elf = bytearray(self.init)
        struct.pack_into("<Q", elf, 24, 0x4000C1)
        with self.assertRaisesRegex(ImageError, "four-byte aligned"):
            check_init(elf, digest(elf))

        struct.pack_into("<Q", elf, 24, 0x4000FC)
        check_init(elf, digest(elf))  # The last four bytes are file-backed.
        struct.pack_into("<Q", elf, 96, len(elf) - 1)
        with self.assertRaisesRegex(ImageError, "four file-backed executable bytes"):
            check_init(elf, digest(elf))

    def test_config_and_storage_rejections(self):
        for config in (
            CONFIG.replace(b"# CONFIG_BLOCK is not set", b"CONFIG_BLOCK=y"),
            CONFIG.replace(b"# CONFIG_BLOCK is not set\n", b""),
            CONFIG + b"CONFIG_MTD=y\n", CONFIG + b"CONFIG_PHY_QCOM_QMP_UFS=y\n",
            CONFIG + b"CONFIG_MODULES=y\n", CONFIG + b"CONFIG_BLOCK=y\n",
            CONFIG + b"# CONFIG_I2C_MUX_PCA954x is not set\n",
            CONFIG.replace(b'CONFIG_INITRAMFS_SOURCE=""', b'CONFIG_INITRAMFS_SOURCE="/init"'),
            CONFIG.replace(b'CONFIG_CMDLINE=""', b'CONFIG_CMDLINE="root=/dev/sda"'),
            CONFIG + b'CONFIG_EXTRA_FIRMWARE="example"\n',
        ):
            with self.subTest(config=config.splitlines()[-1]), self.assertRaises(ImageError):
                check_config(config)

    def test_wrong_or_malformed_dtb(self):
        for dtb in (
            synthetic_dtb(board=b"qemu,virt"),
            synthetic_dtb(status=b"okay"),
            synthetic_dtb(args=b"root=/dev/sda"),
            synthetic_dtb(args=b"loglevel=7\0root=/dev/sda"),
            synthetic_dtb(duplicate=True),
            synthetic_dtb() * 2,
            synthetic_dtb()[:-8],
            synthetic_dtb(reservations=((1 << 48, 4096),)),
        ):
            with self.subTest(size=len(dtb)), self.assertRaises(ImageError):
                check_dtb(dtb)

    def test_kernel_and_efi_size_controls(self):
        efi = synthetic_kernel(efi=True)
        header = kernel_header(efi)
        self.assertEqual((header.image_size, header.efi_size, header.ram_size), (4 << 20, 8 << 20, 8 << 20))
        broken = bytearray(efi)
        struct.pack_into("<I", broken, 144, 0xFFFFFFFF)
        with self.assertRaisesRegex(ImageError, "SizeOfImage"):
            kernel_header(bytes(broken))
        struct.pack_into("<Q", broken, 16, 64)
        with self.assertRaisesRegex(ImageError, "effective size"):
            kernel_header(bytes(broken))
        broken = replace(self.layout, ramdisk_addr=self.layout.kernel_addr + (6 << 20))
        with self.assertRaisesRegex(ImageError, "overlaps"):
            self.check_layout(broken, header=header)

    def check_layout(self, layout=None, dtb=None, header=None, reference=False):
        payload = self.payload()
        return bootimg.check_layout(
            layout or self.layout, header or kernel_header(payload.image), len(payload.kernel),
            len(payload.ramdisk), check_dtb(dtb or payload.dtb), len(dtb or payload.dtb), reference,
        )

    def test_range_alignment_and_dtb_constraints(self):
        with self.assertRaisesRegex(ImageError, "2 MiB"):
            self.check_layout(replace(self.layout, kernel_addr=self.layout.kernel_addr + 4096))
        with self.assertRaisesRegex(ImageError, "outside"):
            self.check_layout(replace(self.layout, dtb_addr=self.layout.window_start + self.layout.window_size))
        with self.assertRaisesRegex(ImageError, "tags"):
            self.check_layout(replace(self.layout, tags_addr=self.layout.dtb_addr))
        with self.assertRaisesRegex(ImageError, "DTB memory"):
            self.check_layout(dtb=synthetic_dtb(ram=((0x40000000, 0x40000000),)), reference=True)
        dtb = synthetic_dtb(reserve_regs=((0x4000000, 0x1000), (self.layout.kernel_addr, 0x1000)))
        with self.assertRaisesRegex(ImageError, "reserved overlap"):
            self.check_layout(dtb=dtb, reference=True)
        self.assertEqual(self.check_layout(dtb=dtb)["dtb_reservation_overlaps"], ["kernel"])
        dtb = synthetic_dtb(reservations=((self.layout.dtb_addr + (1 << 20), 4096),))
        with self.assertRaisesRegex(ImageError, "reserved overlap"):
            self.check_layout(dtb=dtb, reference=True)

    def test_dtb_coverage_without_banks_and_with_bank_boundaries(self):
        dtb = synthetic_dtb(ram=((0x80000000, 0),), reservations=((0x90000000, 4096),), dynamic=True)
        report = self.check_layout(dtb=dtb, reference=True)
        self.assertEqual(report["dtb_ram_coverage"], "unknown")
        self.assertEqual(report["outside_described_dtb_ram"], [])
        self.assertEqual(report["dtb_static_reservations"], 1)
        self.assertEqual(report["dtb_dynamic_reservations"], 1)

        # The Image footprint crosses the boundary. Adjacent banks cover it, separated banks don't.
        banks = ((0x02000000, 0x200000), (0x02200000, 0x10E00000))
        report = self.check_layout(dtb=synthetic_dtb(ram=banks))
        self.assertEqual(report["dtb_ram_coverage"], "covered")
        gap = (banks[0], (0x02201000, 0x10DFF000))
        report = self.check_layout(dtb=synthetic_dtb(ram=gap))
        self.assertEqual(report["dtb_ram_coverage"], "conflicting")
        self.assertEqual(report["outside_described_dtb_ram"], ["kernel"])
        with self.assertRaisesRegex(ImageError, "outside DT RAM"):
            self.check_layout(dtb=synthetic_dtb(ram=gap), reference=True)

    def test_dtb_mapping_checks_both_granules_not_just_blob(self):
        layout = replace(self.layout, dtb_addr=0x127FFF00)
        dtb = synthetic_dtb(ram=((0x02000000, 0x10400000), (0x12600000, 0x201000)))
        report = self.check_layout(layout, dtb)
        self.assertLessEqual(report["load_intervals_end_exclusive"]["dtb"][1], 0x12801000)
        self.assertEqual(report["dtb_mapping_interval_end_exclusive"], (0x12600000, 0x12A00000))
        self.assertEqual(report["dtb_ram_coverage"], "conflicting")
        self.assertEqual(report["outside_described_dtb_ram"], ["dtb"])
        with self.assertRaisesRegex(ImageError, "outside DT RAM"):
            self.check_layout(layout, dtb, reference=True)

    def handoff_values(self):
        # Synthetic ARM64 destinations above 4 GiB cannot be copied from Android's 32-bit kernel field.
        base = 1 << 32
        ramdisk = base + 0x1000010
        return {
            "kernel_addr": base + 0x80000,
            "ramdisk_span": [ramdisk, ramdisk + len(self.payload().ramdisk)],
            "dtb_span": [base + 0x1FFFFF8, base + 0x2002000],
            "ram_banks": [[base, base + 0x100000], [base + 0x100000, base + 0x2400000]],
            "reserved_ranges": [[base + 0x900000, base + 0x901000]],
        }

    def test_handoff_rejects_ambiguous_or_incomplete_metadata(self):
        valid = self.handoff_values()
        invalid = (
            {}, {**valid, "kernel_size": 4096}, {**valid, "kernel_addr": False},
            {**valid, "kernel_addr": "0x100080000"}, {**valid, "ram_banks": []},
            {**valid, "ram_banks": [[1, 100], [90, 200]]},
            {**valid, "ram_banks": [[value, value + 1] for value in range(129)]},
            {**valid, "reserved_ranges": [[64, 65], [64, 65]]},
            {**valid, "reserved_ranges": [[1, 1 << 49]]},
            {**valid, "dtb_span": [4096, 4096]}, {**valid, "ramdisk_span": [4, 3]},
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "handoff.json"
            malformed = (b"{", b'{"x": 1, "x": 2}', b"[" * 1500, b" " * (MAX_EVIDENCE + 1))
            for data in (*malformed, *(json.dumps(value).encode("ascii") for value in invalid)):
                with self.subTest(data=data[:38]), self.assertRaisesRegex(ImageError, "handoff evidence"):
                    path.write_bytes(data)
                    read_handoff(path)

    def test_handoff_compares_runtime_footprints_and_exclusions(self):
        payload = self.payload()
        kernel = kernel_header(synthetic_kernel(efi=True))
        values = self.handoff_values()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "handoff.json"
            path.write_text(json.dumps(values))
            evidence = read_handoff(path)
        base = 1 << 32
        dtb = check_dtb(synthetic_dtb(dynamic=True))
        good = compare_handoff(evidence, kernel, len(payload.ramdisk), dtb)
        self.assertFalse(good["physical_handoff_verified"])
        self.assertEqual(good["load_intervals_end_exclusive"]["kernel"], (base + 0x80000, base + 0x880000))
        self.assertEqual(good["dtb_mapping_interval_end_exclusive"], (base + 0x1E00000, base + 0x2200000))
        self.assertEqual(good["ramdisk_page_interval_end_exclusive"], (base + 0x1000000, base + 0x1001000))
        actual_size = len(payload.ramdisk)
        for mutant, error in (
            (replace(evidence, kernel_addr=base + 0x81000), "2 MiB base"),
            (replace(evidence, ramdisk_span=(base + 0x700000, base + 0x700000 + actual_size)), "overlaps"),
            (replace(evidence, ramdisk_span=(base + 0x1000010, base + 0x1000020)), "gzip ramdisk length"),
            (replace(evidence, dtb_span=(base + 0x1FFFFF9, base + 0x2002000)), "DTB alignment"),
            (replace(evidence, ram_banks=((base, base + 0x2100000),)), "outside supplied RAM: dtb"),
            (replace(evidence, ram_banks=((base, base + 0x100000), (base + 0x101000, base + 0x2400000))),
             "outside supplied RAM: kernel"),
            (replace(evidence, reserved_ranges=((base + 0x2100000, base + 0x2101000),)), "supplied reservations"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ImageError, error):
                compare_handoff(mutant, kernel, actual_size, dtb)
        known = check_dtb(synthetic_dtb(reservations=((base + 0x2100000, 4096),)))
        with self.assertRaisesRegex(ImageError, "packaged DT static reservations"):
            compare_handoff(evidence, kernel, actual_size, known)

    def test_cli_handoff_is_separate_read_only_and_does_not_echo_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, contents in self.parts.items():
                (root / name).write_bytes(contents)
            (root / "artifacts.json").write_text("{}")
            init, image = root / "init", root / "boot.img"
            init.write_bytes(self.init)
            original = bootimg.pack(self.payload(), self.layout, DEFAULT_ARGS)
            image.write_bytes(original)
            source = root / "evidence-do-not-echo.json"
            extraction = root / "never-extracted"
            spare_image = root / "never-created.img"
            common = ["--kernel-bundle", str(root), "--init", str(init), "--init-sha256", self.sha,
                      "--handoff-evidence", str(source)]
            verify = ["verify", *common, "--boot-image", str(image)]
            audit = SimpleNamespace(audit_bundle=lambda _: {
                "verified": True, "sha256": {key: digest(data) for key, data in self.parts.items()},
            })
            for data, args, code in (
                (json.dumps(self.handoff_values()), verify, 0),
                (None, verify, 1),
                ('{"value-do-not-echo": true}', verify, 1),
                ("{}", [*verify, "--extract-to", str(extraction)], 1),
                ("{}", ["pack", *common, "--output", str(spare_image)], 1),
            ):
                with self.subTest(args=args[0], code=code):
                    if data is None:
                        source.unlink()
                    else:
                        source.write_text(data)
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with (
                        patch.dict(sys.modules, {"bringup.kernel.phoenix_kernel": audit}),
                        redirect_stdout(stdout), redirect_stderr(stderr),
                    ):
                        self.assertEqual(bootimg.main(args), code)
                    emitted = stdout.getvalue() + stderr.getvalue()
                    self.assertNotIn("do-not-echo", emitted)
                    self.assertNotIn("Traceback", emitted)
                    if code:
                        self.assertEqual(stdout.getvalue(), "")
                        self.assertIn("handoff evidence:", stderr.getvalue())
                    else:
                        report = json.loads(stdout.getvalue())
                        self.assertTrue(report["offline_only"])
                        self.assertEqual(report["layout"]["dtb_ram_coverage"], "unknown")
                        self.assertFalse(report["layout"]["physical_handoff_verified"])
                        self.assertFalse(report["handoff_comparison"]["physical_handoff_verified"])
                        self.assertNotEqual(report["layout"]["fields"]["kernel_addr"], self.handoff_values()["kernel_addr"])
            self.assertEqual(image.read_bytes(), original)
            self.assertFalse(extraction.exists())
            self.assertFalse(spare_image.exists())

    def test_gzip_is_bounded_and_single_member(self):
        valid = gzip.compress(b"a" * 100, mtime=0)
        self.assertEqual(gunzip_one(valid, 100, "test"), b"a" * 100)
        for malformed in (valid[:-1], valid + b"\0", valid * 2, b"arbitrary"):
            with self.subTest(malformed=malformed), self.assertRaises(ImageError):
                gunzip_one(malformed, 100, "test")
        with self.assertRaisesRegex(ImageError, "exceeds"):
            gunzip_one(valid, 99, "test")
        self.parts["Image.gz"] = gzip.compress(b"wrong", mtime=0)
        with self.assertRaisesRegex(ImageError, "audited Image"):
            self.payload()

    def test_verify_rejects_corruption_and_noncanonical_archive(self):
        payload = self.payload()
        valid = bootimg.pack(payload, self.layout, DEFAULT_ARGS)
        extra = ramdisk_bytes(self.init)[:-124] + encode_cpio_newc([CpioEntry("bin/sh", 0o100755)])
        extra_member = replace(payload, ramdisk=compress_ramdisk(extra))
        wrong_dtb = replace(payload, dtb=payload.dtb + payload.dtb)
        altered = []
        for offset in (20, 44, 64, 600, 650, bootimg.HEADER.size, 4096 + len(payload.kernel)):
            mutant = bytearray(valid)
            mutant[offset] ^= 1
            altered.append(bytes(mutant))
        altered.extend((valid[:-1], valid + bytes(4096),
                        bootimg.pack(extra_member, self.layout, DEFAULT_ARGS),
                        bootimg.pack(wrong_dtb, self.layout, DEFAULT_ARGS)))
        for data in altered:
            with self.subTest(size=len(data)), self.assertRaises(ImageError):
                bootimg.verify(data, payload, self.layout, DEFAULT_ARGS, "raw")

    def test_bundle_binding_and_cli_file_io(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bundle = root / "bundle"
            bundle.mkdir()
            for name, data in self.parts.items():
                (bundle / name).write_bytes(data)
            (bundle / "artifacts.json").write_text("{}")

            def audit(path):
                self.assertEqual(path, bundle)
                return {"verified": True, "sha256": {key: digest(data) for key, data in self.parts.items()}}

            for bad in ({"verified": 1}, {"verified": True}, {"verified": True, "sha256": {}}):
                with self.subTest(bad=bad), self.assertRaises(ImageError):
                    bootimg.read_kernel_bundle(bundle, lambda _, bad=bad: bad)
            init = root / "init"
            init.write_bytes(self.init)
            image = root / "boot.img"
            extracted = root / "verified"
            parser = bootimg.cli()
            common = ["--kernel-bundle", str(bundle), "--init", str(init), "--init-sha256", self.sha]
            args = parser.parse_args(["pack", *common, "--output", str(image)])
            result = bootimg.run(args, audit)
            self.assertTrue(result["verified"])
            self.assertTrue(result["offline_only"])
            self.assertFalse(result["layout"]["physical_handoff_verified"])
            self.assertEqual(image.stat().st_mode & 0o777, 0o600)
            args = parser.parse_args(["verify", *common, "--boot-image", str(image),
                                      "--extract-to", str(extracted)])
            self.assertEqual(bootimg.run(args, audit), result)
            self.assertEqual((extracted / "Image").read_bytes(), self.parts["Image"])

    def test_cli_malformed_input_does_not_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, data in self.parts.items():
                (root / name).write_bytes(data)
            (root / "artifacts.json").write_text("{}")
            init = root / "init"
            init.write_bytes(self.init)
            output = root / "boot.img"
            args = ["pack", "--kernel-bundle", str(root), "--init", str(init),
                    "--init-sha256", self.sha, "--output", str(output)]

            def truncated_audit(_):
                gzip.decompress(self.parts["Image.gz"][:-1])

            def accept_test_hashes(_):
                return {"verified": True, "sha256": {key: digest(data) for key, data in self.parts.items()}}

            for name, audit, dtb, detail in (
                ("truncated audit gzip", truncated_audit, self.parts[bootimg.DTB_NAME],
                 "end-of-stream"),
                ("truncated FDT", accept_test_hashes, self.parts[bootimg.DTB_NAME][:-1],
                 "expected one complete v17 FDT"),
                ("malformed FDT text", accept_test_hashes, synthetic_dtb(args=b"\xff"),
                 "ascii"),
            ):
                with self.subTest(name=name):
                    self.parts[bootimg.DTB_NAME] = dtb
                    (root / bootimg.DTB_NAME).write_bytes(dtb)
                    stderr, stdout = io.StringIO(), io.StringIO()
                    audit_module = SimpleNamespace(audit_bundle=audit)
                    with (
                        patch.dict(sys.modules, {"bringup.kernel.phoenix_kernel": audit_module}),
                        redirect_stderr(stderr),
                        redirect_stdout(stdout),
                    ):
                        self.assertEqual(bootimg.main(args), 1)
                    self.assertIn("frico bootimg: ", stderr.getvalue())
                    self.assertIn(detail, stderr.getvalue())
                    self.assertNotIn("Traceback", stderr.getvalue())
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertFalse(output.exists())

    def test_private_exclusive_paths_and_regular_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / "boot.img"
            self.assertEqual(write_fresh(output, b"checked", lambda data: data), b"checked")
            with self.assertRaises(ImageError):
                write_fresh(output, b"replacement", lambda _: None)
            self.assertEqual(output.read_bytes(), b"checked")
            with self.assertRaises(ImageError):
                read_file(output, 6, "oversized")
            symlink = root / "link"
            symlink.symlink_to(root / "missing")
            for operation in (lambda: read_file(symlink, 8, "symlink"),
                              lambda: write_fresh(symlink, b"new", lambda _: None)):
                with self.assertRaises(ImageError):
                    operation()
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaises(OSError):
                write_fresh(alias / "new", b"new", lambda _: None)
            with self.assertRaises(OSError):
                read_file(alias / output.name, 8, "aliased input")
            pipe = root / "fifo"
            os.mkfifo(pipe)
            with self.assertRaises(ImageError):
                read_file(pipe, 8, "fifo")
            root.chmod(0o755)
            with self.assertRaisesRegex(ImageError, "0700"):
                write_fresh(root / "new", b"new", lambda _: None)
            with self.assertRaisesRegex(ImageError, "outside the repository"):
                write_fresh(Path(__file__).resolve().parent / "never", b"new", lambda _: None)

    @unittest.skipUnless(shutil.which("mkbootimg") and shutil.which("unpack_bootimg"),
                         "optional installed AOSP tools")
    def test_aosp_unpack_and_byte_identical_repack(self):
        for mode in ("raw", "gzip"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                payload = self.payload(mode)
                packed = bootimg.pack(payload, self.layout, DEFAULT_ARGS)
                image = root / "frico.img"
                image.write_bytes(packed)
                out = root / "aosp"
                subprocess.run(["unpack_bootimg", "--boot_img", str(image), "--out", str(out)],
                               capture_output=True, check=True, timeout=20)
                expected = {"kernel": payload.kernel, "ramdisk": payload.ramdisk, "dtb": payload.dtb}
                self.assertEqual({path.name: path.read_bytes() for path in out.iterdir()}, expected)
                repack = root / "aosp.img"
                subprocess.run([
                    "mkbootimg", "--kernel", str(out / "kernel"), "--ramdisk", str(out / "ramdisk"),
                    "--dtb", str(out / "dtb"), "--header_version", "2", "--pagesize", "4096",
                    "--base", "0", "--kernel_offset", hex(self.layout.kernel_addr),
                    "--ramdisk_offset", hex(self.layout.ramdisk_addr),
                    "--tags_offset", hex(self.layout.tags_addr), "--dtb_offset", hex(self.layout.dtb_addr),
                    "--board", bootimg.LABEL.decode(), "--cmdline", DEFAULT_ARGS, "-o", str(repack),
                ], capture_output=True, check=True, timeout=20)
                self.assertEqual(repack.read_bytes(), packed)


if __name__ == "__main__":
    unittest.main()
