# SPDX-License-Identifier: MIT
"""Offline wrapper tests with synthetic, nonbootable inputs.

The independent implementation and original test corpus remain in Git at
d57b6cd9c6ce8e71d58289c516332fb6e0b88159 (#93). Runtime tests need neither.
"""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

# Discovery adds bringup/image; the paired helper and real audit live at the source root.
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[1]
sys.path[:0] = [str(_HERE), str(_ROOT / "src"), str(_ROOT)]

import _bridge
from _test_fixture import (
    _CONFIG,
    _DTB,
    _HANDOFF_REPORT_PIN,
    _IMAGE_PINS,
    _KERNEL_GZIP,
    _LAYOUT,
    _PAIRED_BINARY,
    _PRODUCTION,
    _QEMU,
    _RAMDISK_PIN,
    _REPORT_PINS,
    Fixture,
    _aosp_pack,
    _digest,
    _dtb,
    _elf,
    _invoke,
    _kernel,
    _run,
)
import bootimg

from frico import _engine


class WrapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            _engine.require_engine(_engine.EngineSpec.BOOT_IMAGE)
        except _engine.EngineUnavailable:
            raise RuntimeError(
                "bringup-image requires the paired host boot-image executable"
            ) from None

    def _refused(
        self, result: tuple[int, str, str], detail: str = "frico bootimg:"
    ) -> None:
        code, stdout, stderr = result
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn(detail, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("do-not-echo", stderr)

    def _exact_refusal(self, result: tuple[int, str, str], detail: str) -> None:
        self.assertEqual(result, (1, "", f"frico bootimg: {detail}\n"))

    def _assert_newc(self, archive: bytes, init: bytes) -> None:
        offset = 0
        for name, mode, major, minor, expected in (
            (b"dev", 0o040755, 0, 0, b""),
            (b"dev/console", 0o020600, 5, 1, b""),
            (b"dev/null", 0o020666, 1, 3, b""),
            (b"proc", 0o040755, 0, 0, b""),
            (b"sys", 0o040755, 0, 0, b""),
            (b"init", 0o100755, 0, 0, init),
            (b"TRAILER!!!", 0, 0, 0, b""),
        ):
            self.assertEqual(archive[offset : offset + 6], b"070701")
            fields = [
                int(archive[offset + field : offset + field + 8], 16)
                for field in range(6, 110, 8)
            ]
            self.assertEqual(
                fields[1:],
                [mode, 0, 0, 1, 0, len(expected), 0, 0, major, minor, len(name) + 1, 0],
            )
            start = offset + 110
            self.assertEqual(archive[start : start + len(name) + 1], name + b"\0")
            data = (start + len(name) + 4) & ~3
            self.assertEqual(archive[data : data + len(expected)], expected)
            offset = (data + len(expected) + 3) & ~3
        self.assertEqual(offset, len(archive))

    def test_wrapper_matches_frozen_and_independent_aosp_images(self) -> None:
        unpack = shutil.which("unpack_bootimg")
        self.assertIsNotNone(unpack, "AOSP unpack_bootimg is required for this proof")
        assert unpack is not None
        for mode, immutable_pin in _IMAGE_PINS.items():
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                f = Fixture(Path(folder))
                code, output, error = _invoke(f.pack(mode), f.fake_audit)
                self.assertEqual((code, error), (0, ""))
                self.assertEqual(_digest(output.encode()), _REPORT_PINS[mode])
                packed = json.loads(output)
                self.assertEqual(_digest(f.image.read_bytes()), immutable_pin)
                self.assertEqual(packed["boot_sha256"], immutable_pin)
                self.assertEqual(f.image.stat().st_mode & 0o777, 0o600)
                extracted, aosp, rebuilt = (
                    f.root / name for name in ("readback", "aosp", "aosp.img")
                )
                self.assertEqual(
                    _run(
                        [*f.verify(mode), "--extract-to", str(extracted)], f.fake_audit
                    ),
                    packed,
                )
                self.assertEqual(extracted.stat().st_mode & 0o777, 0o700)
                self.assertTrue(
                    all(
                        path.stat().st_mode & 0o777 == 0o600
                        for path in extracted.iterdir()
                    )
                )
                self.assertEqual((extracted / "Image").read_bytes(), f.files["Image"])
                self.assertEqual((extracted / "Image.gz").exists(), mode == "gzip")
                subprocess.run(
                    [unpack, "--boot_img", f.image, "--out", aosp],
                    capture_output=True,
                    check=True,
                    timeout=20,
                )
                self.assertEqual(
                    {item.name for item in aosp.iterdir()}, {"kernel", "ramdisk", "dtb"}
                )
                for original, output in (
                    ("kernel", "Image.gz" if mode == "gzip" else "Image"),
                    ("ramdisk", "initramfs.cpio.gz"),
                    ("dtb", _DTB),
                ):
                    self.assertEqual(
                        (aosp / original).read_bytes(),
                        (extracted / output).read_bytes(),
                    )
                ramdisk = (aosp / "ramdisk").read_bytes()
                self.assertEqual(_digest(ramdisk), _RAMDISK_PIN)
                self._assert_newc(gzip.decompress(ramdisk), f.init.read_bytes())
                _aosp_pack(aosp / "kernel", aosp / "ramdisk", aosp / "dtb", rebuilt)
                self.assertEqual(rebuilt.read_bytes(), f.image.read_bytes())
                original = f.image
                f.image = rebuilt
                self.assertEqual(_run(f.verify(mode), f.fake_audit), packed)
                f.image = f.root / "repeat.img"
                self.assertEqual(_run(f.pack(mode), f.fake_audit), packed)
                self.assertEqual(f.image.read_bytes(), original.read_bytes())

    def test_boot_arguments_are_required_unique_and_not_echoed(self) -> None:
        detail = "boot args must use unique rdinit=/init, debugfs=off, and optional loglevel=0..8"
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            simple = "rdinit=/init debugfs=off"
            _run([*f.pack(), "--cmdline", simple], f.fake_audit)
            _run([*f.verify(), "--cmdline", simple], f.fake_audit)
            f.image.unlink()
            _run(f.pack(), f.fake_audit)
            valid = f.image.read_bytes()
            unused = f.root / "never-created"
            for value in (
                "",
                "rdinit=/init loglevel=7",
                "debugfs=off loglevel=7",
                "rdinit=/init debugfs=on",
                'rdinit=/init debugfs="off"',
                "rdinit=/init debugfs=off debugfs=on",
                "rdinit=/init debugfs=off debugfs=off",
                "rdinit=/init debugfs=off loglevel=9",
                "root=/dev/do-not-echo",
                "rdinit=/bin/sh",
                "init=/init",
                "bootconfig",
                "rw",
                "console=tty0",
                "androidboot.serialno=do-not-echo",
                "loglevel=7 loglevel=0",
                "rdinit=/init\tloglevel=7",
                "rdinit=/init ",
                "loglevel=９",
                "x" * 512,
            ):
                self._exact_refusal(
                    _invoke(
                        [*f.pack(), "--output", str(unused), "--cmdline", value],
                        f.fake_audit,
                    ),
                    detail,
                )
                self._exact_refusal(
                    _invoke([*f.verify(), "--cmdline", value], f.fake_audit), detail
                )
                f.image.write_bytes(
                    valid[:64] + value.encode()[:512].ljust(512, b"\0") + valid[576:]
                )
                self._exact_refusal(
                    _invoke(f.verify(), f.fake_audit),
                    "boot image: invalid or nonmatching Android v2 container",
                )
                f.image.write_bytes(valid)
            self.assertFalse(unused.exists())

    def test_config_dtb_and_gzip_policy(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            config_detail = "config: missing required diagnostic settings or prohibited options enabled"
            args_detail = "boot args must use unique rdinit=/init, debugfs=off, and optional loglevel=0..8"
            for config in (
                _CONFIG.replace(b"CONFIG_DEBUG_FS=y", b"CONFIG_DEBUG_FS=n"),
                _CONFIG.replace(b"CONFIG_DEBUG_FS_ALLOW_NONE=y\n", b""),
                _CONFIG.replace(
                    b"# CONFIG_DEBUG_FS_ALLOW_ALL is not set",
                    b"CONFIG_DEBUG_FS_ALLOW_ALL=y",
                ),
                _CONFIG.replace(b"# CONFIG_BLOCK is not set", b"CONFIG_BLOCK=y"),
                _CONFIG.replace(b"# CONFIG_BLOCK is not set\n", b""),
                _CONFIG.replace(
                    b'CONFIG_INITRAMFS_SOURCE=""', b'CONFIG_INITRAMFS_SOURCE="/init"'
                ),
                *(
                    _CONFIG + item + b"\n"
                    for item in (
                        b"CONFIG_DEBUG_FS_DISALLOW_MOUNT=y",
                        b"CONFIG_CMDLINE_FORCE=y",
                        b"CONFIG_CMDLINE_EXTEND=y",
                        b"CONFIG_MTD=y",
                        b"CONFIG_PHY_QCOM_QMP_UFS=y",
                        b"CONFIG_MODULES=y",
                        b"CONFIG_BLOCK=y",
                        b"# CONFIG_I2C_MUX_PCA954x is not set",
                        b'CONFIG_EXTRA_FIRMWARE="do-not-echo"',
                    )
                ),
            ):
                f.replace("config", config)
                self._exact_refusal(_invoke(f.pack(), f.fake_audit), config_detail)
            for value in (
                b"debugfs=on",
                b'debugfs="off"',
                b"debugfs=off",
                b"debugfs=off debugfs=off",
                b"root=/dev/do-not-echo",
            ):
                f.replace(
                    "config",
                    _CONFIG.replace(
                        b'CONFIG_CMDLINE=""', b'CONFIG_CMDLINE="' + value + b'"'
                    ),
                )
                self._exact_refusal(_invoke(f.pack(), f.fake_audit), args_detail)
                f.replace("config", _CONFIG)
                f.replace(_DTB, _dtb(value))
                self._exact_refusal(_invoke(f.pack(), f.fake_audit), args_detail)
            for dtb in (
                _dtb(board=b"qemu,virt"),
                _dtb(duplicate=True),
                _dtb(b"loglevel=7\0root=/dev/do-not-echo"),
                _dtb(reservations=((1 << 48, 4096),)),
            ):
                f.replace(_DTB, dtb)
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "DTB: invalid or disallowed diagnostic device tree",
                )
            for data in (_dtb() * 2, _dtb()[:-8]):
                f.replace(_DTB, data)
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "DTB: expected one complete v17 FDT with bounded blocks",
                )
            f.replace(_DTB, _dtb(b""))
            for data in (
                _KERNEL_GZIP[:-1],
                _KERNEL_GZIP + b"\0",
                _KERNEL_GZIP * 2,
                b"arbitrary",
                gzip.compress(f.files["Image"] + b"x" * (2 << 20)),
                gzip.compress(b"x" * 1024),
            ):
                f.replace("Image.gz", data)
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "gzip: invalid or nonmatching diagnostic payload",
                )
            self.assertFalse(f.image.exists())
            f.replace("Image.gz", _KERNEL_GZIP)
            _run(f.pack(), f.fake_audit)

    def test_static_elf_and_efi_footprint(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            # A suffix on the production marker would still match the scanner.
            trial = _elf(b"FRICO_PHOENIX_BOOTLOADER_TRIAL_V1")
            self.assertNotIn(_PRODUCTION, trial)
            self.assertNotIn(_QEMU, trial)
            for data in (
                trial,
                b"#!/bin/sh\n",
                _elf(machine=62),
                _elf(extra_segment=2),
                _elf(extra_segment=3),
                _elf()[:125],
            ):
                f.init.write_bytes(data)
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "init: invalid production AArch64 ELF",
                )
            for marker in (_QEMU, _PRODUCTION + _QEMU):
                f.init.write_bytes(_elf(marker))
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "init: QEMU fixture marker is forbidden",
                )
            elf = bytearray(_elf())
            struct.pack_into("<Q", elf, 24, 0x4000C1)
            f.init.write_bytes(elf)
            self._exact_refusal(
                _invoke(f.pack(), f.fake_audit),
                "init: AArch64 entry point must be four-byte aligned",
            )
            struct.pack_into("<Q", elf, 24, 0x4000FC)
            struct.pack_into("<Q", elf, 96, len(elf) - 1)
            f.init.write_bytes(elf)
            self._exact_refusal(
                _invoke(f.pack(), f.fake_audit),
                "init: entry point needs four file-backed executable bytes",
            )
            for offset, fmt, value in (
                (144, "<I", 0xFFFFFFFF),
                (16, "<Q", 64),
                (60, "<I", 0xFFFFFFF0),
            ):
                mutant = bytearray(_kernel(efi=True))
                struct.pack_into(fmt, mutant, offset, value)
                struct.pack_into("<Q", elf, 96, len(elf))
                f.init.write_bytes(elf)
                f.replace_kernel(bytes(mutant))
                self._exact_refusal(
                    _invoke(f.pack(), f.fake_audit),
                    "Image: invalid ARM64 header or footprint",
                )
            self.assertFalse(f.image.exists())
            f.replace_kernel(_kernel(efi=True))
            self._exact_refusal(
                _invoke([*f.pack(), *f.layout(ramdisk_addr=0x02680000)], f.fake_audit),
                "layout: invalid or conflicting diagnostic layout",
            )
            report = _run(f.pack("gzip"), f.fake_audit)
            self.assertEqual(
                (report["kernel_arm64_image_size"], report["kernel_efi_image_size"]),
                (4 << 20, 8 << 20),
            )
            self.assertEqual(_run(f.verify("gzip"), f.fake_audit), report)

    def test_phoenix_header_is_independent_of_runtime_placement(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            kernel = bytearray(_kernel())
            struct.pack_into("<QQ", kernel, 8, 0, 98_435_072)
            f.replace_kernel(bytes(kernel))
            flag = "--phoenix-stock-header"
            with self.assertRaises(SystemExit) as conflict:
                _invoke([*f.pack(), flag, *f.layout()], f.fake_audit)
            self.assertEqual(conflict.exception.code, 2)
            report = _run([*f.pack(), flag], f.fake_audit)
            data = bytearray(f.image.read_bytes())
            for offset, fmt, value in (
                (12, "<I", 0x8000),
                (20, "<I", 0x01000000),
                (32, "<I", 0x100),
                (1652, "<Q", 0x01F00000),
            ):
                self.assertEqual(struct.unpack_from(fmt, data, offset)[0], value)
            layout = report["layout"]
            assert isinstance(layout, dict)
            self.assertEqual(layout["kind"], "phoenix-stock-header")
            self.assertIs(layout["physical_handoff_verified"], False)
            self.assertNotIn("load_intervals_end_exclusive", layout)
            self.assertEqual(_run([*f.verify(), flag], f.fake_audit), report)
            self._refused(_invoke(f.verify(), f.fake_audit))
            data[32] ^= 1
            f.image.write_bytes(data)
            self._refused(_invoke([*f.verify(), flag], f.fake_audit))

    def test_layout_dtb_memory_and_reservations(self) -> None:
        detail = "layout: invalid or conflicting diagnostic layout"
        conflict = "layout: DTB memory contradicts the reference (reserved overlap or outside DT RAM)"
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            for changes in (
                {"kernel_addr": 0x02081000},
                {"dtb_addr": 0x13000000},
                {"tags_addr": 0x12600000},
                {"page_size": 8192},
                {"ramdisk_addr": 0x12200001},
                {"window_size": 0},
            ):
                self._exact_refusal(
                    _invoke([*f.pack(), *f.layout(**changes)], f.fake_audit), detail
                )
            args = f.layout()
            path = Path(args[1])
            for data in (
                '{"page_size":4096,"page_size":4096}',
                json.dumps({**_LAYOUT, "page_size": True}),
            ):
                path.write_text(data, encoding="ascii")
                self._exact_refusal(_invoke([*f.pack(), *args], f.fake_audit), detail)

            for tree, expected in (
                (
                    _dtb(
                        banks=((0x80000000, 0),),
                        reservations=((0x90000000, 4096),),
                        dynamic=True,
                    ),
                    {
                        "dtb_ram_coverage": "unknown",
                        "outside_described_dtb_ram": [],
                        "dtb_static_reservations": 1,
                        "dtb_dynamic_reservations": 1,
                    },
                ),
                (
                    _dtb(banks=((0x02000000, 0x200000), (0x02200000, 0x10E00000))),
                    {"dtb_ram_coverage": "covered", "outside_described_dtb_ram": []},
                ),
                (
                    _dtb(banks=((0x02000000, 0x200000), (0x02201000, 0x10DFF000))),
                    {
                        "dtb_ram_coverage": "conflicting",
                        "outside_described_dtb_ram": ["kernel"],
                    },
                ),
                (
                    _dtb(banks=((0x02000000, 0x10400000), (0x12600000, 0x1000))),
                    {
                        "dtb_ram_coverage": "conflicting",
                        "outside_described_dtb_ram": ["dtb"],
                        "dtb_mapping_interval_end_exclusive": [0x12600000, 0x12800000],
                    },
                ),
                (
                    _dtb(reserved_regs=((0x4000000, 0x1000), (0x02080000, 0x1000))),
                    {"dtb_reservation_overlaps": ["kernel"]},
                ),
                (
                    _dtb(reservations=((0x12700000, 4096),)),
                    {"dtb_reservation_overlaps": ["dtb"]},
                ),
            ):
                f.replace(_DTB, tree)
                layout = _run(f.pack(), f.fake_audit)["layout"]
                assert isinstance(layout, dict)
                self.assertEqual({key: layout[key] for key in expected}, expected)
                self.assertIs(layout["physical_handoff_verified"], False)
                f.image.unlink()
                args = [*f.pack(), *f.layout()]
                if (
                    layout["dtb_ram_coverage"] == "conflicting"
                    or layout["dtb_reservation_overlaps"]
                ):
                    self._exact_refusal(_invoke(args, f.fake_audit), conflict)
                else:
                    report = _run(args, f.fake_audit)
                    self.assertEqual(
                        report, _run([*f.verify(), *f.layout()], f.fake_audit)
                    )
                    f.image.unlink()
            # A blob can fit while its early mapping crosses into the next 2 MiB granule.
            f.replace(
                _DTB, _dtb(banks=((0x02000000, 0x10400000), (0x12600000, 0x201000)))
            )
            self._exact_refusal(
                _invoke([*f.pack(), *f.layout(dtb_addr=0x127FFF00)], f.fake_audit),
                conflict,
            )
            f.replace(_DTB, _dtb(banks=((0x40000000, 0x40000000),)))
            self._exact_refusal(
                _invoke([*f.pack(), *f.layout()], f.fake_audit), conflict
            )
            self.assertFalse(f.image.exists())

    def test_aosp_container_mutations_and_noncanonical_archive(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            _run(f.pack(), f.fake_audit)
            valid = f.image.read_bytes()
            parts = f.root / "readback"
            _run([*f.verify(), "--extract-to", str(parts)], f.fake_audit)
            detail = "boot image: invalid or nonmatching Android v2 container"
            corruptions = [valid[:-1], valid + bytes(4096)]
            for offset in (20, 44, 64, 600, 650, 1660, 4096 + len(f.files["Image"])):
                mutant = bytearray(valid)
                mutant[offset] ^= 1
                corruptions.append(bytes(mutant))
            for data in corruptions:
                f.image.write_bytes(data)
                self._exact_refusal(_invoke(f.verify(), f.fake_audit), detail)

            # AOSP writes a consistent header/ID for each altered payload. Failures
            # must reach the byte-level payload check, not a malformed header.
            ramdisk = parts / "initramfs.cpio.gz"
            compressed = ramdisk.read_bytes()
            archive = gzip.decompress(compressed)
            trailer = archive.index(b"TRAILER!!!") - 110
            extra = (
                archive[:trailer]
                + archive[trailer:].replace(b"TRAILER!!!", b"extra-file")
                + archive[trailer:]
            )
            for replacement, reason in (
                (
                    gzip.compress(extra, mtime=0),
                    "ramdisk newc differs from the exact six-entry production archive",
                ),
                (
                    compressed[:4] + b"\x01" + compressed[5:],
                    "ramdisk gzip differs from the deterministic encoding",
                ),
            ):
                ramdisk.write_bytes(replacement)
                _aosp_pack(parts / "Image", ramdisk, parts / _DTB, f.image)
                self._exact_refusal(_invoke(f.verify(), f.fake_audit), reason)
            ramdisk.write_bytes(compressed)
            foreign = parts / _DTB
            foreign.write_bytes(f.files[_DTB] * 2)
            _aosp_pack(parts / "Image", ramdisk, foreign, f.image)
            self._exact_refusal(_invoke(f.verify(), f.fake_audit), detail)

    def test_handoff_report_matches_frozen_reference_and_never_writes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            _run(f.pack(), f.fake_audit)
            before = f.image.read_bytes()
            evidence = f.root / "handoff-do-not-echo.json"
            base = 1 << 32
            values = {
                "kernel_addr": base + 0x80000,
                "ramdisk_span": [base + 0x1000010, base + 0x1000010 + 238],
                "dtb_span": [base + 0x1FFFFF8, base + 0x2002000],
                "ram_banks": [
                    [base, base + 0x100000],
                    [base + 0x100000, base + 0x2400000],
                ],
                "reserved_ranges": [[base + 0x900000, base + 0x901000]],
            }
            args = [*f.verify(), "--handoff-evidence", str(evidence)]
            evidence.write_text(json.dumps(values), encoding="ascii")
            code, output, error = _invoke(args, f.fake_audit)
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(_digest(output.encode()), _HANDOFF_REPORT_PIN)
            for changes in (
                {"kernel_addr": True},
                {"kernel_addr": "0x100080000"},
                {"kernel_addr": base + 0x81000},
                {"ramdisk_span": [base + 0x1000010, base + 0x1000020]},
                {"ramdisk_span": [base + 0x300000, base + 0x300000 + 238]},
                {"dtb_span": [base + 0x1FFFFF9, base + 0x2002000]},
                {"dtb_span": [4096, 4096]},
                {"reserved_ranges": [[base + 0x2100000, base + 0x2101000]]},
                {"reserved_ranges": [[64, 65], [64, 65]]},
                {"reserved_ranges": [[1, 1 << 49]]},
                {"ram_banks": [[1, 100], [90, 200]]},
                {"ram_banks": [[value, value + 1] for value in range(129)]},
                {"ram_banks": []},
                {"ram_banks": [[base, base + 0x2100000]]},
                {
                    "ram_banks": [
                        [base, base + 0x100000],
                        [base + 0x101000, base + 0x2400000],
                    ]
                },
                {"ramdisk_span": [base + 0x1000010, base + 0x1000011]},
                {"ramdisk_span": [4, 3]},
                {"do-not-echo": "private"},
            ):
                evidence.write_text(json.dumps({**values, **changes}), encoding="ascii")
                self._exact_refusal(
                    _invoke(args, f.fake_audit),
                    "handoff evidence: invalid input, overlapping load ranges, or outside supplied RAM",
                )
            for data in (
                b"{",
                b"{}",
                b'{"x":1,"x":2}',
                b"[" * 1500,
                b" " * (16 * 1024 + 1),
            ):
                evidence.write_bytes(data)
                self._refused(_invoke(args, f.fake_audit), "handoff evidence:")
            evidence.unlink()
            self._refused(_invoke(args, f.fake_audit), "handoff evidence:")
            evidence.write_text(json.dumps(values), encoding="ascii")
            self.assertEqual(f.image.read_bytes(), before)
            self.assertEqual(
                set(f.root.iterdir()), {f.bundle, f.init, f.image, evidence}
            )
            f.image.unlink()
            f.replace_kernel(_kernel(efi=True))
            f.replace(_DTB, _dtb(dynamic=True))
            _run(f.pack(), f.fake_audit)
            result = _run(args, f.fake_audit)
            compared = result["handoff_comparison"]
            assert isinstance(compared, dict)
            self.assertIs(compared["physical_handoff_verified"], False)
            self.assertEqual(
                compared["load_intervals_end_exclusive"]["kernel"],
                [base + 0x80000, base + 0x880000],
            )
            self.assertEqual(
                compared["dtb_mapping_interval_end_exclusive"],
                [base + 0x1E00000, base + 0x2200000],
            )
            self.assertEqual(
                compared["ramdisk_page_interval_end_exclusive"],
                [base + 0x1000000, base + 0x1001000],
            )
            f.image.unlink()
            f.replace(_DTB, _dtb(reservations=((base + 0x2100000, 4096),)))
            _run(f.pack(), f.fake_audit)
            self._refused(_invoke(args, f.fake_audit), "handoff evidence:")

    def test_audit_fails_before_transport_and_binds_each_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            valid = f.receipt()
            for fake in (
                {"verified": False, "sha256": valid["sha256"]},
                {"verified": 1, "sha256": valid["sha256"]},
                {"verified": True},
                {"verified": True, "sha256": {}},
                {"verified": True, "sha256": {"Image": "0" * 64}},
                {"verified": True, "sha256": {**valid["sha256"], "config": "Z" * 64}},
                {"verified": True, "sha256": {**valid["sha256"], "other": "0" * 64}},
            ):
                with (
                    self.subTest(receipt=fake),
                    patch.object(_bridge, "run_engine") as engine,
                ):
                    self._refused(
                        _invoke(f.pack(), lambda _, fake=fake: fake),
                        "kernel bundle audit",
                    )
                    engine.assert_not_called()
            for name, original in f.files.items():
                (f.bundle / name).write_bytes(original + b"drift")
                self._refused(_invoke(f.pack(), f.fake_audit), "audit digest mismatch")
                (f.bundle / name).write_bytes(original)
            self.assertFalse(f.image.exists())

    def test_public_cli_does_not_accept_audit_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            approved = f.root / "receipt-do-not-echo.json"
            approved.write_text(json.dumps(f.receipt()), encoding="ascii")
            script = Path(bootimg.__file__).resolve()
            with patch.dict(os.environ, {"FRICO_BOOT_IMAGE_AUDIT": str(approved)}):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-I",
                        script,
                        *f.pack(),
                        "--kernel-audit",
                        approved,
                    ],
                    capture_output=True,
                    check=False,
                    timeout=15,
                )
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertIn(b"invalid arguments", result.stderr)
            self.assertNotIn(b"do-not-echo", result.stderr)
            self.assertFalse(f.image.exists())

    def test_private_argv_and_only_paired_fd(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            with patch.object(
                _engine.subprocess, "Popen", wraps=subprocess.Popen
            ) as launch:
                _run(f.pack(), f.fake_audit)
                launch.assert_called_once()
                call = launch.call_args
                assert call is not None
                self.assertEqual(call.args, (("boot-image", "python-v1"),))
                self.assertEqual(len(call.kwargs["pass_fds"]), 1)
                self.assertEqual(call.kwargs["env"], {"LC_ALL": "C"})
                self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(
                {item.name for item in f.root.iterdir()},
                {f.bundle.name, f.init.name, f.image.name},
            )
            self._refused(_invoke(f.pack(), f.fake_audit), "output already exists")
            extraction = f.root / "extract"
            self._refused(
                _invoke(
                    [
                        *f.verify(),
                        "--extract-to",
                        str(extraction),
                        "--handoff-evidence",
                        str(f.root / "do-not-echo"),
                    ],
                    f.fake_audit,
                ),
                "handoff evidence:",
            )
            spare = f.root / "never-created"
            self._exact_refusal(
                _invoke(
                    [
                        *f.pack(),
                        "--output",
                        str(spare),
                        "--handoff-evidence",
                        str(spare),
                    ],
                    f.fake_audit,
                ),
                "handoff evidence: requires read-only verify without --extract-to",
            )
            self.assertFalse(extraction.exists())
            self.assertFalse(spare.exists())

    def test_symlink_pipe_and_untrusted_executable_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            alias = f.root / "alias-do-not-echo"
            for target, suffix in ((f.bundle, Path()), (f.root, Path(f.bundle.name))):
                alias.symlink_to(target, target_is_directory=True)
                args = f.pack()
                args[args.index("--kernel-bundle") + 1] = str(alias / suffix)
                with patch.object(_bridge, "run_engine") as engine:
                    self._refused(_invoke(args, f.fake_audit), "kernel bundle audit")
                    engine.assert_not_called()
                alias.unlink()
            pipe = f.root / "pipe-do-not-echo"
            os.mkfifo(pipe)
            args = f.pack()
            args[args.index("--init") + 1] = str(pipe)
            self._exact_refusal(
                _invoke(args, f.fake_audit), "expected a bounded nonempty regular file"
            )
            binary = _PAIRED_BINARY
            exe = f.root / "boot-image"
            exe.symlink_to(binary)
            with patch.dict(os.environ, {"FRICO_BOOT_IMAGE_BIN": str(exe)}):
                self._refused(
                    _invoke(f.pack(), f.fake_audit), "unavailable or incompatible"
                )
            with patch.dict(
                os.environ,
                {"FRICO_BOOT_IMAGE_BIN": "boot-image", "PATH": str(binary.parent)},
            ):
                self._refused(
                    _invoke(f.pack(), f.fake_audit), "unavailable or incompatible"
                )
            with (
                patch.dict(os.environ, {"FRICO_RS_BIN": str(binary)}),
                self.assertRaises(_engine.EngineUnavailable),
            ):
                _engine.require_engine()  # The default role still requires the name frico-rs.
            self.assertFalse(f.image.exists())

    def test_init_identity_and_private_output_modes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            stale = f.pack()
            f.init.write_bytes(f.init.read_bytes()[:-1] + b"\1")
            self._refused(_invoke(stale, f.fake_audit), "init: SHA-256")
            f.init.write_bytes(_elf())
            f.root.chmod(0o755)
            self._refused(_invoke(f.pack(), f.fake_audit), "0700")
            f.root.chmod(0o700)
            f.image.symlink_to(f.root / "never-created")
            self._refused(_invoke(f.pack(), f.fake_audit), "output already exists")
            self.assertFalse((f.root / "never-created").exists())

    def test_input_and_output_path_refusals_are_specific(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            link = f.root / "symlink-init-do-not-echo"
            link.symlink_to(f.init)
            large = f.root / "oversize-init-do-not-echo"
            with large.open("xb") as stream:
                stream.truncate((2 << 20) + 1)
            for path in (link, large):
                self._exact_refusal(
                    _invoke([*f.pack(), "--init", str(path)], f.fake_audit),
                    "expected a bounded nonempty regular file",
                )
            alias = f.root / "symlink-directory-do-not-echo"
            alias.symlink_to(f.root, target_is_directory=True)
            self._exact_refusal(
                _invoke([*f.pack(), "--init", str(alias / f.init.name)], f.fake_audit),
                "path must use existing non-symlink directories",
            )
            for output, reason in (
                ("relative-do-not-echo.img", "output path must be absolute"),
                (
                    str(alias / f.image.name),
                    "path must use existing non-symlink directories",
                ),
                (
                    str(_HERE / "never-created.img"),
                    "output must be outside the repository",
                ),
            ):
                self._exact_refusal(
                    _invoke([*f.pack(), "--output", output], f.fake_audit), reason
                )
            self.assertFalse(f.image.exists())
            _run(f.pack(), f.fake_audit)
            before = f.image.read_bytes()
            extraction = f.root / "existing-extraction"
            extraction.mkdir(mode=0o700)
            self._refused(
                _invoke([*f.verify(), "--extract-to", str(extraction)], f.fake_audit)
            )
            self.assertEqual(list(extraction.iterdir()), [])
            self.assertEqual(f.image.read_bytes(), before)

    def test_malformed_inputs_and_untrusted_bridge_diagnostics_are_redacted(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))

            def truncated(_: int) -> object:
                raise EOFError("do-not-echo")

            self._refused(_invoke(f.pack(), truncated), "end-of-stream")
            for data, reason in (
                (_dtb()[:-1], "complete v17 FDT"),
                (_dtb(b"\xff"), "ascii"),
                (_dtb(status=b"okay"), "disallowed"),
            ):
                f.files[_DTB] = data
                (f.bundle / _DTB).write_bytes(data)
                self._refused(_invoke(f.pack(), f.fake_audit), reason)
            f.init.write_bytes(_elf(b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1"))
            self._refused(_invoke(f.pack(), f.fake_audit), "QEMU fixture")
            for result in (
                _engine.EngineResult(
                    1,
                    b'{"protocol":"frico.boot-image.bridge.v1","stop_code":"do-not-echo"}',
                ),
                _engine.EngineResult(
                    0, b'{"protocol":"wrong","result":{"path":"do-not-echo"}}'
                ),
                _engine.EngineResult(
                    0,
                    b'{"protocol":"frico.boot-image.bridge.v1","result":{"verified":true}}',
                ),
            ):
                with patch.object(_bridge, "run_engine", return_value=result):
                    self._refused(
                        _invoke(f.pack(), f.fake_audit), "unavailable or incompatible"
                    )
            self.assertFalse(f.image.exists())

    def test_native_stdin_is_bounded_and_fails_closed(self) -> None:
        binary = _PAIRED_BINARY
        for bad in (
            bytes(129 * 1024),
            b'{"protocol":"do-not-echo","protocol":"frico.boot-image.bridge.v1"}',
        ):
            result = subprocess.run(
                [binary, "python-v1"],
                input=bad,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, b"")
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "protocol": "frico.boot-image.bridge.v1",
                    "stop_code": "BRIDGE_REQUEST",
                },
            )

    def test_native_bridge_rejects_bad_receipts_in_complete_requests(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            with patch.object(
                _bridge, "run_engine", wraps=_bridge.run_engine
            ) as launch:
                _run(f.pack(), f.fake_audit)
            call = launch.call_args
            assert call is not None
            request = bytes(call.kwargs["payload"])
            f.image.unlink()
            for data, code in (
                (
                    request.replace(b'"verified":true', b'"verified":false'),
                    "AUDIT_RECEIPT",
                ),
                (
                    request.replace(
                        b'"verified":true', b'"verified":true,"verified":true'
                    ),
                    "BRIDGE_REQUEST",
                ),
                (request.replace(b'"Image.gz":', b'"other":'), "BRIDGE_REQUEST"),
                (
                    request.replace(
                        f.receipt()["sha256"]["Image.gz"].encode(), b"Z" * 64
                    ),
                    "AUDIT_RECEIPT",
                ),
            ):
                self.assertNotEqual(data, request)
                result = subprocess.run(
                    [_PAIRED_BINARY, "python-v1"],
                    input=data,
                    capture_output=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual((result.returncode, result.stderr), (1, b""))
                self.assertEqual(
                    json.loads(result.stdout),
                    {
                        "protocol": "frico.boot-image.bridge.v1",
                        "stop_code": code,
                    },
                )
            self.assertFalse(f.image.exists())


class RealAuditTests(unittest.TestCase):
    def test_real_audit_refuses_wrong_pin_and_unaudited_components(self) -> None:
        from bringup.kernel import phoenix_kernel

        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            record = f.bundle / "artifacts.json"
            for pin in ("0" * 40, phoenix_kernel.COMMIT):
                record.write_text(
                    json.dumps({"source_commit": pin, "sha256": f.receipt()["sha256"]}),
                    encoding="ascii",
                )
                with (
                    patch.object(
                        bootimg, "_load_audit", wraps=bootimg._load_audit
                    ) as audit,
                    patch.object(_bridge, "run_engine") as engine,
                ):
                    code, output, error = _invoke(f.pack())
                    self.assertEqual((code, output), (1, ""))
                    self.assertIn(
                        "kernel bundle audit did not verify the bundle", error
                    )
                    audit.assert_called_once()
                    engine.assert_not_called()
                expected = (
                    "wrong source pin"
                    if pin != phoenix_kernel.COMMIT
                    else "LLVM 21.1.8-resolved"
                )
                with self.assertRaisesRegex(phoenix_kernel.AuditError, expected):
                    phoenix_kernel.audit_bundle(f.bundle)
            self.assertFalse(f.image.exists())

    def test_real_cli_ignores_environment_receipt_and_rejects_unverified_bundle(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            receipt = f.root / "receipt-do-not-echo.json"
            receipt.write_text(json.dumps(f.receipt()), encoding="ascii")
            script = Path(bootimg.__file__).resolve()
            with patch.dict(os.environ, {"FRICO_BOOT_IMAGE_AUDIT": str(receipt)}):
                result = subprocess.run(
                    [sys.executable, "-B", "-I", script, *f.pack()],
                    capture_output=True,
                    check=False,
                    timeout=15,
                    text=True,
                )
            self.assertEqual(
                (result.returncode, result.stdout, result.stderr),
                (
                    1,
                    "",
                    "frico bootimg: kernel bundle audit did not verify the bundle\n",
                ),
            )
            self.assertFalse(f.image.exists())

    def test_real_audit_does_not_open_nonregular_members_for_read(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            (f.bundle / "Image").unlink()
            os.mkfifo(f.bundle / "Image")
            code, output, error = _invoke(f.pack())
            self.assertEqual((code, output), (1, ""))
            self.assertIn("kernel bundle audit did not verify", error)
            self.assertTrue(stat.S_ISFIFO((f.bundle / "Image").lstat().st_mode))
            self.assertFalse(f.image.exists())


if __name__ == "__main__":
    unittest.main()
