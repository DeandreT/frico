# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit tests for the static ARM64 boot-probe init builder, options, and console parity."""

from __future__ import annotations

from dataclasses import replace
import gzip
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import ext4_root as ext4_root_mod
from frico_vm import initramfs as initramfs_mod
from frico_vm._boot_probe_init import (
    BOOT_PROBE_OPTIONS_NAME,
    BootProbeInitError,
    _validate_init_elf,
    encode_boot_probe_options,
)
from frico_vm.manifest import (
    DEFAULT_MANIFEST_PATH,
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
    MemberDigestSpec,
    load_manifest,
)
from frico_vm.runner import evaluate_guest_console, parse_guest_console

if __package__:
    from . import test_initramfs as _initramfs_tests
else:
    import test_initramfs as _initramfs_tests


def _synthetic_static_elf() -> bytes:
    image = bytearray(128)
    image[0:4] = ELF_MAGIC
    image[4] = ELF_CLASS_64
    image[5] = ELF_DATA_LSB
    image[6] = 1
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        2,
        ELF_MACHINE_AARCH64,
        1,
        0x400000,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, 128, 128, 4096
    )
    return bytes(image)


def _load_kv_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class BootProbeInitTests(unittest.TestCase):
    def test_options_encoding_and_cross_mode_refusals(self) -> None:
        self.assertEqual(
            encode_boot_probe_options(expect_ext4_root=False, enable_xr=False),
            b"FRICOBP1\x00\x00",
        )
        self.assertEqual(
            encode_boot_probe_options(expect_ext4_root=True, enable_xr=False),
            b"FRICOBP1\x01\x00",
        )
        self.assertEqual(
            encode_boot_probe_options(
                expect_ext4_root=False, enable_xr=True, mock_profile="steam_frame_ref"
            ),
            b"FRICOBP1\x02\x0fsteam_frame_ref",
        )
        self.assertEqual(
            encode_boot_probe_options(
                expect_ext4_root=True, enable_xr=True, mock_profile="steam_frame_ref"
            ),
            b"FRICOBP1\x03\x0fsteam_frame_ref",
        )

        # Cross-mode and malformed profile refusals
        with self.assertRaises(BootProbeInitError):
            encode_boot_probe_options(
                expect_ext4_root=False, enable_xr=False, mock_profile="steam_frame_ref"
            )
        for bad_profile in (
            None,
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "bad space",
            "bad\nline",
            "x" * 65,
        ):
            with (
                self.subTest(bad_profile=bad_profile),
                self.assertRaises(BootProbeInitError),
            ):
                encode_boot_probe_options(
                    expect_ext4_root=False,
                    enable_xr=True,
                    mock_profile=bad_profile,  # type: ignore[arg-type]
                )
        with self.assertRaises(BootProbeInitError):
            encode_boot_probe_options(expect_ext4_root=1)  # type: ignore[arg-type]

    def test_validate_init_elf_accepts_static_and_rejects_invalid_headers(self) -> None:
        valid = _synthetic_static_elf()
        _validate_init_elf(valid)

        # Foreign arch (x86_64=62), ET_DYN (3), PT_DYNAMIC (2), PT_INTERP (3),
        # non-exec load flags (4), unaligned entry (121)
        for offset, value in ((18, 62), (16, 3), (64, 2), (64, 3), (68, 4), (24, 121)):
            mutated = bytearray(valid)
            mutated[offset] = value
            with (
                self.subTest(offset=offset, value=value),
                self.assertRaises(BootProbeInitError),
            ):
                _validate_init_elf(bytes(mutated))

        with self.assertRaises(BootProbeInitError):
            _validate_init_elf(b"#!/usr/bin/bash\n")

    def test_builder_errors_propagate_cleanly_and_custom_init_script_bypasses_rust_build(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, mpath, _, _ = (
                _initramfs_tests.InitramfsTests()._build_synthetic_fixture(root)
            )
            manifest = load_manifest(mpath)

            with (
                patch.object(
                    initramfs_mod,
                    "_build_boot_probe_init",
                    side_effect=BootProbeInitError("simulated cargo refusal"),
                ),
                self.assertRaisesRegex(
                    initramfs_mod.InitramfsError, "simulated cargo refusal"
                ),
            ):
                initramfs_mod.build_initramfs(manifest, inputs, root / "fail.cpio.gz")
            self.assertFalse((root / "fail.cpio.gz").exists())

            # Explicit init_script override still stages custom script without building Rust or writing options
            with patch.object(initramfs_mod, "_build_boot_probe_init") as build_init:
                initramfs_mod.build_initramfs(
                    manifest,
                    inputs,
                    root / "custom.cpio.gz",
                    init_script="#!/bin/sh\necho custom\n",
                )
            build_init.assert_not_called()
            parsed = _initramfs_tests._parse_cpio_newc(
                gzip.decompress((root / "custom.cpio.gz").read_bytes())
            )
            self.assertEqual(parsed["init"][0], stat.S_IFREG | 0o755)
            self.assertEqual(parsed["init"][1], b"#!/bin/sh\necho custom\n")
            self.assertNotIn(BOOT_PROBE_OPTIONS_NAME, parsed)

            # No legacy shell templates remain in initramfs or ext4_root
            self.assertFalse(hasattr(initramfs_mod, "GUEST_INIT_SCRIPT"))
            self.assertFalse(hasattr(initramfs_mod, "render_guest_init_script"))
            self.assertFalse(hasattr(ext4_root_mod, "render_guest_init_script"))

    def test_real_rust_transcripts_pass_unchanged_host_evaluator(self) -> None:
        raw_dir = os.environ.get("FRICO_BOOT_PROBE_TRANSCRIPT_DIR")
        if not raw_dir:
            self.skipTest("FRICO_BOOT_PROBE_TRANSCRIPT_DIR not set")
        tdir = Path(raw_dir)
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)

        # 1. Baseline initramfs transcript from compiled ARM64 boot-probe-init
        base_console = (tdir / "baseline.console").read_text(
            encoding="utf-8"
        ) + "\nreboot: Power down\n"
        base_digests = _load_kv_file(tdir / "baseline.digests")
        base_manifest = replace(
            manifest,
            expected_member_digests={
                path: MemberDigestSpec(
                    path=path,
                    sha256=base_digests[key],
                    elf_build_id=None,
                    require_aarch64_elf=False,
                )
                for path, key in (
                    ("usr/bin/bash", "bash"),
                    ("usr/lib/libc.so.6", "libc"),
                    ("usr/lib/ld-linux-aarch64.so.1", "ldso"),
                    ("usr/bin/busybox", "busybox"),
                )
            },
        )
        parsed_base = parse_guest_console(base_console)
        checks_base, failures_base, _, _ = evaluate_guest_console(
            base_manifest,
            parsed_base,
            nonce="nonce-base-1",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
        )
        self.assertEqual(failures_base, (), f"baseline failures: {failures_base}")
        self.assertTrue(all(checks_base.values()), checks_base)

        # 2. Standalone ext4 + XR transcript from compiled ARM64 boot-probe-init
        ext4_console = (tdir / "ext4_xr.console").read_text(
            encoding="utf-8"
        ) + "\nreboot: Power down\n"
        ext4_digests = _load_kv_file(tdir / "ext4_xr.digests")
        assert manifest.ext4_profile is not None and manifest.xr_profile is not None
        ext4_manifest = replace(
            manifest,
            expected_member_digests={
                path: MemberDigestSpec(
                    path=path,
                    sha256=ext4_digests[path],
                    elf_build_id=None,
                    require_aarch64_elf=False,
                )
                for path in (
                    "usr/bin/bash",
                    "usr/lib/libc.so.6",
                    "usr/lib/ld-linux-aarch64.so.1",
                    "usr/bin/busybox",
                )
            },
            ext4_profile=replace(
                manifest.ext4_profile,
                expected_member_digests={
                    path: MemberDigestSpec(
                        path=path,
                        sha256=ext4_digests[path],
                        elf_build_id=None,
                        require_aarch64_elf=False,
                    )
                    for path in (
                        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
                        "etc/sysctl.d/50-pico4-memory.conf",
                        "usr/lib/systemd/system-preset/50-pico4-base.preset",
                    )
                },
            ),
            xr_profile=replace(
                manifest.xr_profile,
                expected_member_digests={
                    path: MemberDigestSpec(
                        path=path,
                        sha256=ext4_digests[path],
                        elf_build_id=None,
                        require_aarch64_elf=False,
                    )
                    for path in (
                        "usr/lib/libopenxr_loader.so.1.1.53",
                        "usr/lib/libjsoncpp.so.26",
                        "usr/lib/libstdc++.so.6.0.34",
                        "usr/lib/libgcc_s.so.1",
                        "usr/lib/libm.so.6",
                        "usr/lib/libdl.so.2",
                    )
                },
            ),
        )
        parsed_ext4 = parse_guest_console(ext4_console)
        checks_ext4, failures_ext4, _, _ = evaluate_guest_console(
            ext4_manifest,
            parsed_ext4,
            nonce="ext4-xr-ok",
            handshake_sent=True,
            qemu_exit_code=0,
            timed_out=False,
            kernel_profile="phoenix-7.2-15",
            expect_xr=True,
            expect_ext4_root=True,
            ext4_sha256_before="a" * 64,
            ext4_sha256_after="a" * 64,
            expected_xr_fixture_digests={
                "usr/bin/frico-xr-probe": ext4_digests["usr/bin/frico-xr-probe"],
                "usr/lib/libfrico_mock_openxr_runtime.so": ext4_digests[
                    "usr/lib/libfrico_mock_openxr_runtime.so"
                ],
            },
        )
        self.assertEqual(failures_ext4, (), f"ext4+xr failures: {failures_ext4}")
        self.assertTrue(all(checks_ext4.values()), checks_ext4)


if __name__ == "__main__":
    unittest.main()
