# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit tests for opt-in curated user-audio host orchestration."""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path
import struct
import tempfile
from typing import cast
import unittest
from unittest.mock import patch

from frico_vm._user_audio_contract import (
    CLIENT_ARCHIVE_PATH,
    FLAG,
    NEGATIVE_POLICY,
    POLICY,
    WORKER_ARCHIVE_PATH,
)
from frico_vm.curated_boot_driver import (
    KERNEL_CMDLINE,
    _build_trusted_guest_artifacts,
    build_curated_boot_qemu_command,
)
from frico_vm.curated_boot_fixture import CuratedFixtureSelection, FixtureError
from frico_vm.curated_boot_user_audio import (
    UserAudioError,
    assemble_user_audio_fragment,
)


def _minimal_aarch64_elf(payload: bytes = b"") -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", header, 16, 3, 183, 1)  # ET_DYN, EM_AARCH64, EV_CURRENT
    struct.pack_into("<H", header, 52, 64)
    return bytes(header) + payload


def _parse_cpio_newc(data: bytes) -> dict[str, tuple[int, bytes]]:
    entries: dict[str, tuple[int, bytes]] = {}
    offset = 0
    while offset < len(data):
        magic = data[offset : offset + 6]
        assert magic == b"070701", f"unexpected cpio magic: {magic!r}"
        mode = int(data[offset + 14 : offset + 22], 16)
        filesize = int(data[offset + 54 : offset + 62], 16)
        namesize = int(data[offset + 94 : offset + 102], 16)
        name_start = offset + 110
        name = data[name_start : name_start + namesize - 1].decode("ascii")
        body_start = (name_start + namesize + 3) & ~3
        body = data[body_start : body_start + filesize]
        offset = (body_start + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, body)
    return entries


class TestCuratedBootUserAudio(unittest.TestCase):
    def test_audio_fragment_contains_exact_positive_and_negative_entries(self) -> None:
        client = _minimal_aarch64_elf(b"client")
        witness = _minimal_aarch64_elf(b"witness")
        expected_sha = hashlib.sha256(client).hexdigest()

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            pos_path = tmp / "pos.cpio.gz"
            sha = assemble_user_audio_fragment(
                pos_path, client_bytes=client, witness_bytes=witness, negative=False
            )
            self.assertEqual(sha, expected_sha)
            self.assertEqual(pos_path.stat().st_mode & 0o777, 0o400)
            pos_entries = _parse_cpio_newc(gzip.decompress(pos_path.read_bytes()))
            self.assertEqual(
                set(pos_entries),
                {FLAG, "user-audio", CLIENT_ARCHIVE_PATH, WORKER_ARCHIVE_PATH},
            )
            self.assertEqual(pos_entries[FLAG][0] & 0o7777, 0o400)
            self.assertEqual(pos_entries[FLAG][1], f"{POLICY}\n".encode("ascii"))
            self.assertEqual(pos_entries[CLIENT_ARCHIVE_PATH][0] & 0o7777, 0o555)
            self.assertEqual(pos_entries[CLIENT_ARCHIVE_PATH][1], client)
            self.assertEqual(pos_entries[WORKER_ARCHIVE_PATH][0] & 0o7777, 0o555)
            self.assertEqual(pos_entries[WORKER_ARCHIVE_PATH][1], witness)

            neg_path = tmp / "neg.cpio.gz"
            sha_neg = assemble_user_audio_fragment(
                neg_path, client_bytes=client, witness_bytes=witness, negative=True
            )
            self.assertEqual(sha_neg, expected_sha)
            neg_entries = _parse_cpio_newc(gzip.decompress(neg_path.read_bytes()))
            self.assertEqual(
                neg_entries[FLAG][1], f"{NEGATIVE_POLICY}\n".encode("ascii")
            )

    def test_audio_fragment_refuses_non_elf_oversized_and_existing_output(self) -> None:
        client = _minimal_aarch64_elf(b"client")
        witness = _minimal_aarch64_elf(b"witness")
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            with self.assertRaises(UserAudioError):
                assemble_user_audio_fragment(
                    tmp / "bad.cpio.gz",
                    client_bytes=b"not-an-elf",
                    witness_bytes=witness,
                    negative=False,
                )
            with self.assertRaises(UserAudioError):
                assemble_user_audio_fragment(
                    tmp / "huge.cpio.gz",
                    client_bytes=client + b"\x00" * (2 * 1024 * 1024),
                    witness_bytes=witness,
                    negative=False,
                )
            existing = tmp / "exists.cpio.gz"
            existing.write_bytes(b"old")
            with self.assertRaises(UserAudioError):
                assemble_user_audio_fragment(
                    existing,
                    client_bytes=client,
                    witness_bytes=witness,
                    negative=False,
                )

    def test_driver_enforces_mutual_exclusion_between_audio_and_graphics_xr(
        self,
    ) -> None:
        fake_sel = cast("CuratedFixtureSelection", object())

        def pin_fn(_witness: bytes) -> str:
            return "a" * 64

        with tempfile.TemporaryDirectory() as tmp_str:
            scratch = Path(tmp_str)
            with (
                patch("frico_vm.curated_boot_driver.verify_guest_source_bundle"),
                self.assertRaises(FixtureError) as ctx_gfx,
            ):
                _build_trusted_guest_artifacts(
                    fake_sel,
                    scratch=scratch,
                    user_graphics_manifest=pin_fn,
                    user_audio_client=pin_fn,
                )
            self.assertEqual(ctx_gfx.exception.code, "fixture_invalid")

            with (
                patch("frico_vm.curated_boot_driver.verify_guest_source_bundle"),
                self.assertRaises(FixtureError) as ctx_xr,
            ):
                _build_trusted_guest_artifacts(
                    fake_sel,
                    scratch=scratch,
                    user_graphics_manifest=pin_fn,
                    user_xr_manifest=pin_fn,
                    user_audio_client=pin_fn,
                )
            self.assertEqual(ctx_xr.exception.code, "fixture_invalid")

    def test_driver_combined_xr_audio_requires_explicit_opt_in_and_all_three_pins(
        self,
    ) -> None:
        fake_sel = cast("CuratedFixtureSelection", object())

        def pin_fn(_witness: bytes) -> str:
            return "a" * 64

        with tempfile.TemporaryDirectory() as tmp_str:
            scratch = Path(tmp_str)
            invalid_cases = (
                (None, None, None, True),
                (pin_fn, None, None, True),
                (pin_fn, pin_fn, None, True),
                (pin_fn, None, pin_fn, True),
                (None, pin_fn, pin_fn, True),
                (None, None, pin_fn, True),
                (pin_fn, pin_fn, pin_fn, cast("bool", 1)),
            )
            for gfx_fn, xr_fn, audio_fn, combined in invalid_cases:
                with (
                    self.subTest(
                        gfx=gfx_fn is not None,
                        xr=xr_fn is not None,
                        audio=audio_fn is not None,
                        combined=combined,
                    ),
                    patch(
                        "frico_vm.curated_boot_driver.verify_guest_source_bundle"
                    ) as verify_bundle,
                    self.assertRaises(FixtureError) as ctx,
                ):
                    _build_trusted_guest_artifacts(
                        fake_sel,
                        scratch=scratch,
                        user_graphics_manifest=gfx_fn,
                        user_xr_manifest=xr_fn,
                        user_audio_client=audio_fn,
                        user_xr_audio=combined,
                    )
                self.assertEqual(ctx.exception.code, "fixture_invalid")
                verify_bundle.assert_not_called()

            sentinel_err = RuntimeError("admitted_past_mode_gate")
            with (
                patch(
                    "frico_vm.curated_boot_driver.verify_guest_source_bundle",
                    side_effect=sentinel_err,
                ) as verify_bundle,
                self.assertRaisesRegex(RuntimeError, "^admitted_past_mode_gate$"),
            ):
                _build_trusted_guest_artifacts(
                    fake_sel,
                    scratch=scratch,
                    user_graphics_manifest=pin_fn,
                    user_xr_manifest=pin_fn,
                    user_audio_client=pin_fn,
                    user_xr_audio=True,
                )
            verify_bundle.assert_called_once()

    def test_plain_user_audio_qemu_command_keeps_768mib_and_no_hardware(self) -> None:
        with patch(
            "frico_vm.curated_boot_qemu._check_qemu_binary",
            return_value="/usr/bin/qemu-system-aarch64",
        ):
            cmd = build_curated_boot_qemu_command(
                kernel_image=Path("/tmp/Image"),
                initramfs=Path("/tmp/initramfs.cpio.gz"),
                volume_fd=9,
                user_graphics=False,
                user_xr=False,
            )
        self.assertEqual(cmd[0], "/usr/bin/qemu-system-aarch64")
        self.assertIn("768M", cmd)
        self.assertIn("-nic", cmd)
        self.assertIn("none", cmd)
        self.assertIn(KERNEL_CMDLINE, cmd)
        joined = " ".join(cmd)
        for forbidden in ("snd", "intel-hda", "virtio-sound", "virtio-gpu", "udmabuf"):
            self.assertNotIn(forbidden, joined)


if __name__ == "__main__":
    unittest.main()
