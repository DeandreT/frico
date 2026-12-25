# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Focused regression tests for Rust-authoritative static ARM64 ELF validation across VM adapters."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import (
    _boot_probe_init,
    _guest_gamescope_init,
    _joint_probe_bin,
    _native_boot_init,
    guest_compose,
    guest_gamescope,
    guest_xr,
    guest_xr_visible,
)
from frico_vm._ext4_root_contract import Ext4RootError
from frico_vm._native_boot_contract import NativeBootError


def _make_static_elf(
    *, elf_type: int = 2, entry: int = 0x400078, size: int = 128
) -> bytearray:
    total = max(size, 120)
    image = bytearray(total)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        elf_type,
        183,
        1,
        entry,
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
        "<IIQQQQQQ", image, 64, 1, 5, 0, 0x400000, 0x400000, total, total, 4096
    )
    return image


class VmStaticElfBridgeTests(unittest.TestCase):
    def test_all_exec_adapters_enforce_strict_headers_caps_and_engine_presence(
        self,
    ) -> None:
        adapters = (
            (
                "native_boot_init",
                _native_boot_init._validate_init_elf,
                NativeBootError,
                None,
                2 * 1024 * 1024,
                None,
            ),
            (
                "boot_probe_init",
                _boot_probe_init._validate_init_elf,
                _boot_probe_init.BootProbeInitError,
                None,
                2 * 1024 * 1024,
                None,
            ),
            (
                "guest_compose",
                guest_compose._validate_compose_init_elf,
                guest_compose.ComposeError,
                "^init_not_static_aarch64$",
                4 * 1024 * 1024,
                "^artifact_engine_unavailable$",
            ),
            (
                "guest_gamescope_init",
                _guest_gamescope_init.validate_init_elf,
                _guest_gamescope_init.GuestGamescopeInitError,
                None,
                2 * 1024 * 1024,
                None,
            ),
            (
                "joint_probe",
                _joint_probe_bin._validate_joint_probe_elf,
                Ext4RootError,
                None,
                2 * 1024 * 1024,
                None,
            ),
            (
                "guest_xr",
                guest_xr._validate_supervisor_elf,
                guest_xr.GuestXRError,
                None,
                512 * 1024,
                None,
            ),
            (
                "guest_xr_visible",
                guest_xr_visible.validate_supervisor_elf,
                guest_xr_visible.SmokeError,
                "^supervisor_not_static_aarch64$",
                2 * 1024 * 1024,
                "^input_or_fixture_error$",
            ),
        )
        valid = bytes(_make_static_elf())

        strict_bad: list[tuple[str, bytes]] = [
            ("et_dyn", bytes(_make_static_elf(elf_type=3))),
            ("non_elf_short", b"#!/bin/sh\n"),
            ("non_elf_long", b"#!/bin/sh\n" * 8),
            ("truncated_phdr", valid[:119]),
            ("truncated_load", valid[:-1]),
        ]
        for label, offset, patch_bytes in (
            ("ident_version_0", 6, b"\x00"),
            ("e_version_0", 20, struct.pack("<I", 0)),
            ("ehsize_60", 52, struct.pack("<H", 60)),
            ("phentsize_64", 54, struct.pack("<H", 64)),
            ("entry_zero", 24, struct.pack("<Q", 0)),
            ("entry_unaligned", 24, struct.pack("<Q", 0x400079)),
            ("partial_4byte_entry", 96, struct.pack("<Q", 122)),
            ("filesz_gt_memsz", 104, struct.pack("<Q", 120)),
        ):
            mutated = bytearray(valid)
            mutated[offset : offset + len(patch_bytes)] = patch_bytes
            strict_bad.append((label, bytes(mutated)))

        for name, validator, exc_type, bad_regex, cap, unavail_regex in adapters:
            with self.subTest(adapter=name):
                validator(valid)
                for label, payload in strict_bad:
                    with self.subTest(adapter=name, case=label):
                        if bad_regex is not None:
                            with self.assertRaisesRegex(exc_type, bad_regex):
                                validator(payload)
                        else:
                            with self.assertRaises(exc_type) as raised:
                                validator(payload)
                            if name == "guest_gamescope_init":
                                assert isinstance(
                                    raised.exception,
                                    _guest_gamescope_init.GuestGamescopeInitError,
                                )
                                self.assertEqual(
                                    raised.exception.code,
                                    "guest_init_not_static_aarch64",
                                )

                oversized = bytes(_make_static_elf(size=cap)) + b"\x00"
                if bad_regex is not None:
                    with self.assertRaisesRegex(exc_type, bad_regex):
                        validator(oversized)
                else:
                    with self.assertRaises(exc_type) as raised:
                        validator(oversized)
                    if name == "guest_gamescope_init":
                        assert isinstance(
                            raised.exception,
                            _guest_gamescope_init.GuestGamescopeInitError,
                        )
                        self.assertEqual(
                            raised.exception.code, "guest_init_not_static_aarch64"
                        )

                with patch.dict(os.environ, FRICO_RS_BIN="/nonexistent/frico-rs"):
                    if unavail_regex is not None:
                        with self.assertRaisesRegex(exc_type, unavail_regex):
                            validator(valid)
                    else:
                        with self.assertRaises(exc_type) as raised:
                            validator(valid)
                        if name == "guest_gamescope_init":
                            assert isinstance(
                                raised.exception,
                                _guest_gamescope_init.GuestGamescopeInitError,
                            )
                            self.assertEqual(
                                raised.exception.code, "input_or_fixture_error"
                            )

    def test_gamescope_guest_run_preserves_digest_before_static_elf_check_and_rejects_forged_bridge(
        self,
    ) -> None:
        from frico_system import native_boundary

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "guest-gamescope"
            static_pie = bytes(_make_static_elf(elf_type=3))
            path.write_bytes(static_pie)
            pin = hashlib.sha256(static_pie).hexdigest()

            # Streaming digest failure happens before static-ELF validation.
            with (
                patch.object(
                    guest_gamescope,
                    "verify_static_aarch64_elf",
                    side_effect=AssertionError(
                        "ELF check ran before digest verification"
                    ),
                ),
                self.assertRaisesRegex(
                    guest_gamescope.SmokeError, "^guest_run_digest$"
                ),
            ):
                guest_gamescope.read_guest_run(path, "0" * 64)

            # Forged success response from the bridge fails closed as input_or_fixture_error.
            forged = (
                0,
                b'{"protocol":"frico.artifact.bridge.v1","result":'
                b'{"role":"gamescope_guest_run","bytes":128,"elf_type":3,'
                b'"entry":4194424,"sha256":"' + b"0" * 64 + b'"}}',
            )
            with (
                patch.object(native_boundary, "_run_request", return_value=forged),
                self.assertRaisesRegex(
                    guest_gamescope.SmokeError, "^input_or_fixture_error$"
                ),
            ):
                guest_gamescope.read_guest_run(path, pin)


if __name__ == "__main__":
    unittest.main()
