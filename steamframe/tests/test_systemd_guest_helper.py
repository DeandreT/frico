# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit tests for the locked static ARM64 Steam Frame smoke helper boundary."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import tempfile
from typing import TYPE_CHECKING
import unittest
from unittest.mock import patch

from frico_steamframe import _systemd_guest_helper, systemd_vm

if TYPE_CHECKING or __package__:
    from .fixtures import synthetic_static_aarch64_smoke_elf
    from .test_systemd_vm import _make_valid_fixture_manifest
else:
    from test_systemd_vm import _make_valid_fixture_manifest

    from tests.fixtures import synthetic_static_aarch64_smoke_elf


class SystemdGuestHelperBoundaryTests(unittest.TestCase):
    def test_validate_smoke_elf_accepts_static_aarch64_and_rejects_bad_images(
        self,
    ) -> None:
        valid = synthetic_static_aarch64_smoke_elf()
        _systemd_guest_helper._validate_smoke_elf(valid)

        # Mutate ELF header / program header fields that must fail closed.
        mutations = (
            ("wrong_machine_x86_64", 18, 62),
            ("shared_object_et_dyn", 16, 3),
            ("pt_dynamic_segment", 64, 2),
            ("pt_interp_segment", 64, 3),
            ("non_executable_pt_load", 68, 4),
            ("misaligned_entry", 24, 121),
            ("big_endian", 5, 2),
        )
        for label, offset, bad_byte in mutations:
            with self.subTest(case=label):
                mutated = bytearray(valid)
                mutated[offset] = bad_byte
                with self.assertRaises(systemd_vm.SystemdVmError):
                    _systemd_guest_helper._validate_smoke_elf(bytes(mutated))

        # Entry outside PT_LOAD virtual range.
        outside_entry = bytearray(valid)
        struct.pack_into("<Q", outside_entry, 24, 0x500000)
        with self.assertRaises(systemd_vm.SystemdVmError):
            _systemd_guest_helper._validate_smoke_elf(bytes(outside_entry))

        # Oversized binary beyond byte cap.
        oversized = bytearray(valid) + b"\x00" * _systemd_guest_helper._MAX_HELPER_BYTES
        with self.assertRaises(systemd_vm.SystemdVmError):
            _systemd_guest_helper._validate_smoke_elf(bytes(oversized))

        # Newly enforced header versions, ehsize, partial 4-byte entry, and non-ELF.
        extra_cases = (
            ("ident_version_0", 6, b"\x00"),
            ("e_version_0", 20, struct.pack("<I", 0)),
            ("ehsize_60", 52, struct.pack("<H", 60)),
            ("partial_4byte_entry", 96, struct.pack("<Q", 122)),
        )
        for label, offset, patch_bytes in extra_cases:
            with self.subTest(case=label):
                mutated = bytearray(valid)
                mutated[offset : offset + len(patch_bytes)] = patch_bytes
                with self.assertRaises(systemd_vm.SystemdVmError):
                    _systemd_guest_helper._validate_smoke_elf(bytes(mutated))
        with self.assertRaises(systemd_vm.SystemdVmError):
            _systemd_guest_helper._validate_smoke_elf(b"#!/bin/sh\n" * 8)

        # Missing paired engine fails closed cleanly without Python fallback.
        with (
            patch.dict(os.environ, FRICO_RS_BIN="/nonexistent/frico-rs"),
            self.assertRaisesRegex(
                systemd_vm.SystemdVmError,
                "offline Rust artifact engine is unavailable or incompatible",
            ),
        ):
            _systemd_guest_helper._validate_smoke_elf(valid)

    def test_unit_builder_validates_helper_elf_and_rejects_invalid_bytes(self) -> None:
        with (
            patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                return_value=b"#!/usr/bin/bash\necho nope\n",
            ),
            self.assertRaises(systemd_vm.SystemdVmError),
        ):
            systemd_vm.build_frico_systemd_unit_entries()

    def test_no_arbitrary_executable_override_and_rejects_in_repo_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "frico-steamframe-smoke"
            fake_bin.write_bytes(synthetic_static_aarch64_smoke_elf())
            fake_bin.chmod(0o700)
            with (
                patch.dict(
                    os.environ,
                    {
                        "FRICO_STEAMFRAME_SMOKE_BIN": str(fake_bin),
                        "FRICO_GUEST_SMOKE_BIN": str(fake_bin),
                    },
                ),
                patch.object(_systemd_guest_helper.shutil, "which", return_value=None),
                self.assertRaisesRegex(
                    systemd_vm.SystemdVmError, "Cached nightly Cargo"
                ),
            ):
                _systemd_guest_helper._build_steamframe_smoke_helper()

        with (
            patch.object(
                _systemd_guest_helper.shutil, "which", return_value="/usr/bin/cargo"
            ),
            self.assertRaisesRegex(systemd_vm.SystemdVmError, "outside the repository"),
        ):
            _systemd_guest_helper._build_steamframe_smoke_helper(
                _systemd_guest_helper._CRATE
            )

    def test_non_smoke_and_preflight_paths_never_invoke_helper_builder(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path, inputs_dir = _make_valid_fixture_manifest(
                root, include_kernel_file=True
            )
            manifest = systemd_vm.load_systemd_manifest(manifest_path)
            with patch.object(
                _systemd_guest_helper,
                "_build_steamframe_smoke_helper",
                side_effect=AssertionError("non-smoke path invoked helper build"),
            ) as build:
                ver = systemd_vm.verify_systemd_inputs(manifest, inputs_dir)
                self.assertTrue(ver.passed, ver.errors)
                extracted, digests = systemd_vm.collect_systemd_userspace_entries(
                    manifest, inputs_dir
                )
                self.assertTrue(extracted)
                self.assertTrue(digests)
                clean_entries = systemd_vm.verified_systemd_guest_entries(
                    manifest,
                    inputs_dir,
                    include_smoke_units=False,
                    include_test_machine_id=False,
                )
                self.assertFalse(
                    any(
                        e.path == systemd_vm.FRICO_SMOKE_HELPER_RELPATH
                        for e in clean_entries
                    )
                )
                build.assert_not_called()

    def test_unit_files_keep_exact_ordering_and_poweroff_contract(self) -> None:
        self.assertIn(
            "Wants=frico-steamframe-ok.service frico-steamframe-deliberate-fail.service frico-steamframe-report.service",
            systemd_vm.FRICO_SMOKE_TARGET,
        )
        self.assertIn(
            "ExecStart=/usr/libexec/frico/frico-steamframe-smoke ok",
            systemd_vm.FRICO_OK_SERVICE,
        )
        self.assertIn("RemainAfterExit=yes", systemd_vm.FRICO_OK_SERVICE)
        self.assertIn(
            "ExecStart=/usr/libexec/frico/frico-steamframe-smoke fail",
            systemd_vm.FRICO_FAIL_SERVICE,
        )
        self.assertIn(
            "After=basic.target frico-steamframe-ok.service",
            systemd_vm.FRICO_FAIL_SERVICE,
        )
        self.assertIn(
            "ExecStart=/usr/libexec/frico/frico-steamframe-smoke report",
            systemd_vm.FRICO_REPORT_SERVICE,
        )
        self.assertIn(
            "After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service",
            systemd_vm.FRICO_REPORT_SERVICE,
        )
        self.assertIn("SuccessAction=poweroff", systemd_vm.FRICO_REPORT_SERVICE)
        self.assertIn("FailureAction=poweroff", systemd_vm.FRICO_REPORT_SERVICE)
        self.assertFalse(hasattr(systemd_vm, "FRICO_OK_SCRIPT"))
        self.assertFalse(hasattr(systemd_vm, "FRICO_FAIL_SCRIPT"))
        self.assertFalse(hasattr(systemd_vm, "FRICO_REPORT_SCRIPT"))


if __name__ == "__main__":
    unittest.main()
