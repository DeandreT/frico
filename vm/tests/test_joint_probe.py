# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fast offline boundary unit tests for the static ARM64 joint Steam Frame probe."""

from __future__ import annotations

import inspect
import os
from pathlib import Path
import stat
import struct
import tempfile
from typing import cast
import unittest
from unittest.mock import patch

from frico_vm import _joint_probe_bin
from frico_vm._ext4_root_contract import Ext4RootError
from frico_vm._ext4_root_probe import (
    FRICO_JOINT_PROBE_SERVICE,
    build_frico_joint_systemd_entries,
    render_steamframe_joint_probe_script,
)
from frico_vm._joint_probe_bin import (
    JOINT_PROBE_BIN_PATH,
    JOINT_PROBE_OPTIONS_PATH,
    _build_joint_probe_bin,
    _validate_joint_probe_elf,
    encode_joint_probe_options,
)
from frico_vm.manifest import (
    ELF_CLASS_64,
    ELF_DATA_LSB,
    ELF_MACHINE_AARCH64,
    ELF_MAGIC,
)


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


class JointProbeBoundaryTests(unittest.TestCase):
    def test_options_encoding_and_refusals(self) -> None:
        self.assertEqual(
            encode_joint_probe_options(enable_xr=False),
            b"FRICOJP1\x00\x00",
        )
        self.assertEqual(
            encode_joint_probe_options(enable_xr=True, mock_profile="steam_frame_ref"),
            b"FRICOJP1\x01\x0fsteam_frame_ref",
        )
        self.assertEqual(
            encode_joint_probe_options(
                enable_xr=True,
                mock_profile="steam_frame_ref",
                enable_driver_smoke=True,
            ),
            b"FRICOJP1\x03\x0fsteam_frame_ref",
        )
        with self.assertRaises(Ext4RootError):
            encode_joint_probe_options(enable_xr=False, enable_driver_smoke=True)
        with self.assertRaises(Ext4RootError):
            encode_joint_probe_options(enable_xr=False, mock_profile="steam_frame_ref")
        for bad_profile in (
            None,
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "bad space",
            "x" * 65,
        ):
            with (
                self.subTest(bad_profile=bad_profile),
                self.assertRaises(Ext4RootError),
            ):
                encode_joint_probe_options(
                    enable_xr=True,
                    mock_profile=cast("str", bad_profile),
                )
        with self.assertRaises(Ext4RootError):
            encode_joint_probe_options(enable_xr=cast("bool", 1))

    def test_validate_joint_probe_elf_accepts_static_and_rejects_bad_images(
        self,
    ) -> None:
        valid = _synthetic_static_elf()
        _validate_joint_probe_elf(valid)

        # Foreign arch (x86_64=62), ET_DYN (3), PT_DYNAMIC (2), PT_INTERP (3),
        # non-exec load flags (4), unaligned entry (121)
        for offset, value in ((18, 62), (16, 3), (64, 2), (64, 3), (68, 4), (24, 121)):
            mutated = bytearray(valid)
            mutated[offset] = value
            with (
                self.subTest(offset=offset, value=value),
                self.assertRaises(Ext4RootError),
            ):
                _validate_joint_probe_elf(bytes(mutated))

        with self.assertRaises(Ext4RootError):
            _validate_joint_probe_elf(b"#!/usr/bin/bash\necho hi\n")

    def test_service_wiring_rejects_bad_elf_and_never_falls_back_to_shell(self) -> None:
        self.assertIn(f"ExecStart=/{JOINT_PROBE_BIN_PATH}", FRICO_JOINT_PROBE_SERVICE)
        self.assertNotIn(".sh", FRICO_JOINT_PROBE_SERVICE)

        with (
            patch.object(
                _joint_probe_bin, "_build_joint_probe_bin", return_value=b"#!/bin/sh\n"
            ),
            self.assertRaises(Ext4RootError),
        ):
            build_frico_joint_systemd_entries(enable_xr=False)

        with patch.object(
            _joint_probe_bin,
            "_build_joint_probe_bin",
            return_value=_synthetic_static_elf(),
        ) as builder:
            with self.assertRaises(Ext4RootError):
                build_frico_joint_systemd_entries(
                    enable_xr=False, enable_driver_smoke=True
                )
            builder.assert_not_called()

            entries = build_frico_joint_systemd_entries(enable_xr=False)
            builder.assert_called_once()

        by_path = {entry.path: entry for entry in entries}
        self.assertEqual(by_path[JOINT_PROBE_BIN_PATH].mode, stat.S_IFREG | 0o755)
        self.assertEqual(by_path[JOINT_PROBE_OPTIONS_PATH].mode, stat.S_IFREG | 0o400)
        self.assertEqual(by_path[JOINT_PROBE_OPTIONS_PATH].data, b"FRICOJP1\x00\x00")
        self.assertNotIn("usr/libexec/frico/frico-vm-joint-probe.sh", by_path)

        with self.assertRaises(Ext4RootError):
            render_steamframe_joint_probe_script(enable_xr=False)

    def test_no_arbitrary_executable_override_and_rejects_in_repo_scratch(self) -> None:
        sig = inspect.signature(build_frico_joint_systemd_entries)
        for forbidden in ("helper_bin", "probe_bin", "binary_path", "exe_path"):
            self.assertNotIn(forbidden, sig.parameters)

        repo_dir = Path(__file__).resolve().parents[1]
        with self.assertRaises(Ext4RootError):
            _build_joint_probe_bin(scratch=repo_dir)

        with tempfile.TemporaryDirectory() as td:
            bad_file = Path(td) / "not-a-dir"
            bad_file.write_bytes(b"x")
            with self.assertRaises(Ext4RootError):
                _build_joint_probe_bin(scratch=bad_file)

        # Ensure TMPDIR inside repo is also rejected before launching cargo.
        with (
            patch.object(_joint_probe_bin.subprocess, "Popen") as popen_mock,
            patch.dict(os.environ, {"TMPDIR": str(repo_dir)}),
        ):
            with self.assertRaises(Ext4RootError):
                _build_joint_probe_bin(scratch=None)
            popen_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
