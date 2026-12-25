# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Genuine offline cross-build determinism and ARM64 CLI proof for frico-steamframe-smoke."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import TYPE_CHECKING
import unittest

from frico_steamframe import _systemd_guest_helper, systemd_vm

if TYPE_CHECKING or __package__:
    from .test_systemd_vm import _make_valid_fixture_manifest
else:
    from test_systemd_vm import _make_valid_fixture_manifest


class GuestSmokeRealBuildTests(unittest.TestCase):
    def test_real_offline_aarch64_build_is_deterministic_and_runs_under_qemu_user(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="sf-smoke-build-a-") as dir_a,
            tempfile.TemporaryDirectory(prefix="sf-smoke-build-b-") as dir_b,
            tempfile.TemporaryDirectory(prefix="sf-smoke-initrd-") as dir_c,
        ):
            elf_a = _systemd_guest_helper._build_steamframe_smoke_helper(Path(dir_a))
            elf_b = _systemd_guest_helper._build_steamframe_smoke_helper(Path(dir_b))
            self.assertEqual(elf_a, elf_b)
            _systemd_guest_helper._validate_smoke_elf(elf_a)

            # Verify deterministic initramfs packaging with the real cross-compiled ELF.
            root = Path(dir_c)
            manifest_path, inputs_dir = _make_valid_fixture_manifest(
                root, include_kernel_file=True
            )
            manifest = systemd_vm.load_systemd_manifest(manifest_path)
            rep1 = systemd_vm.build_systemd_initramfs(
                manifest, inputs_dir, root / "one.cpio.gz"
            )
            rep2 = systemd_vm.build_systemd_initramfs(
                manifest, inputs_dir, root / "two.cpio.gz"
            )
            self.assertEqual(rep1.sha256, rep2.sha256)
            self.assertIn(systemd_vm.FRICO_SMOKE_HELPER_RELPATH, rep1.frico_unit_files)

            qemu_user = shutil.which("qemu-aarch64")
            self.assertIsNotNone(qemu_user, "qemu-aarch64 required for ARM64 CLI proof")
            assert qemu_user is not None
            binary = root / "frico-steamframe-smoke"
            binary.write_bytes(elf_a)
            binary.chmod(0o500)
            self.assertEqual(
                hashlib.sha256(binary.read_bytes()).hexdigest(),
                hashlib.sha256(elf_b).hexdigest(),
            )

            fail_run = subprocess.run(
                [qemu_user, str(binary), "fail"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(fail_run.returncode, 42)
            self.assertEqual(
                fail_run.stdout,
                "FRICO_SF_FAIL_SERVICE_RAN=1\nFRICO_SF_FAIL_SERVICE_INTENDED_RC=42\n",
            )
            self.assertEqual(fail_run.stderr, "")

            for bad_args in ([], ["unknown"], ["ok", "extra"], ["--help"]):
                with self.subTest(args=bad_args):
                    bad_run = subprocess.run(
                        [qemu_user, str(binary), *bad_args],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertNotEqual(bad_run.returncode, 0)
                    self.assertEqual(bad_run.stdout, "")


if __name__ == "__main__":
    unittest.main()
