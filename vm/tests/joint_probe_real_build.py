# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Real offline static ARM64 build determinism and qemu-aarch64 proof for joint-probe."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from frico_vm._joint_probe_bin import _build_joint_probe_bin, _validate_joint_probe_elf


class JointProbeRealBuildTests(unittest.TestCase):
    def test_real_offline_aarch64_build_is_deterministic_and_runs_under_qemu_user(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="frico-jp-det-a-") as dir_a,
            tempfile.TemporaryDirectory(prefix="frico-jp-det-b-") as dir_b,
        ):
            elf_a = _build_joint_probe_bin(scratch=Path(dir_a))
            elf_b = _build_joint_probe_bin(scratch=Path(dir_b))
            _validate_joint_probe_elf(elf_a)
            self.assertEqual(
                hashlib.sha256(elf_a).hexdigest(),
                hashlib.sha256(elf_b).hexdigest(),
                "Two independent scratch builds must produce byte-identical static ARM64 ELFs",
            )

            qemu_user = shutil.which("qemu-aarch64")
            if qemu_user is None:
                self.skipTest("qemu-aarch64 not installed")

            bin_path = Path(dir_a) / "frico-vm-joint-probe"
            bin_path.write_bytes(elf_a)
            os.chmod(bin_path, 0o700)

            # Fixed role rejects any CLI arguments with exit 2 and no markers.
            bad_args = subprocess.run(
                [qemu_user, str(bin_path), "--unexpected"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(bad_args.returncode, 2)
            self.assertEqual(bad_args.stdout, b"")

            # Missing fixed options file under / fails closed with exit 18 and missing_options.
            no_opts = subprocess.run(
                [qemu_user, str(bin_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(no_opts.returncode, 18)
            out_text = no_opts.stdout.decode("utf-8", "replace")
            self.assertIn("FRICO_VM_OPTIONS_ERROR=missing_options\n", out_text)
            self.assertIn("FRICO_VM_RESULT=FAIL\n", out_text)
            self.assertIn("FRICO_VM_JOINT_SERVICE_RAN=1\n", out_text)


if __name__ == "__main__":
    unittest.main()
