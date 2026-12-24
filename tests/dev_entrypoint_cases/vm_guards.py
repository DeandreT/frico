# SPDX-License-Identifier: MIT
"""VmGuard developer entry-point cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from .fixtures import REPO_ROOT, _write_fake_repo, frico_dev


class VmGuardCases(unittest.TestCase):
    def test_vm_boot_verify_only_and_workdir_inside_repo_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs_dir = root / "inputs"
            inputs_dir.mkdir()
            (inputs_dir / "phoenix-7.2-15-Image.gz").write_bytes(b"k" * 16)
            (inputs_dir / "filesystem-test.pkg.tar.zst").write_bytes(b"p" * 16)
            (inputs_dir / "openxr-test.pkg.tar.zst").write_bytes(b"x" * 16)

            with self.assertRaisesRegex(
                frico_dev.DevToolError, "--workdir must be outside"
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs_dir,
                    repo_root=fake_repo,
                    enable_xr=False,
                    workdir=fake_repo / "bad-scratch",
                )

            calls: list[list[str]] = []

            def fake_runner(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs_dir,
                repo_root=fake_repo,
                enable_xr=False,
                verify_only=True,
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1:4], ["-m", "frico_vm", "verify-inputs"])
            self.assertNotIn("--workdir", calls[0])

    def test_vm_boot_xr_driver_probe_bin_wiring_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_repo = root / "repo"
            _write_fake_repo(
                fake_repo,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            inputs = root / "inputs"
            inputs.mkdir()
            for fname in (
                "phoenix-7.2-15-Image.gz",
                "filesystem-test.pkg.tar.zst",
                "systemd-test.pkg.tar.zst",
                "pico4-base-test.pkg.tar.zst",
                "pico4-monado-test.pkg.tar.zst",
                "SHA256SUMS",
                "openxr-test.pkg.tar.zst",
                "vulkan-icd-loader-test.pkg.tar.zst",
            ):
                (inputs / fname).write_bytes(b"0" * 16)

            probe = root / "frico-driver-smoke-aarch64"
            probe.write_bytes(b"\x7fELF-mock-driver-probe")
            probe_link = root / "probe-symlink"
            os.symlink(probe, probe_link)
            oxr_inc = root / "oxr-inc"
            oxr_inc.mkdir()
            (oxr_inc / "openxr.h").write_text("/* oxr */\n", encoding="utf-8")

            # Refused without --steamframe, with --no-xr, on symlink, or on missing file
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "requires --steamframe"
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=False,
                    xr_driver_probe_bin=str(probe),
                )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "requires --steamframe"
            ):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    enable_xr=False,
                    xr_driver_probe_bin=str(probe),
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Refusing symlink"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    xr_driver_probe_bin=str(probe_link),
                )
            with self.assertRaisesRegex(frico_dev.DevToolError, "file not found"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    xr_driver_probe_bin=str(root / "missing-probe"),
                )

            # Missing xr-runtime closure files fail closed with --include xr-runtime hint
            with self.assertRaisesRegex(frico_dev.DevToolError, "--include xr-runtime"):
                frico_dev.run_vm_boot(
                    inputs_dir=inputs,
                    repo_root=fake_repo,
                    steamframe=True,
                    verify_only=True,
                    xr_driver_probe_bin=str(probe),
                )

            # Adding the remaining xr-runtime files allows verify-inputs pass-through with --xr-driver-probe-bin
            (inputs / "blas-test.pkg.tar.zst").write_bytes(b"b" * 16)
            (inputs / "libbsd-test.pkg.tar.zst").write_bytes(b"l" * 16)
            calls: list[list[str]] = []

            def fake_runner(
                cmd: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            rc = frico_dev.run_vm_boot(
                inputs_dir=inputs,
                repo_root=fake_repo,
                steamframe=True,
                verify_only=True,
                openxr_include_dir=str(oxr_inc),
                zig_bin="/fake/zig",
                make_bin="",
                xr_driver_probe_bin=str(probe),
                runner=fake_runner,
            )
            self.assertEqual(rc, 0)
            vm_cmd = calls[-1]
            self.assertEqual(vm_cmd[1:4], ["-m", "frico_vm", "verify-inputs"])
            self.assertIn("--steamframe", vm_cmd)
            self.assertIn("--enable-xr", vm_cmd)
            self.assertIn("--xr-driver-probe-bin", vm_cmd)
            self.assertEqual(
                vm_cmd[vm_cmd.index("--xr-driver-probe-bin") + 1], str(probe.resolve())
            )

    def test_make_bringup_targets_only_route_offline_tests(self) -> None:
        for target, expected in (
            ("test-bringup", "test --suite bringup-init --suite bringup-image"),
            ("test-bringup-kernel", "test --suite bringup-kernel"),
            ("test-bringup-firmware", "test --suite bringup-firmware"),
            (
                "test-bringup-rust",
                "nextest run --manifest-path bringup/init/Cargo.toml --offline --locked",
            ),
        ):
            with self.subTest(target=target):
                result = subprocess.run(
                    ["make", "-n", target, "RUST_TARGET_DIR=/unused/private target"],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
                if target == "test-bringup-rust":
                    self.assertIn(
                        "--target-dir '/unused/private target'", result.stdout
                    )

    def test_makefile_help_missing_inputs_and_zero_shell_injection(self) -> None:
        res_help = subprocess.run(
            ["make", "help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        for token in (
            "make test",
            "make clean-base-plan",
            "make clean-base-build",
            "make clean-base-verify",
            "make vm-boot",
            "make fetch-inputs",
            "--network-delta",
            "XR_DRIVER_PROBE_BIN",
        ):
            self.assertIn(token, res_help.stdout)

        res_no_inputs = subprocess.run(
            ["make", "vm-boot"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_no_inputs.returncode, 0)
        self.assertIn("INPUTS=", res_no_inputs.stderr)

        # Shell & Make injection attempts via INPUTS and EXTRA_ARGS must NEVER execute commands
        with tempfile.TemporaryDirectory() as td:
            marker1 = Path(td) / "pwn-make-inputs"
            marker2 = Path(td) / "pwn-sh-inputs"
            marker3 = Path(td) / "pwn-make-extra"
            marker4 = Path(td) / "pwn-sh-extra"
            evil_inputs = f"{td}/dir$(shell touch {marker1})$(touch {marker2});'q'"
            evil_extra = f"--dry-run $(shell touch {marker3}) `touch {marker4}`"
            res_evil = subprocess.run(
                [
                    "make",
                    "fetch-inputs",
                    f"INPUTS={evil_inputs}",
                    f"EXTRA_ARGS={evil_extra}",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_evil.returncode, 0)
            for marker in (marker1, marker2, marker3, marker4):
                self.assertFalse(
                    marker.exists(), f"Injection executed and created {marker}"
                )

            # Legitimate quoted EXTRA_ARGS and --network-delta dry-run work cleanly through Make
            dry_dest = Path(td) / "mk-net-delta"
            res_ok = subprocess.run(
                [
                    "make",
                    "-s",
                    "fetch-inputs",
                    f"INPUTS={dry_dest}",
                    "EXTRA_ARGS=--network-delta --dry-run --format json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            payload = json.loads(res_ok.stdout)
            self.assertEqual(payload["mode"], "dry-run")
            self.assertTrue(payload["include_network_delta"])
            self.assertEqual(payload["file_count"], 20)
            self.assertFalse(dry_dest.exists())
