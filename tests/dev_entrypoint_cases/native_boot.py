# SPDX-License-Identifier: MIT
"""NativeBoot developer entry-point cases."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from .fixtures import REPO_ROOT, TOOL_PATH, RecordingRunner, frico_dev


class NativeBootCases(unittest.TestCase):
    def test_native_boot_forwarding_verify_only_and_cli_extra_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / "bundle"
            bundle.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            ext4_img = root / "rootfs.ext4"
            ext4_img.write_bytes(b"ext4-placeholder")
            ext4_man = root / "rootfs.manifest.json"
            ext4_man.write_text("{}", encoding="utf-8")
            xr_probe = root / "frico-xr-probe-aarch64"
            xr_probe.write_bytes(b"\x7fELF-xr")
            drv_probe = root / "frico-driver-smoke-aarch64"
            drv_probe.write_bytes(b"\x7fELF-drv")
            work = root / "work"

            fake_runner = RecordingRunner()
            calls = fake_runner.calls

            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = "/polluted/native-boot"
            try:
                # 1. Minimal default boot forwarding
                rc = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc, 0)
                cmd, env, cwd = calls[-1]
                self.assertEqual(
                    cmd,
                    [
                        sys.executable,
                        "-m",
                        "frico_vm",
                        "native-boot",
                        "--bundle-dir",
                        str(bundle.resolve()),
                        "--inputs-dir",
                        str(inputs.resolve()),
                        "--format",
                        "text",
                    ],
                )
                self.assertEqual(env["PYTHONPATH"], str((REPO_ROOT / "vm").resolve()))
                self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
                self.assertEqual(cwd, str(REPO_ROOT))
                self.assertNotIn("--ephemeral-overlay", cmd)

                # 2. Verify-only omits runtime QEMU/workdir flags and forwards probes + ext4 (overlay absent by default)
                rc_v = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ext4_image=ext4_img,
                    ext4_manifest=ext4_man,
                    xr_probe_bin=str(xr_probe),
                    xr_driver_probe_bin=str(drv_probe),
                    verify_only=True,
                    workdir=work,
                    timeout=45.0,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_v, 0)
                cmd_v = calls[-1][0]
                self.assertIn("--verify-only", cmd_v)
                self.assertIn("--ext4-image", cmd_v)
                self.assertIn("--ext4-manifest", cmd_v)
                self.assertIn("--xr-probe-bin", cmd_v)
                self.assertIn("--xr-driver-probe-bin", cmd_v)
                self.assertNotIn("--ephemeral-overlay", cmd_v)
                self.assertNotIn("--workdir", cmd_v)
                self.assertNotIn("--timeout", cmd_v)

                # 3. Full boot forwards runtime options + probes + workdir
                rc_f = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    xr_probe_bin=str(xr_probe),
                    xr_driver_probe_bin=str(drv_probe),
                    workdir=work,
                    qemu_bin="/fake/qemu-system-aarch64",
                    cpu="cortex-a76",
                    memory_mb=512,
                    smp=2,
                    timeout=75.0,
                    probe_mode="force-fail",
                    nonce="frico-test-nonce",
                    include_console=True,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_f, 0)
                cmd_f = calls[-1][0]
                for flag, expected in (
                    ("--workdir", str(work.resolve())),
                    ("--qemu-bin", "/fake/qemu-system-aarch64"),
                    ("--cpu", "cortex-a76"),
                    ("--memory-mb", "512"),
                    ("--smp", "2"),
                    ("--timeout", "75.0"),
                    ("--probe-mode", "force-fail"),
                    ("--nonce", "frico-test-nonce"),
                ):
                    self.assertEqual(cmd_f[cmd_f.index(flag) + 1], expected)
                self.assertIn("--include-console", cmd_f)
                self.assertNotIn("--verify-only", cmd_f)
                self.assertNotIn("--ephemeral-overlay", cmd_f)

                # 4. Explicit --ephemeral-overlay forwards for BOTH --verify-only and live
                rc_ov_verify = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ephemeral_overlay=True,
                    verify_only=True,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_ov_verify, 0)
                self.assertIn("--ephemeral-overlay", calls[-1][0])
                self.assertIn("--verify-only", calls[-1][0])

                rc_ov_live = frico_dev.run_native_boot(
                    bundle_dir=bundle,
                    inputs_dir=inputs,
                    ephemeral_overlay=True,
                    verify_only=False,
                    workdir=work,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_ov_live, 0)
                self.assertIn("--ephemeral-overlay", calls[-1][0])
                self.assertNotIn("--verify-only", calls[-1][0])
                self.assertIn("--workdir", calls[-1][0])

                # 5. CLI main() with --extra-args forwards cleanly (default, verify+overlay, live+overlay)
                orig_boot = frico_dev.run_native_boot
                with mock.patch.object(
                    frico_dev,
                    "run_native_boot",
                    side_effect=lambda **kwargs: orig_boot(
                        runner=fake_runner, **kwargs
                    ),
                ):
                    rc_cli = frico_dev.main(
                        [
                            "--extra-args",
                            f"--verify-only --format json --xr-probe-bin {xr_probe}",
                            "native-boot",
                            "--bundle-dir",
                            str(bundle),
                            "--inputs-dir",
                            str(inputs),
                        ]
                    )
                    self.assertEqual(rc_cli, 0)
                    self.assertIn("--verify-only", calls[-1][0])
                    self.assertIn("--xr-probe-bin", calls[-1][0])
                    self.assertNotIn("--ephemeral-overlay", calls[-1][0])

                    rc_cli_ov_v = frico_dev.main(
                        [
                            "--extra-args",
                            "--verify-only --ephemeral-overlay --format json",
                            "native-boot",
                            "--bundle-dir",
                            str(bundle),
                            "--inputs-dir",
                            str(inputs),
                        ]
                    )
                    self.assertEqual(rc_cli_ov_v, 0)
                    self.assertIn("--verify-only", calls[-1][0])
                    self.assertIn("--ephemeral-overlay", calls[-1][0])

                    rc_cli_ov_live = frico_dev.main(
                        [
                            "--extra-args",
                            "--ephemeral-overlay --format json",
                            "native-boot",
                            "--bundle-dir",
                            str(bundle),
                            "--inputs-dir",
                            str(inputs),
                        ]
                    )
                    self.assertEqual(rc_cli_ov_live, 0)
                    self.assertNotIn("--verify-only", calls[-1][0])
                    self.assertIn("--ephemeral-overlay", calls[-1][0])
            finally:
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp

    def test_native_boot_refuses_invalid_paths_options_and_make_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / "bundle"
            bundle.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            ext4_img = root / "rootfs.ext4"
            ext4_img.write_bytes(b"img")
            ext4_man = root / "rootfs.json"
            ext4_man.write_text("{}", encoding="utf-8")
            probe = root / "probe"
            probe.write_bytes(b"elf")

            bundle_link = root / "bundle-link"
            os.symlink(bundle, bundle_link)
            inputs_link = root / "inputs-link"
            os.symlink(inputs, inputs_link)
            probe_link = root / "probe-link"
            os.symlink(probe, probe_link)
            work_link = root / "work-link"
            os.symlink(root, work_link)

            runner = mock.Mock()
            base_opts = {
                "bundle_dir": bundle,
                "inputs_dir": inputs,
                "repo_root": REPO_ROOT,
                "runner": runner,
            }
            for overrides, pattern in (
                ({"bundle_dir": root / "missing-bundle"}, "bundle directory not found"),
                ({"bundle_dir": bundle_link}, "Refusing symlink --bundle-dir"),
                ({"inputs_dir": root / "missing-inputs"}, "inputs directory not found"),
                ({"inputs_dir": inputs_link}, "Refusing symlink --inputs-dir"),
                ({"ext4_image": ext4_img}, "must be provided together"),
                ({"ext4_manifest": ext4_man}, "must be provided together"),
                (
                    {"ext4_image": root / "no.ext4", "ext4_manifest": ext4_man},
                    "--ext4-image file not found",
                ),
                (
                    {"ext4_image": probe_link, "ext4_manifest": ext4_man},
                    "Refusing symlink --ext4-image",
                ),
                (
                    {"ext4_image": ext4_img, "ext4_manifest": probe_link},
                    "Refusing symlink --ext4-manifest",
                ),
                ({"xr_probe_bin": str(probe_link)}, "Refusing symlink --xr-probe-bin"),
                (
                    {"xr_probe_bin": str(root / "no-probe")},
                    "--xr-probe-bin file not found",
                ),
                (
                    {"xr_driver_probe_bin": str(probe_link)},
                    "Refusing symlink --xr-driver-probe-bin",
                ),
                (
                    {"xr_driver_probe_bin": str(root / "no-drv")},
                    "--xr-driver-probe-bin file not found",
                ),
                ({"workdir": REPO_ROOT / "bad-work"}, "--workdir must be outside"),
                ({"workdir": work_link}, "Refusing symlink --workdir"),
                ({"timeout": float("nan")}, "--timeout must be a finite number"),
                ({"timeout": 121.0}, "--timeout must be a finite number"),
                ({"memory_mb": 64}, "--memory-mb must be between 128 and 1024"),
                ({"smp": 8}, "--smp must be between 1 and 4"),
                ({"probe_mode": "evil"}, "Invalid --probe-mode"),
                ({"nonce": "bad nonce"}, "--nonce must be"),
            ):
                with (
                    self.subTest(overrides=overrides),
                    self.assertRaisesRegex(frico_dev.DevToolError, pattern),
                ):
                    frico_dev.run_native_boot(**(base_opts | overrides))
            runner.assert_not_called()

            # Real CLI help + Make help + missing Make vars + zero Make/shell injection
            res_help = subprocess.run(
                [sys.executable, str(TOOL_PATH), "native-boot", "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_help.returncode, 0, res_help.stderr)
            for flag in (
                "--bundle-dir",
                "--inputs-dir",
                "--ephemeral-overlay",
                "--verify-only",
                "--xr-probe-bin",
                "--xr-driver-probe-bin",
            ):
                self.assertIn(flag, res_help.stdout)

            res_make_help = subprocess.run(
                ["make", "-s", "help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_make_help.returncode, 0, res_make_help.stderr)
            self.assertIn("--ephemeral-overlay", res_make_help.stdout)

            # Verify Make EXTRA_ARGS passes --ephemeral-overlay safely to both verify-only and live without running
            for extra_val in (
                "--ephemeral-overlay",
                "--verify-only --ephemeral-overlay",
            ):
                res_dry = subprocess.run(
                    [
                        "make",
                        "-n",
                        "native-boot",
                        f"BUNDLE={bundle}",
                        f"INPUTS={inputs}",
                        f"EXTRA_ARGS={extra_val}",
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
                self.assertIn(f"--extra-args '{extra_val}'", res_dry.stdout)

            # Reject unknown flags combined with --ephemeral-overlay
            res_bad_flag = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--extra-args",
                    "--ephemeral-overlay --bogus-flag",
                    "native-boot",
                    "--bundle-dir",
                    str(bundle),
                    "--inputs-dir",
                    str(inputs),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad_flag.returncode, 2)
            self.assertIn("--bogus-flag", res_bad_flag.stderr)

            res_no_bundle = subprocess.run(
                ["make", "native-boot", f"INPUTS={inputs}"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_no_bundle.returncode, 0)
            self.assertIn("BUNDLE=", res_no_bundle.stderr)

            res_no_inputs = subprocess.run(
                ["make", "native-boot", f"BUNDLE={bundle}"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_no_inputs.returncode, 0)
            self.assertIn("INPUTS=", res_no_inputs.stderr)

            m1 = root / "pwn-nb-make"
            m2 = root / "pwn-nb-sh"
            m3 = root / "pwn-nb-extra"
            res_inj = subprocess.run(
                [
                    "make",
                    "native-boot",
                    f"BUNDLE={root}/b$(shell touch {m1})$(touch {m2});'q'",
                    f"INPUTS={inputs}",
                    f"EXTRA_ARGS=--verify-only --ephemeral-overlay $(shell touch {m3})",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_inj.returncode, 0)
            for marker in (m1, m2, m3):
                self.assertFalse(
                    marker.exists(), f"Injection executed and created {marker}"
                )
