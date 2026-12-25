# SPDX-License-Identifier: MIT
"""Native developer entry-point cases."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from .fixtures import REPO_ROOT, TOOL_PATH, frico_dev


class NativeCases(unittest.TestCase):
    def test_native_build_and_verify_forward_options_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inputs = root / "inputs"
            inputs.mkdir()
            output = root / "bundle"
            work = root / "scratch"
            base = root / "base"
            runner = mock.Mock(
                side_effect=[
                    subprocess.CompletedProcess([], 3),
                    subprocess.CompletedProcess([], 4),
                ]
            )
            with mock.patch.dict(os.environ, {"PYTHONPATH": "/polluted/path"}):
                build_status = frico_dev.run_native_build(
                    inputs_dir=inputs,
                    output_dir=output,
                    work_dir=work,
                    base_dir=base,
                    include_manager_profile=True,
                    include_standalone_session=True,
                    include_wifi=True,
                    include_audio=True,
                    assemble_rootfs=True,
                    pico_only_driver=root / "driver.so",
                    output_format="json",
                    runner=runner,
                )
                verify_status = frico_dev.run_native_verify(
                    bundle_dir=output,
                    output_format="json",
                    runner=runner,
                )

            self.assertEqual((build_status, verify_status), (3, 4))
            build_call, verify_call = runner.call_args_list
            self.assertEqual(
                build_call.args[0],
                [
                    sys.executable,
                    "-m",
                    "frico_native",
                    "build",
                    "--inputs-dir",
                    str(inputs),
                    "--output",
                    str(output),
                    "--format",
                    "json",
                    "--work-dir",
                    str(work),
                    "--base-dir",
                    str(base),
                    "--include-manager-profile",
                    "--include-standalone-session",
                    "--include-wifi",
                    "--include-audio",
                    "--assemble-rootfs",
                    "--pico-only-driver",
                    str(root / "driver.so"),
                ],
            )
            self.assertEqual(
                verify_call.args[0],
                [
                    sys.executable,
                    "-m",
                    "frico_native",
                    "verify",
                    str(output),
                    "--format",
                    "json",
                ],
            )
            for call in (build_call, verify_call):
                self.assertEqual(call.kwargs["cwd"], str(REPO_ROOT))
                self.assertEqual(
                    call.kwargs["env"]["PYTHONPATH"],
                    str((REPO_ROOT / "native/src").resolve()),
                )
                self.assertEqual(call.kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
                self.assertFalse(call.kwargs["check"])
            self.assertFalse(output.exists())

            # Default offline build omits all opt-in overlays (no activation or replacement)
            default_runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
            rc_default = frico_dev.run_native_build(
                inputs_dir=inputs, output_dir=output, runner=default_runner
            )
            self.assertEqual(rc_default, 0)
            default_cmd = default_runner.call_args.args[0]
            for opt_flag in (
                "--include-manager-profile",
                "--include-standalone-session",
                "--include-wifi",
                "--include-audio",
                "--assemble-rootfs",
                "--pico-only-driver",
            ):
                self.assertNotIn(opt_flag, default_cmd)

            # CLI forwarding through main() including --extra-args (Make EXTRA_ARGS path)
            cli_runner = mock.Mock(return_value=subprocess.CompletedProcess([], 5))
            orig_run = frico_dev.run_native_build
            with mock.patch.object(
                frico_dev,
                "run_native_build",
                side_effect=lambda **kwargs: orig_run(runner=cli_runner, **kwargs),
            ):
                rc_cli = frico_dev.main(
                    [
                        "--extra-args",
                        f"--base-dir {base} --include-standalone-session --include-wifi --include-audio",
                        "native-build",
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(output),
                    ]
                )
            self.assertEqual(rc_cli, 5)
            cli_cmd = cli_runner.call_args.args[0]
            for opt_flag in (
                "--base-dir",
                "--include-standalone-session",
                "--include-wifi",
                "--include-audio",
            ):
                self.assertIn(opt_flag, cli_cmd)

    def test_native_build_refuses_invalid_paths_and_missing_base_before_running(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            inputs = root / "inputs"
            inputs.mkdir()
            runner = mock.Mock()
            options = {
                "inputs_dir": inputs,
                "output_dir": root / "bundle",
                "repo_root": repo,
                "runner": runner,
            }
            for overrides, message in (
                (
                    {"inputs_dir": root / "missing"},
                    "Offline native inputs directory not found",
                ),
                ({"assemble_rootfs": True}, "--assemble-rootfs requires --base-dir"),
                (
                    {"pico_only_driver": root / "driver.so"},
                    "--pico-only-driver requires --assemble-rootfs",
                ),
                ({"include_audio": True}, "--include-audio requires --base-dir"),
                ({"output_dir": repo / "bundle"}, "outside"),
                ({"output_dir": inputs}, "already exists"),
                ({"work_dir": repo / "scratch"}, "--work-dir must be outside"),
            ):
                with (
                    self.subTest(overrides=overrides),
                    self.assertRaisesRegex(frico_dev.DevToolError, message),
                ):
                    frico_dev.run_native_build(**(options | overrides))
            runner.assert_not_called()

            # Real Make EXTRA_ARGS="--include-audio" without --base-dir fails closed cleanly
            res_make = subprocess.run(
                [
                    "make",
                    "-s",
                    "native-build",
                    f"INPUTS={inputs}",
                    f"OUTPUT={root / 'mk-bundle'}",
                    "EXTRA_ARGS=--include-audio",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_make.returncode, 0)
            self.assertIn("--include-audio requires --base-dir", res_make.stderr)
            self.assertFalse((root / "mk-bundle").exists())

            # Real CLI native-build --help exposes the 3 confirmed opt-in flags and no auto-replace flag
            res_help = subprocess.run(
                [sys.executable, str(TOOL_PATH), "native-build", "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_help.returncode, 0, res_help.stderr)
            for flag in (
                "--include-standalone-session",
                "--include-wifi",
                "--include-audio",
            ):
                self.assertIn(flag, res_help.stdout)
            self.assertNotIn("--replace-existing", res_help.stdout)
