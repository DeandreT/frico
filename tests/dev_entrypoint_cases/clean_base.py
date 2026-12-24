# SPDX-License-Identifier: MIT
"""CleanBase developer entry-point cases."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from .fixtures import REPO_ROOT, TOOL_PATH, RecordingRunner, frico_dev


class CleanBaseCases(unittest.TestCase):
    def test_clean_base_plan_build_verify_forwarding_isolation_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inputs = root / "inputs"
            inputs.mkdir()
            fresh_out = root / "clean-base-out"
            fake_runner = RecordingRunner()
            calls = fake_runner.calls

            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = "/polluted/clean-base"
            try:
                # 1. plan with existing and future pico4-runtime profile
                for profile in ("minimal", "xr-extended", "pico4-runtime"):
                    rc = frico_dev.run_clean_base_plan(
                        inputs_dir=inputs,
                        profile=profile,
                        output_format="json",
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
                            "frico_system_base",
                            "plan",
                            "--inputs-dir",
                            str(inputs),
                            "--profile",
                            profile,
                            "--format",
                            "json",
                        ],
                    )
                    self.assertEqual(
                        env["PYTHONPATH"],
                        str((REPO_ROOT / "system" / "base" / "src").resolve()),
                    )
                    self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
                    self.assertEqual(cwd, str(REPO_ROOT))

                # 2. build enforces outside-repo fresh output and forwards cleanly
                rc_b = frico_dev.run_clean_base_build(
                    inputs_dir=inputs,
                    output_dir=fresh_out,
                    profile="pico4-runtime",
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_b, 0)
                cmd_b, env_b, _cwd_b = calls[-1]
                self.assertEqual(
                    cmd_b,
                    [
                        sys.executable,
                        "-m",
                        "frico_system_base",
                        "build",
                        "--inputs-dir",
                        str(inputs),
                        "--output",
                        str(fresh_out.resolve()),
                        "--profile",
                        "pico4-runtime",
                        "--format",
                        "json",
                    ],
                )
                self.assertEqual(
                    env_b["PYTHONPATH"],
                    str((REPO_ROOT / "system" / "base" / "src").resolve()),
                )

                # 3. verify forwards strictly read-only
                rc_v = frico_dev.run_clean_base_verify(
                    output_dir=fresh_out,
                    output_format="json",
                    repo_root=REPO_ROOT,
                    runner=fake_runner,
                )
                self.assertEqual(rc_v, 0)
                cmd_v, env_v, _cwd_v = calls[-1]
                self.assertEqual(
                    cmd_v,
                    [
                        sys.executable,
                        "-m",
                        "frico_system_base",
                        "verify",
                        str(fresh_out),
                        "--format",
                        "json",
                    ],
                )
                self.assertEqual(
                    env_v["PYTHONPATH"],
                    str((REPO_ROOT / "system" / "base" / "src").resolve()),
                )
            finally:
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp

            # 4. Multiple read-only --inputs-dir paths (including spaces & dedup) + CLI/Make quoting
            inputs_extra = root / "delta with spaces"
            inputs_extra.mkdir()
            inputs_link = root / "inputs-symlink"
            os.symlink(inputs_extra, inputs_link)
            rc_multi = frico_dev.run_clean_base_plan(
                inputs_dir=[inputs, inputs_extra, inputs],
                profile="pico4-runtime",
                output_format="json",
                repo_root=REPO_ROOT,
                runner=fake_runner,
            )
            self.assertEqual(rc_multi, 0)
            self.assertEqual(
                calls[-1][0],
                [
                    sys.executable,
                    "-m",
                    "frico_system_base",
                    "plan",
                    "--inputs-dir",
                    str(inputs.resolve()),
                    "--inputs-dir",
                    str(inputs_extra.resolve()),
                    "--profile",
                    "pico4-runtime",
                    "--format",
                    "json",
                ],
            )
            rc_build_multi = frico_dev.run_clean_base_build(
                inputs_dir=[inputs, inputs_extra],
                output_dir=fresh_out,
                profile="pico4-runtime",
                output_format="json",
                repo_root=REPO_ROOT,
                runner=fake_runner,
            )
            self.assertEqual(rc_build_multi, 0)
            self.assertEqual(
                calls[-1][0],
                [
                    sys.executable,
                    "-m",
                    "frico_system_base",
                    "build",
                    "--inputs-dir",
                    str(inputs.resolve()),
                    "--inputs-dir",
                    str(inputs_extra.resolve()),
                    "--output",
                    str(fresh_out.resolve()),
                    "--profile",
                    "pico4-runtime",
                    "--format",
                    "json",
                ],
            )
            # CLI --extra-args with quoted path containing spaces (Make EXTRA_ARGS path)
            orig_plan = frico_dev.run_clean_base_plan
            with mock.patch.object(
                frico_dev,
                "run_clean_base_plan",
                side_effect=lambda **kwargs: orig_plan(runner=fake_runner, **kwargs),
            ):
                rc_cli_multi = frico_dev.main(
                    [
                        "--extra-args",
                        f'--inputs-dir "{inputs_extra}" --format json',
                        "clean-base-plan",
                        "--inputs-dir",
                        str(inputs),
                        "--profile",
                        "pico4-runtime",
                    ]
                )
            self.assertEqual(rc_cli_multi, 0)
            self.assertEqual(
                calls[-1][0][4:8],
                [
                    "--inputs-dir",
                    str(inputs.resolve()),
                    "--inputs-dir",
                    str(inputs_extra.resolve()),
                ],
            )

            # 5. Negative guards: inside-repo output, existing output, missing/symlink inputs, unknown profile
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "outside the repository"
            ):
                frico_dev.run_clean_base_build(
                    inputs_dir=inputs,
                    output_dir=REPO_ROOT / "bad-clean-base",
                    repo_root=REPO_ROOT,
                )
            existing = root / "already-here"
            existing.mkdir()
            with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
                frico_dev.run_clean_base_build(
                    inputs_dir=inputs, output_dir=existing, repo_root=REPO_ROOT
                )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "inputs directory not found"
            ):
                frico_dev.run_clean_base_plan(
                    inputs_dir=[inputs, root / "missing-inputs"], repo_root=REPO_ROOT
                )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Refusing symlink --inputs-dir"
            ):
                frico_dev.run_clean_base_plan(
                    inputs_dir=[inputs, inputs_link], repo_root=REPO_ROOT
                )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unknown clean-base profile"
            ):
                frico_dev.run_clean_base_plan(
                    inputs_dir=inputs, profile="bogus", repo_root=REPO_ROOT
                )

    def test_clean_base_cli_help_and_makefile_targets_offline(self) -> None:
        for subcmd in ("clean-base-plan", "clean-base-build", "clean-base-verify"):
            res = subprocess.run(
                [sys.executable, str(TOOL_PATH), subcmd, "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            if subcmd != "clean-base-verify":
                self.assertIn("pico4-runtime", res.stdout)
                self.assertNotIn("when available", res.stdout)

        # Missing required Make variables fail closed without running Python
        for target, expected in (
            ("clean-base-plan", "INPUTS="),
            ("clean-base-build", "INPUTS="),
            ("clean-base-verify", "OUTPUT="),
        ):
            res = subprocess.run(
                ["make", target],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(expected, res.stderr)
