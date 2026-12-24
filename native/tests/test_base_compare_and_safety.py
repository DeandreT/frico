# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline base comparison, conflict reporting, path safety, and frico_system handoff tests."""

from __future__ import annotations

from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING
import unittest

from frico_native import (
    PathSafetyError,
)
from frico_native._imports import repo_root
from frico_native.cli import main as cli_main
from frico_native.safety import (
    create_private_bundle_root,
    validate_existing_input_dir,
    validate_offline_base_dir,
)

if TYPE_CHECKING or __package__:
    from . import _base_bundle_cases, _base_eligibility_cases, _base_layout_cases
else:
    import _base_bundle_cases
    import _base_eligibility_cases
    import _base_layout_cases


class TestPathSafetyConfinement(unittest.TestCase):
    def test_refuses_host_system_home_repo_symlink_and_live_proc_paths(self) -> None:
        for forbidden in (
            Path("/"),
            Path("/etc"),
            Path("/usr"),
            Path("/dev"),
            Path("/proc"),
            Path("/sys"),
            Path("/var"),
            Path("/root"),
            Path.home(),
            Path.home() / "private-subdir",
            repo_root(),
            repo_root() / "native" / "forbidden-out",
        ):
            with self.subTest(path=str(forbidden)):
                with self.assertRaises(PathSafetyError):
                    create_private_bundle_root(forbidden)
                with self.assertRaises(PathSafetyError):
                    validate_offline_base_dir(forbidden)

        with tempfile.TemporaryDirectory(prefix="frico-nat-safe-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            os.symlink(real_dir, sym_dir)

            with self.assertRaises(PathSafetyError):
                validate_existing_input_dir(sym_dir, "kernel_dir")
            with self.assertRaises(PathSafetyError):
                validate_offline_base_dir(sym_dir)
            with self.assertRaises(PathSafetyError):
                create_private_bundle_root(sym_dir / "out")

            # Live /proc/1 indicator in base_dir must be refused
            live_base = root / "live-base"
            (live_base / "proc" / "1").mkdir(parents=True)
            with self.assertRaises(PathSafetyError):
                validate_offline_base_dir(live_base)


class TestBaseComparisonAndCombinedRootfs(_base_bundle_cases.BundleComparisonCases):
    """Collect bundle comparison cases under their original test IDs."""


class TestSeparateOverlayReviewVsSubsetExt4(
    _base_eligibility_cases.BaseEligibilityCases,
    _base_layout_cases.BaseLayoutCases,
):
    """Collect base eligibility and layout cases under their original test IDs."""


class TestNativeCliValidation(unittest.TestCase):
    def test_cli_build_argument_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-nat-cli-") as td:
            root = Path(td)
            # Missing kernel/pkg dirs
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli_main(["build", "--output", str(root / "out1")])
            self.assertEqual(rc, 2)
            self.assertIn("--inputs-dir", err.getvalue())

            # --assemble-rootfs without --base-dir
            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = cli_main(
                    [
                        "build",
                        "--inputs-dir",
                        str(root),
                        "--output",
                        str(root / "out2"),
                        "--assemble-rootfs",
                    ]
                )
            self.assertEqual(rc2, 2)
            self.assertIn("--base-dir", err2.getvalue())

            # --allow-overlay-replace without --assemble-rootfs
            err3 = io.StringIO()
            with redirect_stderr(err3):
                rc3 = cli_main(
                    [
                        "build",
                        "--inputs-dir",
                        str(root),
                        "--output",
                        str(root / "out3"),
                        "--allow-overlay-replace",
                    ]
                )
            self.assertEqual(rc3, 2)
            self.assertIn("--assemble-rootfs", err3.getvalue())


if __name__ == "__main__":
    unittest.main()
