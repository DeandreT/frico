# SPDX-License-Identifier: MIT
"""Checks for the Python compatibility entry point."""

import io
import unittest
from unittest.mock import patch

from frico_xr_driver import basalt_vit


class BasaltVitTests(unittest.TestCase):
    def test_existing_arguments_reach_the_rust_cli_unchanged(self) -> None:
        arguments = (
            "--base-root",
            "/base",
            "--target-stage",
            "/target",
            "--vit-header",
            "/input/vit_interface.h",
            "--work-dir",
            "/private work",
            "--verify-only",
        )
        with (
            patch.object(basalt_vit.os, "execve", side_effect=FileNotFoundError) as run,
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertEqual(basalt_vit.main(arguments), 1)

        program, command, environment = run.call_args.args
        self.assertEqual(program, "/usr/bin/cargo")
        self.assertIn("--offline", command)
        self.assertIn("--locked", command)
        self.assertEqual(command[command.index("--bin") + 1], "vit-diagnostic")
        self.assertEqual(command[command.index("--") + 1 :], arguments)
        self.assertEqual(environment["RUSTUP_AUTO_INSTALL"], "0")
