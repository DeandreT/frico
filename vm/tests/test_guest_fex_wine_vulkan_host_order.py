# SPDX-License-Identifier: MIT
"""Run the companion suite without changing the VM test process's import path."""

from pathlib import Path
import subprocess
import sys
import unittest


class HostOrderTests(unittest.TestCase):
    def test_host_order(self) -> None:
        vm = Path(__file__).resolve().parents[1]
        suite = vm / "guest-fex-wine-vulkan" / "host" / "test_host_order.py"
        result = subprocess.run(
            [sys.executable, "-IBS", str(suite)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
