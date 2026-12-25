# SPDX-License-Identifier: MIT
"""Offline refusal tests for the independent board and fixture builds."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_xr_driver import openvr_lifecycle as lifecycle
from frico_xr_driver import pico_driver, reproduce_repaired_driver
from frico_xr_driver._smoke_manifest import DriverSmokeError


class PicoDriverTests(unittest.TestCase):
    def test_unknown_source_is_not_patched(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            src = Path(root) / "ovrd_driver.cpp"
            original = b"\tm_left->m_xdev = NULL;\n\tm_right->m_xdev = NULL;"
            src.write_bytes(original)
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256"):
                reproduce_repaired_driver._repair_controller_cleanup(src)
            self.assertEqual(src.read_bytes(), original)

    def test_stage_rejects_foreign_predecessor_and_alias_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            stock = base / "stock"
            so = stock / lifecycle.DRIVER_GUEST_REL
            so.parent.mkdir(parents=True)
            so.write_bytes(b"wrong predecessor")
            with self.assertRaisesRegex(DriverSmokeError, "Stock predecessor"):
                pico_driver.stage_driver(stock, base / "plugin", base / "out")
            self.assertEqual(so.read_bytes(), b"wrong predecessor")
            so.rename(base / "outside")
            so.symlink_to(base / "outside")
            with self.assertRaisesRegex(DriverSmokeError, "aliases"):
                pico_driver.stage_driver(stock, base / "plugin", base / "out")
            self.assertFalse((base / "out").exists())

    def test_optional_roles_never_reach_other_drivers(self) -> None:
        with mock.patch.object(lifecycle, "_execute") as execute:
            for case in ("hmd-only", "left-only", "right-only"):
                for variant in ("stock", "repaired", "pico-only"):
                    with self.assertRaisesRegex(
                        DriverSmokeError, "Unsupported lifecycle"
                    ):
                        lifecycle._run_case(Path("."), case, variant)
            execute.assert_not_called()
