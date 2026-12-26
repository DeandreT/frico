# SPDX-License-Identifier: MIT
"""Admission and observed relationships for the stock user manager."""

from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import patch

from frico_vm import native_boot
from frico_vm._native_pico import require_production_image
from frico_vm._native_user import require_user_image, user_witness


class NativeUserTests(unittest.TestCase):
    def test_profiles_are_disjoint(self) -> None:
        stock = "2a6945f8d80bdb388ca474ac1e43f468838524c87b4dc7ae53289f0622cffac3"
        old = "6c6c56b704c9b12460bf922d8fc8c3cd8bc47b75afc506246b0a1f49d85f4f5f"
        require_user_image(396361728, stock)
        require_production_image(393216000, old)
        with self.assertRaises(native_boot.NativeBootError):
            require_production_image(396361728, stock)
        for size, digest in ((393216000, stock), (396361728, old), (393216000, old)):
            with self.assertRaises(native_boot.NativeBootError):
                require_user_image(size, digest)

    def test_no_overrides(self) -> None:
        other = Path("other")
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            for vendor, overlay, header, probe, disk in (
                (False, True, None, None, None),
                (True, False, None, None, None),
                (True, True, other, None, None),
                (True, True, None, other, None),
                (True, True, None, None, other),
            ):
                with self.assertRaises(native_boot.NativeBootError):
                    native_boot.run_native_filesystem_boot_check(
                        Path("bundle"),
                        Path("inputs"),
                        vendor_default=vendor,
                        ephemeral_overlay=overlay,
                        stock_user=True,
                        pico_lifecycle_header=header,
                        xr_probe_bin=probe,
                        ext4_image=disk,
                    )
            verify.assert_not_called()

    def test_current_probe_only(self) -> None:
        payload = "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140"
        row = f"FRICO_NATIVE_USER_WITNESS={payload} 22 22 22 1000 30 31 40 0 0"
        pong = "FRICO_VM_HANDSHAKE_PONG=current"
        end = "FRICO_VM_RESULT=PASS"
        good = f"{pong}\n{row}\n{end}"
        self.assertIsNotNone(user_witness(good, "current"))
        for bad in (
            good.replace("current", "old"),
            good.replace(row, "Started User Manager for UID 1000"),
            good.replace(payload, "0" * 64),
            good.replace("22 22 22", "22 23 22"),
            good.replace("22 22 22", "22 22 23"),
            good.replace("1000", "0"),
            good.replace("30 31", "30 30"),
            good.replace("40 0 0", "1 0 0"),
            good.replace("40 0 0", "40 1 0"),
            good.replace("40 0 0", "40 0 1"),
            good + "\n" + row,
            good + "\nFRICO_NATIVE_USER_ERROR=stock_layers",
            f"{pong}\n{end}\n{row}",
        ):
            self.assertIsNone(user_witness(bad, "current"))
