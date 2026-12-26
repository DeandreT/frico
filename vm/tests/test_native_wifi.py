# SPDX-License-Identifier: MIT
"""Offline readiness cannot be inferred from a service startup message."""

from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import patch

from frico_vm import native_boot
from frico_vm._native_user import require_user_image
from frico_vm._native_wifi import require_wifi_image, wifi_witness


class NativeWifiTests(unittest.TestCase):
    def test_disk_profiles(self) -> None:
        wifi = "92be99f0a73fe1e6ca7198ea797c6a2ce14a0aea0cb70cd095a882ae4c68ef8a"
        user = "2a6945f8d80bdb388ca474ac1e43f468838524c87b4dc7ae53289f0622cffac3"
        require_wifi_image(396361728, wifi)
        with self.assertRaises(native_boot.NativeBootError):
            require_user_image(396361728, wifi)
        with self.assertRaises(native_boot.NativeBootError):
            require_wifi_image(396361728, user)
        with self.assertRaises(native_boot.NativeBootError):
            require_wifi_image(396361727, wifi)

    def test_require_stock_session(self) -> None:
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            for user, vendor, probe in (
                (False, True, None),
                (True, False, None),
                (True, True, Path("other")),
            ):
                with self.assertRaises(native_boot.NativeBootError):
                    native_boot.run_native_filesystem_boot_check(
                        Path("bundle"),
                        Path("inputs"),
                        ephemeral_overlay=True,
                        vendor_default=vendor,
                        stock_user=user,
                        stock_wifi=True,
                        xr_probe_bin=probe,
                    )
            verify.assert_not_called()

    def test_identity_and_read_outcomes(self) -> None:
        user = "FRICO_NATIVE_USER_WITNESS=c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140 22 22 22 1000 23 24 25 0 0"
        pair = "51 :1.10 52 :1.11"
        row = f"FRICO_NATIVE_WIFI_WITNESS={pair} {pair} allowed denied"
        good = f"FRICO_VM_HANDSHAKE_PONG=current\n{user}\n{row}\nFRICO_VM_RESULT=PASS"
        self.assertEqual(
            (wifi_witness(good, "current") or {}).get("user_iwd_objects_read"), "denied"
        )
        self.assertIsNone(wifi_witness(good, "stale"))
        for bad in (
            good.replace(user, ""),
            good.replace(row, "Started Network Manager"),
            good + "\n" + row,
            good.replace("51", "53", 1),
            good.replace(":1.11", ":1.12", 1),
            good.replace("52", "51"),
            good.replace(":1.11", ":1.10"),
            good.replace("51", "22"),
            good.replace(":1.10", "org.freedesktop.NetworkManager"),
            good.replace("denied", "timeout"),
            good + "\nFRICO_NATIVE_WIFI_ERROR=wifi_owner",
        ):
            self.assertIsNone(wifi_witness(bad, "current"), bad)
