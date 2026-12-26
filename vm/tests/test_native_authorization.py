# SPDX-License-Identifier: MIT
from pathlib import Path
import unittest
from unittest.mock import patch

from frico_vm import native_boot
from frico_vm._native_authorization import (
    authorization_witness,
    require_authorization_image,
)
from frico_vm._native_wifi import require_wifi_image


class AuthorizationTests(unittest.TestCase):
    def test_distinct_disk(self) -> None:
        disk = "73f373bca4ce2291c346689723e708c73e472e1923cfafbbaf716fe1bab3d5f1"
        require_authorization_image(397410304, disk)
        with self.assertRaises(native_boot.NativeBootError):
            require_wifi_image(397410304, disk)
        with self.assertRaises(native_boot.NativeBootError):
            require_authorization_image(
                396361728,
                "92be99f0a73fe1e6ca7198ea797c6a2ce14a0aea0cb70cd095a882ae4c68ef8a",
            )
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            with self.assertRaises(native_boot.NativeBootError):
                native_boot.run_native_filesystem_boot_check(
                    Path("bundle"),
                    Path("inputs"),
                    stock_user=True,
                    ephemeral_overlay=True,
                    vendor_default=True,
                    wifi_authorization=True,
                )
            verify.assert_not_called()

    def test_bound_observations(self) -> None:
        user = "FRICO_NATIVE_USER_WITNESS=c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140 22 22 22 1000 23 24 25 0 0"
        wifi = "FRICO_NATIVE_WIFI_WITNESS=51 :1.10 52 :1.11 51 :1.10 52 :1.11 allowed denied"
        auth = "FRICO_NATIVE_AUTHORIZATION_WITNESS=62 :1.14 :1.10 :1.12 1000 no-session no-seat auth auth auth 61 102 102 22 23 24"
        good = f"FRICO_VM_HANDSHAKE_PONG=current\n{user}\n{auth}\n{wifi}\nFRICO_VM_RESULT=PASS"
        self.assertIsNotNone(authorization_witness(good, "current"))
        self.assertIsNone(authorization_witness(good, "stale"))
        for bad in (
            good.replace(user, ""),
            good.replace(wifi, ""),
            good.replace(auth, ""),
            good + "\n" + auth,
            good.replace(auth + "\n" + wifi, wifi + "\n" + auth),
            good + "\nFRICO_NATIVE_WIFI_ERROR=changed",
        ):
            self.assertIsNone(authorization_witness(bad, "current"))
        for a, b in (
            ("=62", "=51"),
            (":1.14", ":1.11"),
            (":1.10", ":1.15"),
            (":1.12", ":1.14"),
            ("1000", "0"),
            ("no-session", "active"),
            ("no-seat", "seat0"),
            ("auth", "yes"),
            ("auth", "no"),
            ("61", "22"),
            ("102", "0"),
            ("23", "30"),
        ):
            self.assertIsNone(
                authorization_witness(
                    good.replace(auth, auth.replace(a, b, 1)), "current"
                ),
                a,
            )
