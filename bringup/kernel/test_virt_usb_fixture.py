# SPDX-License-Identifier: MIT
"""Host-only checks for the separate ARM64 virt dummy USB kernel."""

from __future__ import annotations

import os
from pathlib import Path
import unittest

import phoenix_kernel as production
import virt_usb_fixture as fixture


class FixtureConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = (
            b"# Linux/arm64 7.2.0 Kernel Configuration\n"
            b"CONFIG_ARM64=y\n"
            b"CONFIG_CC_IS_CLANG=y\n"
            b"CONFIG_CLANG_VERSION=210108\n" + fixture.FRAGMENT.read_bytes()
        )

    def test_fixture_config(self) -> None:
        fixture.audit_config(self.config)
        with self.assertRaises(production.AuditError):
            production.audit_config(self.config)

    def test_required_emulation_and_storage_exclusions(self) -> None:
        samples = {
            "CONFIG_USB_DUMMY_HCD": "n",
            "CONFIG_USB_ACM": "n",
            "CONFIG_USB_NET_CDC_NCM": "n",
            "CONFIG_USB_CONFIGFS_ACM": "n",
            "CONFIG_USB_CONFIGFS_NCM": "n",
            "CONFIG_USB_DWC3": "y",
            "CONFIG_USB_XHCI_HCD": "y",
            "CONFIG_USB_SNP_UDC_PLAT": "y",
            "CONFIG_USB_CONFIGFS_MASS_STORAGE": "y",
            "CONFIG_BLOCK": "y",
            "CONFIG_INET": "y",
            "CONFIG_IPV6": "y",
            "CONFIG_BRIDGE": "y",
        }
        for name, value in samples.items():
            with self.subTest(name=name), self.assertRaises(production.AuditError):
                fixture.audit_config(self.config + f"{name}={value}\n".encode("ascii"))


@unittest.skipUnless(
    os.environ.get("FRICO_VIRT_USB_TEST_BUNDLE"), "actual fixture bundle not supplied"
)
class BuiltFixtureTests(unittest.TestCase):
    def test_audited_fixture_is_not_a_phoenix_package_input(self) -> None:
        bundle = Path(os.environ["FRICO_VIRT_USB_TEST_BUNDLE"])
        report = fixture.audit_fixture(bundle)
        self.assertTrue(report["verified"])
        self.assertTrue(report["fixture_only"])
        self.assertEqual(set(report["sha256"]), {"Image", "config"})
        with self.assertRaises(production.AuditError):
            production.audit_bundle(bundle)
        with self.assertRaises(production.AuditError):
            production.audit_config((bundle / "config").read_bytes())


if __name__ == "__main__":
    unittest.main()
