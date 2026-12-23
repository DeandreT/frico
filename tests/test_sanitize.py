# SPDX-License-Identifier: MIT
"""Unit tests for strict allowlisting, serial validation, and sanitization."""

from __future__ import annotations

import unittest

from frico.sanitize import (
    ALLOWED_RO_PROPS,
    ValidationError,
    classify_non_usb_serial,
    is_allowed_prop,
    parse_memtotal_mib,
    sanitize_dt_compatible,
    sanitize_text,
    validate_usb_serial,
)


class SanitizeTests(unittest.TestCase):
    def test_valid_usb_serials(self) -> None:
        for serial in ("PA8110MGH0001", "deadbeef01", "PICO_4-test.01"):
            self.assertEqual(validate_usb_serial(serial), serial)
            self.assertIsNone(classify_non_usb_serial(serial))

    def test_unsafe_and_non_usb_serials_rejected_without_echoing_selector(self) -> None:
        bad_serials = [
            None,
            "",
            "   ",
            " PA8110SECRET",
            "-s",
            "-SECRETFLAG01",
            "--all",
            "192.168.1.42:5555",
            "localhost:5555",
            "emulator-5554",
            "EMULATOR-5556",
            "adb-PA8110SECRET-abc123._adb-tls-connect._tcp",
            "adb-PA8110SECRET-abc123._adb-tls-connect._tcp.",
            "device._adb._tcp",
            "device._udp",
            "PA8110;reboot",
            "PA8110$(id)",
            "PA8110/../../etc",
            "PA8110 bad",
        ]
        for bad in bad_serials:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_usb_serial(bad)  # type: ignore[arg-type]
                if isinstance(bad, str) and len(bad.strip()) >= 6:
                    self.assertNotIn(bad.strip(), str(ctx.exception))

        self.assertEqual(classify_non_usb_serial("192.168.1.42:5555"), "tcp")
        self.assertEqual(classify_non_usb_serial("emulator-5554"), "emulator")
        self.assertEqual(
            classify_non_usb_serial("adb-PA8110-xyz._adb-tls-connect._tcp"),
            "mdns",
        )

    def test_allowlist_blocks_pii_and_unknown_props(self) -> None:
        for prop in ALLOWED_RO_PROPS:
            self.assertTrue(is_allowed_prop(prop), f"expected allowlisted: {prop}")

        disallowed = [
            "ro.serialno",
            "ro.boot.serialno",
            "ro.boot.wifimacaddr",
            "wifi.interface",
            "persist.sys.timezone",
            "ro.ril.imei",
            "ro.product.bluetooth.name",
            "ro.build.fingerprint",
            "ro.product.model;id",
            "",
        ]
        for prop in disallowed:
            with self.subTest(prop=prop):
                self.assertFalse(is_allowed_prop(prop))

    def test_sanitize_text_redacts_secrets_and_control_chars(self) -> None:
        raw = (
            "\x1b[31mPICO 4\x1b[0m SN=PA8110TEST99 "
            "mac=aa:bb:cc:dd:ee:ff ip=192.168.10.22 ipv6=fe80::1a2b "
            "user=alice@example.com path=/data/user/0/com.example/files\x00end"
        )
        cleaned = sanitize_text(raw, redact_serial="PA8110TEST99")
        self.assertNotIn("PA8110TEST99", cleaned)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", cleaned)
        self.assertNotIn("192.168.10.22", cleaned)
        self.assertNotIn("fe80::1a2b", cleaned)
        self.assertNotIn("alice@example.com", cleaned)
        self.assertNotIn("/data/user/0", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertIn("[REDACTED_SERIAL]", cleaned)
        self.assertIn("[REDACTED_MAC]", cleaned)
        self.assertIn("[REDACTED_IP]", cleaned)
        self.assertIn("[REDACTED_EMAIL]", cleaned)
        self.assertIn("[REDACTED_PATH]", cleaned)

    def test_sanitize_dt_compatible_splits_nul_entries(self) -> None:
        raw = b"pico,phoenix\x00qcom,sxr2130p\x00qcom,sm8250\x00"
        self.assertEqual(
            sanitize_dt_compatible(raw),
            ["pico,phoenix", "qcom,sxr2130p", "qcom,sm8250"],
        )

    def test_parse_memtotal_mib_only(self) -> None:
        meminfo = (
            "MemTotal:        7842816 kB\n"
            "MemFree:         2123456 kB\n"
            "MemAvailable:    4567890 kB\n"
        )
        self.assertEqual(parse_memtotal_mib(meminfo), 7659)
        self.assertIsNone(parse_memtotal_mib("MemFree: 100 kB\n"))
        self.assertIsNone(parse_memtotal_mib("MemTotal: 0 kB\n"))


if __name__ == "__main__":
    unittest.main()
