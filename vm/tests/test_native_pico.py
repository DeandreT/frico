# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""The production guest check never accepts a caller-selected replacement."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from frico_vm import native_boot
from frico_vm._native_pico import lifecycle_passed, require_production_image


class NativePicoTests(unittest.TestCase):
    def test_wrong_image_and_override_refused_before_boot(self) -> None:
        with self.assertRaisesRegex(native_boot.NativeBootError, "exact reviewed"):
            require_production_image(393216000, "0" * 64)
        with patch.object(native_boot, "verify_native_boot_inputs") as verify:
            for vendor, override in ((False, None), (True, Path("other.ext4"))):
                with self.assertRaisesRegex(
                    native_boot.NativeBootError, "vendor-default"
                ):
                    native_boot.run_native_filesystem_boot_check(
                        Path("bundle"),
                        Path("inputs"),
                        vendor_default=vendor,
                        ephemeral_overlay=True,
                        ext4_image=override,
                        pico_lifecycle_header=Path("header"),
                    )
            verify.assert_not_called()

    def test_require_both_cases_unload_and_no_registration(self) -> None:
        def result(case: str, code: int) -> str:
            probe = {
                "case": case,
                "init_result": code,
                "passed": True,
                "executed_driver_variant": "pico-only",
                "executed_driver_sha256": "41dac80eacef7ad94ab0af02e8f03cca438de3fa304f42ef124ccde0d51bed98",
                "executed_driver_bytes": 1671032,
                "devices": [],
                "activation_verified": False,
                "pose_callbacks": [0, 0, 0],
                "dlclose_returned": True,
                "cleanup_returned": False,
            }
            return "FRICO_PICO_LIFECYCLE=" + json.dumps(
                {"case": case, "exit_code": 0, "probe": probe}
            )

        first = result("missing-settings", 105)
        second = result("no-hardware", 108)
        good = f"{first}\n{second}\nFRICO_PICO_DEPENDENCIES_OK"
        self.assertTrue(lifecycle_passed(good))
        for bad in (
            good.replace(first, ""),
            good + "\n" + second,
            good.replace("108", "0"),
            good.replace('"devices": []', '"devices": ["hmd"]'),
            good.replace('"exit_code": 0', '"exit_code": 1'),
            good.replace('"dlclose_returned": true', '"dlclose_returned": false'),
            good.replace("pico-only", "controller-fixture"),
            good.replace("FRICO_PICO_DEPENDENCIES_OK", ""),
        ):
            self.assertFalse(lifecycle_passed(bad))
