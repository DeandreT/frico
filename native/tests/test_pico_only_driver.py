# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Check the fixed native OpenVR selection without starting any XR service."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from frico_native import BundleBuildError, build_native_bundle, verify_native_bundle
from frico_native._pico_driver import driver_record, stage_injection


class PicoOnlyDriverTests(unittest.TestCase):
    def test_requires_clean_combined_assembly(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "driver.so"
            source.write_bytes(b"untrusted")
            for assemble, replace in ((False, False), (True, True)):
                with (
                    self.subTest(assemble=assemble, replace=replace),
                    self.assertRaisesRegex(
                        BundleBuildError, "--pico-only-driver requires"
                    ),
                ):
                    build_native_bundle(
                        kernel_dir=root,
                        pkg_dir=root,
                        base_dir=root,
                        out_dir=root / "out",
                        pico_only_driver=source,
                        assemble_rootfs=assemble,
                        allow_overlay_replace=replace,
                    )
            self.assertFalse((root / "out").exists())

    @unittest.skipUnless(
        os.environ.get("FRICO_PICO_DRIVER_FIXTURE"), "needs pinned FOSS inputs"
    )
    def test_real_combined_image_and_rebound_manifest(self) -> None:
        fixture = Path(os.environ["FRICO_PICO_DRIVER_FIXTURE"])
        with TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "native"
            manifest = build_native_bundle(
                kernel_dir=fixture / "archives",
                pkg_dir=fixture / "archives",
                base_dir=fixture / "client/base",
                out_dir=bundle,
                pico_only_driver=fixture / "pico-only.so",
                assemble_rootfs=True,
            )
            rootfs = manifest["combined_rootfs"]
            pin = driver_record()
            self.assertEqual(rootfs["pico_only_driver"], pin)
            stock = bundle / "target/overlay" / pin["path"].lstrip("/")
            self.assertEqual(
                hashlib.sha256(stock.read_bytes()).hexdigest(), pin["stock_sha256"]
            )
            result = verify_native_bundle(bundle)
            self.assertTrue(result["verified"], result["errors"])
            self.assertTrue(result["pico_only_driver_verified"])

            # Neither direction of the swap is interchangeable. Check these
            # against real files without changing the input or stock overlay.
            scratch = Path(tmp)
            with self.assertRaisesRegex(BundleBuildError, "PICO-only plugin"):
                stage_injection(bundle / "target/overlay", stock, scratch)
            fake_stock = scratch / "other" / pin["path"].lstrip("/")
            fake_stock.parent.mkdir(parents=True)
            with self.assertRaisesRegex(BundleBuildError, "staging failed"):
                stage_injection(scratch / "other", fixture / "pico-only.so", scratch)
            wrong = bytearray(stock.read_bytes())
            wrong[-1] ^= 1
            fake_stock.write_bytes(wrong)
            with self.assertRaisesRegex(BundleBuildError, "Stock predecessor SHA-256"):
                stage_injection(scratch / "other", fixture / "pico-only.so", scratch)

            path = bundle / "manifest.json"
            del rootfs["pico_only_driver"]
            path.write_text(json.dumps(manifest))
            result = verify_native_bundle(bundle)
            self.assertFalse(result["verified"])
            self.assertNotIn("pico_only_driver_verified", result)
            self.assertIn("Undeclared", str(result["errors"]))

            # Even a self-consistent updated outer digest must not authorize a
            # different plugin at the SteamVR loader's canonical path.
            rootfs["pico_only_driver"] = pin
            inner = bundle / rootfs["manifest_relative_path"]
            doc = json.loads(inner.read_bytes())
            entry = next(item for item in doc["entries"] if item["path"] == pin["path"])
            entry["sha256"] = pin["stock_sha256"]
            raw = json.dumps(doc).encode()
            inner.write_bytes(raw)
            rootfs["manifest_size_bytes"] = len(raw)
            rootfs["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
            path.write_text(json.dumps(manifest))
            result = verify_native_bundle(bundle)
            self.assertFalse(result["verified"])
            self.assertIn("pinned PICO-only", str(result["errors"]))
