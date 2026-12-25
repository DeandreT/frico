# SPDX-License-Identifier: MIT
"""Native bundles must bind their independent pins without rescanning inputs."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import json
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING, Any
import unittest
from unittest import mock

from fixtures import (
    build_synthetic_kernel_dir,
    build_synthetic_target_pkg_dir,
    populate_minimal_steamframe_base,
)
from frico_native import builder
from frico_native._imports import import_frico_system, import_frico_target

if TYPE_CHECKING:
    from frico_system.integrity import FileCheck, IntegrityError


class NativeBundlePreflightDigestTests(unittest.TestCase):
    def test_bundle_uses_verified_target_and_one_image_scan(self) -> None:
        _, ext4, integrity, _ = import_frico_system()
        _, _, target_verifier = import_frico_target()
        from frico_target import verifier as frico_target_verifier

        from frico_system import integrity as frico_integrity

        with tempfile.TemporaryDirectory(prefix="frico-native-preflight-") as temp:
            root = Path(temp)
            bundle = root / "bundle"
            pin = build_synthetic_kernel_dir(root / "kernel")
            selected, sums, sums_pin = build_synthetic_target_pkg_dir(root / "packages")
            base = populate_minimal_steamframe_base(root / "base")
            native_manifest = builder.build_native_bundle(
                kernel_dir=root / "kernel",
                pkg_dir=root / "packages",
                out_dir=bundle,
                sha256sums_path=sums,
                expected_sha256sums_sha256=sums_pin,
                base_dir=base,
                include_manager_profile=True,
                assemble_rootfs=True,
                kernel_pin_spec=pin,
                target_selections_override=selected,
            )
            image = bundle / native_manifest["combined_rootfs"]["relative_path"]
            target_manifest = bundle / "target/manifest.json"
            native_path = bundle / "manifest.json"
            original_json = builder._read_json_nofollow
            original_integrity = frico_integrity.check_files
            scans: list[Path] = []

            def guard_read(path: Path, label: str) -> tuple[dict[str, Any], str]:
                self.assertNotEqual(
                    path,
                    target_manifest,
                    "native verifier reopened target/manifest.json",
                )
                return original_json(path, label)

            def observe_scans(
                checks: Sequence[FileCheck],
            ) -> Iterator[tuple[str, int] | IntegrityError]:
                for check in checks:
                    if check.path.exists() and os.path.samefile(check.path, image):
                        scans.append(check.path)
                return original_integrity(checks)

            with (
                mock.patch.object(
                    builder, "_read_json_nofollow", side_effect=guard_read
                ),
                mock.patch.object(integrity, "check_files", side_effect=observe_scans),
            ):
                report = builder.verify_native_bundle(bundle, kernel_pin_spec=pin)
            self.assertTrue(report["verified"], report["errors"])
            self.assertTrue(report["target_verified"])
            self.assertTrue(report["combined_rootfs_verified"])
            self.assertEqual(len(scans), 1)

            original_verify = frico_target_verifier.verify_staged_target
            for value in (None, True, 0):

                def wrong_standalone(
                    path: Path,
                    *,
                    validate_xr: bool = True,
                    expected_manifest_sha256: str | None = None,
                    expected_tree_sha256: str | None = None,
                    expected_value: bool | int | None = value,
                ) -> dict[str, Any]:
                    result = original_verify(
                        path,
                        validate_xr=validate_xr,
                        expected_manifest_sha256=expected_manifest_sha256,
                        expected_tree_sha256=expected_tree_sha256,
                    )
                    if expected_value is None:
                        result.pop("include_standalone_session")
                    else:
                        result["include_standalone_session"] = expected_value
                    return result

                with (
                    self.subTest(standalone=value),
                    mock.patch.object(
                        builder, "_read_json_nofollow", side_effect=guard_read
                    ),
                    mock.patch.object(
                        target_verifier,
                        "verify_staged_target",
                        side_effect=wrong_standalone,
                    ),
                ):
                    other = builder.verify_native_bundle(bundle, kernel_pin_spec=pin)
                self.assertFalse(other["target_verified"])
                self.assertIn(
                    "target/ verification error: target/manifest.json include_standalone_session does not match bundle manifest.json",
                    other["errors"],
                )

            # Keep the valid inner manifest, alter only the independently recorded bundle image pin.
            native_manifest = json.loads(native_path.read_text(encoding="utf-8"))
            native_manifest["combined_rootfs"]["sha256"] = "0" * 64
            native_path.write_text(json.dumps(native_manifest), encoding="utf-8")
            with mock.patch.object(ext4, "discover_e2fs_tools") as tools:
                report = builder.verify_native_bundle(bundle, kernel_pin_spec=pin)
            self.assertFalse(report["combined_rootfs_verified"])
            self.assertIn(
                "Combined rootfs verification error: Combined rootfs ext4 image SHA-256/size mismatch",
                report["errors"],
            )
            tools.assert_not_called()
