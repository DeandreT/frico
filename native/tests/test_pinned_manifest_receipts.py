# SPDX-License-Identifier: MIT
"""Exercise native nested manifest pins through real bundle verification."""

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, cast
import unittest
from unittest.mock import patch

from fixtures import (
    build_complete_integration_kernel_dir,
    build_full_integration_target_pkg_dir,
    populate_full_pico4_runtime_base,
)
from frico_native import builder
from frico_native._bundle_files import ROOTFS_MANIFEST
from frico_native._imports import import_frico_system


@unittest.skipUnless(shutil.which("dtc"), "dtc is required")
class PinnedManifestReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        owned = tempfile.TemporaryDirectory(prefix="frico-native-pinned-bundle-")
        cls.addClassCleanup(owned.cleanup)
        root = Path(owned.name)
        kernel = root / "kernel"
        packages = root / "packages"
        cls.bundle = root / "bundle"
        cls.pin = build_complete_integration_kernel_dir(kernel)
        selections, sums, sums_sha, _ = build_full_integration_target_pkg_dir(packages)
        cls.base, _ = populate_full_pico4_runtime_base(root / "base")
        builder.build_native_bundle(
            kernel_dir=kernel,
            pkg_dir=packages,
            out_dir=cls.bundle,
            sha256sums_path=sums,
            base_dir=cls.base,
            include_manager_profile=True,
            include_wifi=True,
            assemble_rootfs=True,
            kernel_pin_spec=cls.pin,
            target_selections_override=selections,
            expected_sha256sums_sha256=sums_sha,
            verify_integration_pins=False,
        )
        cls.nested = {
            "manager_profile": cls.bundle / "manager-profile/manifest.json",
            "wifi_overlay": cls.bundle / "wifi-overlay/manifest.json",
            "combined_rootfs": cls.bundle / ROOTFS_MANIFEST,
        }

    def setUp(self) -> None:
        self.outer = self.bundle / "manifest.json"
        self.saved = {
            path: path.read_bytes() for path in (*self.nested.values(), self.outer)
        }
        for path, raw in self.saved.items():
            self.addCleanup(path.write_bytes, raw)
        rootfs = self.nested["combined_rootfs"]
        self.rootfs_sha256 = hashlib.sha256(self.saved[rootfs]).hexdigest()
        self.rootfs_size = len(self.saved[rootfs])

    def _replacement(self, path: Path, raw: bytes) -> None:
        pending = path.with_name(f".{path.name}.test-replacement")
        pending.write_bytes(raw)
        pending.chmod(0o600)
        pending.replace(path)

    def test_received_digest_and_size_describe_original_bytes_not_later_names(
        self,
    ) -> None:
        import_frico_system()
        from frico_system import native_boundary

        real_check = native_boundary.check_manifest_pin
        by_raw = {self.saved[path]: path for path in self.nested.values()}
        calls: set[Path] = set()

        def replace_after_read(
            raw: bytes, expected: str, *, allow_large: bool = False
        ) -> tuple[str, bool]:
            result = real_check(raw, expected, allow_large=allow_large)
            if raw in by_raw:
                path = by_raw[raw]
                self.assertNotIn(path, calls)
                calls.add(path)
                self._replacement(path, b'{"not_the_verified_record":true}')
            return result

        with patch.object(
            native_boundary, "check_manifest_pin", side_effect=replace_after_read
        ):
            result = builder.verify_native_bundle(
                self.bundle, kernel_pin_spec=self.pin, verify_integration_pins=False
            )
        self.assertTrue(result["verified"], result["errors"])
        self.assertEqual(calls, set(self.nested.values()))
        identity = result["combined_rootfs_identity"]
        self.assertEqual(identity["manifest_sha256"], self.rootfs_sha256)
        self.assertEqual(identity["manifest_size_bytes"], self.rootfs_size)

    def test_native_manifest_pins_accept_over_eight_mib_through_exactly_sixteen(
        self,
    ) -> None:
        manifest = json.loads(self.saved[self.outer])
        for role, size in (
            ("manager_profile", 8 * 1024 * 1024 + 1),
            ("combined_rootfs", 16 * 1024 * 1024),
        ):
            path = self.nested[role]
            raw = self.saved[path].ljust(size, b" ")
            self.assertEqual(len(raw), size)
            self._replacement(path, raw)
            manifest[role]["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
            if role == "combined_rootfs":
                manifest[role]["manifest_size_bytes"] = size
        self._replacement(self.outer, json.dumps(manifest).encode())

        result = builder.verify_native_bundle(
            self.bundle, kernel_pin_spec=self.pin, verify_integration_pins=False
        )
        self.assertTrue(result["verified"], result["errors"])
        self.assertTrue(result["manager_profile_verified"])
        receipt = result["combined_rootfs_identity"]
        self.assertEqual(
            receipt["manifest_sha256"], manifest["combined_rootfs"]["manifest_sha256"]
        )
        self.assertEqual(receipt["manifest_size_bytes"], 16 * 1024 * 1024)

        path = self.nested["combined_rootfs"]
        oversized = path.read_bytes() + b" "
        self._replacement(path, oversized)
        manifest["combined_rootfs"]["manifest_sha256"] = hashlib.sha256(
            oversized
        ).hexdigest()
        manifest["combined_rootfs"]["manifest_size_bytes"] = len(oversized)
        self._replacement(self.outer, json.dumps(manifest).encode())
        result = builder.verify_native_bundle(
            self.bundle, kernel_pin_spec=self.pin, verify_integration_pins=False
        )
        self.assertFalse(result["combined_rootfs_verified"])
        self.assertNotIn("combined_rootfs_identity", result)
        self.assertTrue(
            any("exceeds the JSON size limit" in error for error in result["errors"])
        )

    def test_target_rust_reread_and_default_frame_keep_the_eight_mib_cap(self) -> None:
        import_frico_system()
        from frico_target._staged_overlay import StagedTreeRefusal, verify_target_tree

        from frico_system import native_boundary

        stage = self.bundle / "target"
        path = stage / "manifest.json"
        saved = path.read_bytes()
        self.addCleanup(path.write_bytes, saved)
        manifest = json.loads(saved)
        records = manifest["staged_files"]
        paths = [entry["relative_path"] for entry in records]
        files = [
            index for index, entry in enumerate(records) if entry["kind"] == "file"
        ]
        limit = 8 * 1024 * 1024
        at_limit = saved.ljust(limit, b" ")
        digest = hashlib.sha256(at_limit).hexdigest()
        self._replacement(path, at_limit)
        self.assertEqual(
            native_boundary.check_manifest_pin(at_limit, digest), (digest, True)
        )
        report = verify_target_tree(stage, digest, paths, files, None)
        self.assertEqual(report.tree_sha256, manifest["overlay_tree_sha256"])

        over_limit = at_limit + b" "
        digest = hashlib.sha256(over_limit).hexdigest()
        self._replacement(path, over_limit)
        with self.assertRaises(native_boundary.ArtifactEngineUnavailable):
            native_boundary.check_manifest_pin(over_limit, digest)
        self.assertEqual(
            native_boundary.check_manifest_pin(over_limit, digest, allow_large=True),
            (digest, True),
        )
        with self.assertRaisesRegex(StagedTreeRefusal, "manifest"):
            verify_target_tree(stage, digest, paths, files, None)
        with (
            patch.dict(os.environ, {"FRICO_RS_BIN": str(stage / "missing/frico-rs")}),
            self.assertRaises(native_boundary.ArtifactEngineUnavailable),
        ):
            native_boundary.check_manifest_pin(over_limit, digest, allow_large=True)

    def test_compare_consumes_exact_verified_overlay_records(self) -> None:
        expected = {
            role: json.loads(self.saved[self.nested[role]])["staged_files"][0]
            for role in ("manager_profile", "wifi_overlay")
        }
        original_verify = cast(
            Callable[..., dict[str, Any]], builder.verify_native_bundle
        )

        def substitute_after_verify(*args: object, **kwargs: object) -> object:
            result = original_verify(*args, **kwargs)
            self.assertTrue(result["verified"], result["errors"])
            for role in expected:
                self._replacement(self.nested[role], b'{"staged_files":[]}')
            self._replacement(self.outer, b"{}")
            return result

        with (
            patch.object(
                builder, "verify_native_bundle", side_effect=substitute_after_verify
            ),
            patch.object(builder, "compare_base_rootfs", return_value={}) as compare,
        ):
            builder.compare_bundle_to_base(
                self.bundle,
                self.base,
                kernel_pin_spec=self.pin,
                verify_integration_pins=False,
            )
        entries = compare.call_args.args[1]
        for role, entry in expected.items():
            self.assertIn({**entry, "overlay_source": role.replace("_", "-")}, entries)

    def test_malformed_wrong_pin_wrong_role_and_wrong_size_refuse(self) -> None:
        for role, mutation, diagnostic in (
            (
                "manager_profile",
                "malformed",
                "Cannot parse manager-profile/manifest.json",
            ),
            (
                "manager_profile",
                "hash",
                "manager-profile/manifest.json SHA-256 mismatch",
            ),
            ("wifi_overlay", "malformed", "Malformed wifi-overlay/manifest.json"),
            ("wifi_overlay", "hash", "wifi-overlay/manifest.json SHA-256 mismatch"),
            (
                "wifi_overlay",
                "oversized",
                "exceeds size limit (1048577 bytes > 1048576 bytes)",
            ),
            (
                "combined_rootfs",
                "hash",
                "Combined rootfs ext4 manifest digest/size mismatch",
            ),
            (
                "combined_rootfs",
                "size",
                "Combined rootfs ext4 manifest digest/size mismatch",
            ),
            (
                "combined_rootfs",
                "role",
                "Combined rootfs tree SHA-256 does not match its ext4 manifest",
            ),
        ):
            path = self.nested[role]
            manifest = json.loads(self.saved[self.outer])
            with self.subTest(role=role, mutation=mutation):
                if mutation in {"malformed", "role"}:
                    raw = (
                        b"{bad json"
                        if mutation == "malformed"
                        else self.saved[self.nested["manager_profile"]]
                    )
                    self._replacement(path, raw)
                    manifest[role]["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
                    if role == "combined_rootfs":
                        manifest[role]["manifest_size_bytes"] = len(raw)
                elif mutation == "oversized":
                    self._replacement(path, b"{}" + b" " * (1024 * 1024 - 1))
                elif mutation == "hash":
                    manifest[role]["manifest_sha256"] = "0" * 64
                else:
                    manifest[role]["manifest_size_bytes"] += 1
                try:
                    self._replacement(self.outer, json.dumps(manifest).encode())
                    result = builder.verify_native_bundle(
                        self.bundle,
                        kernel_pin_spec=self.pin,
                        verify_integration_pins=False,
                    )
                    self.assertFalse(result["verified"], result["errors"])
                    self.assertFalse(result[f"{role}_verified"], result["errors"])
                    self.assertTrue(
                        any(diagnostic in error for error in result["errors"]),
                        result["errors"],
                    )
                    if role == "combined_rootfs":
                        self.assertNotIn("combined_rootfs_identity", result)
                finally:
                    path.write_bytes(self.saved[path])
                    self.outer.write_bytes(self.saved[self.outer])

    def test_missing_pair_refuses_without_a_local_digest_fallback(self) -> None:
        import_frico_system()
        from frico_system import native_boundary

        real_check = native_boundary.check_manifest_pin
        wifi_raw = self.saved[self.nested["wifi_overlay"]]
        missing = self.bundle / "missing-pair/frico-rs"

        def check(
            raw: bytes, expected: str, *, allow_large: bool = False
        ) -> tuple[str, bool]:
            if raw == wifi_raw:
                with patch.dict(os.environ, {"FRICO_RS_BIN": str(missing)}):
                    return real_check(raw, expected, allow_large=allow_large)
            return real_check(raw, expected, allow_large=allow_large)

        with patch.object(native_boundary, "check_manifest_pin", side_effect=check):
            result = builder.verify_native_bundle(
                self.bundle, kernel_pin_spec=self.pin, verify_integration_pins=False
            )
        self.assertFalse(result["wifi_overlay_verified"])
        self.assertTrue(result["manager_profile_verified"])
        self.assertIn(
            "wifi-overlay/ verification error: The offline Rust artifact engine is unavailable or incompatible.",
            result["errors"],
        )
