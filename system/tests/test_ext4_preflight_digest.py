# SPDX-License-Identifier: MIT
"""Exercise the one-measurement ext4 gate with a real temporary filesystem."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from frico_system import _ext4_input, ext4
from frico_system.assembler import AssemblyConfig, DirectoryLayerSpec, assemble_ext4


class Ext4PreflightDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory(prefix="frico-ext4-digest-")
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        base = self.root / "base"
        base.mkdir()
        for name in ("alpha", "beta"):
            (base / name).write_text(f"fixture {name}\n", encoding="ascii")
        self.path = self.root / "test.ext4"
        self.manifest = assemble_ext4(
            AssemblyConfig(
                name="preflight",
                base_dir=DirectoryLayerSpec(base),
                embed_manifest=False,
            ),
            self.path,
            verify=False,
        )
        info = self.manifest["image"]
        self.pin = ext4.Ext4ImagePin(info["image_sha256"], info["image_size_bytes"])

    def test_one_measurement_checks_both_pins_and_every_file(self) -> None:
        with mock.patch.object(
            _ext4_input, "sha256_file_bounded", wraps=_ext4_input.sha256_file_bounded
        ) as digest:
            report = ext4.verify_ext4_image(
                self.path,
                manifest=self.manifest,
                expected_image=self.pin,
                check_all_bytes=True,
                require_ext4_magic=True,
                max_image_bytes=self.pin.size_bytes,
            )
        digest.assert_called_once()
        self.assertTrue(report["verified"], report["errors"])
        self.assertEqual(report["image_sha256"], self.pin.sha256)
        self.assertEqual(report["image_size_bytes"], self.pin.size_bytes)
        self.assertEqual(report["checked_file_bytes"], 2)

    def test_mismatched_pins_refuse_before_e2fs_tools(self) -> None:
        other = ext4.Ext4ImagePin("0" * 64, self.pin.size_bytes, "Independent bundle")
        wrong_manifest = deepcopy(self.manifest)
        wrong_manifest["image"]["image_size_bytes"] -= 1
        for manifest, expected, diagnostic in (
            (self.manifest, other, "Independent bundle SHA-256/size mismatch"),
            (wrong_manifest, self.pin, "Whole-image size mismatch"),
        ):
            with (
                self.subTest(diagnostic=diagnostic),
                mock.patch.object(ext4, "discover_e2fs_tools") as tools,
                mock.patch.object(
                    _ext4_input,
                    "sha256_file_bounded",
                    wraps=_ext4_input.sha256_file_bounded,
                ) as digest,
            ):
                report = ext4.verify_ext4_image(
                    self.path,
                    manifest=manifest,
                    expected_image=expected,
                    check_all_bytes=True,
                )
                self.assertFalse(report["verified"])
                self.assertTrue(any(diagnostic in error for error in report["errors"]))
                self.assertEqual(report["checked_file_bytes"], 0)
                digest.assert_called_once()
                tools.assert_not_called()

    def test_filesystem_contents_still_checked_after_matching_image_pins(self) -> None:
        manifest = deepcopy(self.manifest)
        next(entry for entry in manifest["entries"] if entry["path"] == "/alpha")[
            "sha256"
        ] = "0" * 64
        report = ext4.verify_ext4_image(
            self.path, manifest=manifest, expected_image=self.pin, check_all_bytes=True
        )
        self.assertFalse(report["verified"])
        self.assertTrue(report["image_sha256_verified"])
        self.assertEqual(report["checked_file_bytes"], 2)
        self.assertTrue(
            any("/alpha: content mismatch" in error for error in report["errors"])
        )

    def test_symlink_short_oversized_and_malformed_evidence_refused(self) -> None:
        link = self.root / "linked.ext4"
        link.symlink_to(self.path)
        short = self.root / "short.ext4"
        short.write_bytes(b"short")
        with mock.patch.object(ext4, "discover_e2fs_tools") as tools:
            for path, limit, diagnostic in (
                (link, self.pin.size_bytes, "symlink image path"),
                (short, self.pin.size_bytes, "outside permitted bounds"),
                (self.path, self.pin.size_bytes - 1, "outside permitted bounds"),
            ):
                with (
                    self.subTest(diagnostic=diagnostic),
                    self.assertRaisesRegex(ext4.Ext4Error, diagnostic),
                ):
                    ext4.verify_ext4_image(
                        path, max_image_bytes=limit, require_ext4_magic=True
                    )
            manifest = {**self.manifest, "entries": []}
            with self.assertRaisesRegex(ext4.Ext4Error, "non-empty list"):
                ext4.verify_ext4_image(
                    self.path, manifest=manifest, check_all_bytes=True
                )
            tools.assert_not_called()

    def test_path_replacement_after_measurement_is_refused_before_tools(self) -> None:
        original_digest = _ext4_input.sha256_file_bounded
        replacement = self.root / "replacement.ext4"
        replacement.write_bytes(self.path.read_bytes())

        def measure_then_replace(
            path: Path, *, max_bytes: int | None, follow_symlinks: bool
        ) -> tuple[str, int]:
            digest = original_digest(
                path, max_bytes=max_bytes, follow_symlinks=follow_symlinks
            )
            replacement.replace(self.path)
            return digest

        with (
            mock.patch.object(
                _ext4_input, "sha256_file_bounded", side_effect=measure_then_replace
            ),
            mock.patch.object(ext4, "discover_e2fs_tools") as tools,
            self.assertRaisesRegex(ext4.Ext4Error, "Ext4 image changed"),
        ):
            ext4.verify_ext4_image(
                self.path, manifest=self.manifest, check_all_bytes=True
            )
        tools.assert_not_called()
