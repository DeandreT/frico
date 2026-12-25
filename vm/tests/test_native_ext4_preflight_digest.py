# SPDX-License-Identifier: MIT
"""Native VM ext4 preflight on a synthetic filesystem, without launching QEMU."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import ModuleType
import unittest
from unittest import mock

from frico_vm import native_boot
from frico_vm.manifest import DEFAULT_MANIFEST_PATH, load_manifest
from native_boot_cases.fixtures import _make_clean_ext4_manifest


class NativeVmExt4PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ext4 = native_boot._import_frico_system_ext4()
        from frico_system import _ext4_input
        from frico_system.assembler import (
            AssemblyConfig,
            DirectoryLayerSpec,
            assemble_ext4,
        )

        self.ext4_input = _ext4_input
        temporary = tempfile.TemporaryDirectory(prefix="frico-vm-ext4-preflight-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        (self.bundle / "board").mkdir()
        header = bytearray(64)
        header[56:60] = b"ARM\x64"
        kernel = gzip.compress(header, mtime=0)
        (self.bundle / "board/Image.gz").write_bytes(kernel)
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        alt = manifest.alternate_kernels["phoenix-7.2-15"]
        self.runtime = replace(
            manifest,
            packages=(),
            alternate_kernels={
                "phoenix-7.2-15": replace(
                    alt, sha256=hashlib.sha256(kernel).hexdigest(), size=len(kernel)
                ),
            },
        )
        base = self.root / "base"
        base.mkdir()
        layout = _make_clean_ext4_manifest(
            xr_extended=False, with_manager_profile=False
        )
        entries = layout["entries"]
        assert isinstance(entries, list)
        for record in entries:
            guest_path = record["path"]
            assert isinstance(guest_path, str)
            relative = guest_path.lstrip("/")
            path = base / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if record["kind"] == "symlink":
                target = record["target"]
                assert isinstance(target, str)
                path.symlink_to(target)
            else:
                path.write_text(f"fixture {relative}\n", encoding="ascii")
                path.chmod(0o755)
        path = self.bundle / "rootfs/pico4-native-combined.ext4"
        path.parent.mkdir()
        self.image = path
        self.manifest_path = path.with_suffix(".ext4.manifest.json")
        self.manifest = assemble_ext4(
            AssemblyConfig(
                name="vm-ext4-preflight",
                layout="preserve",
                embed_manifest=False,
                base_dir=DirectoryLayerSpec(base),
            ),
            self.image,
            manifest_path=self.manifest_path,
            verify=False,
        )
        self.native = ModuleType("synthetic_native_board_verifier")
        self.native.__dict__["verify_native_bundle"] = mock.Mock(
            return_value=self.native_report()
        )

    def native_report(self) -> dict[str, object]:
        manifest_bytes = self.manifest_path.read_bytes()
        return {
            "verified": True,
            "board_verified": True,
            "target_verified": True,
            "combined_rootfs_verified": True,
            "combined_rootfs_identity": {
                "size_bytes": self.manifest["image"]["image_size_bytes"],
                "sha256": self.manifest["image"]["image_sha256"],
                "manifest_size_bytes": len(manifest_bytes),
                "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            },
        }

    def explicit(
        self,
        *,
        ext4_image: Path | None = None,
        system_ext4_mod: ModuleType | None = None,
    ) -> native_boot.NativeBootVerification:
        return native_boot.verify_native_boot_inputs(
            self.bundle,
            self.root,
            manifest=self.runtime,
            ext4_image=self.image if ext4_image is None else ext4_image,
            ext4_manifest_path=self.manifest_path,
            native_mod=self.native,
            system_ext4_mod=system_ext4_mod,
        )

    def test_explicit_disk_scans_once_and_retains_native_tree_policy(self) -> None:
        with mock.patch.object(
            self.ext4_input,
            "sha256_file_bounded",
            wraps=self.ext4_input.sha256_file_bounded,
        ) as digest:
            report = self.explicit()
        self.assertTrue(report.passed, report.errors)
        self.assertEqual(report.ext4_sha256, self.manifest["image"]["image_sha256"])
        self.assertTrue(report.profile_capabilities["has_native_systemd"])
        digest.assert_called_once()

        policy = deepcopy(self.manifest)
        # Keep a matching image pin, coherent ext4 manifest, and valid entries.
        # The policy still requires a complete native root, not merely a valid ext4 filesystem.
        policy["entries"] = [
            entry
            for entry in policy["entries"]
            if entry["path"] != "/usr/lib/systemd/systemd"
        ]
        policy["entry_count"] = len(policy["entries"])
        self.manifest_path.write_text(json.dumps(policy), encoding="ascii")
        report = self.explicit()
        self.assertFalse(report.passed)
        self.assertIn(
            "Native ext4 missing required native OS file: /usr/lib/systemd/systemd",
            report.errors,
        )

    def test_explicit_mismatch_symlink_short_and_external_evidence_are_refused(
        self,
    ) -> None:
        link = self.root / "link.ext4"
        link.symlink_to(self.image)
        short = self.root / "short.ext4"
        short.write_bytes(b"short")
        manifest = deepcopy(self.manifest)
        manifest["image"]["image_sha256"] = "0" * 64
        self.manifest_path.write_text(json.dumps(manifest), encoding="ascii")
        unpaired = ModuleType("unpaired")
        unpaired_verify = mock.Mock(return_value={"verified": True})
        unpaired.__dict__["verify_ext4_image"] = unpaired_verify
        with mock.patch.object(self.ext4, "discover_e2fs_tools") as tools:
            for image, verifier, diagnostic in (
                (None, None, "Whole-image SHA-256 mismatch"),
                (link, None, "symlink native ext4"),
                (short, None, "outside permitted bounds"),
                (None, unpaired, "paired frico_system verifier"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    report = self.explicit(ext4_image=image, system_ext4_mod=verifier)
                    self.assertFalse(report.passed)
                    self.assertTrue(
                        any(diagnostic in error for error in report.errors),
                        report.errors,
                    )
                    if image is None and verifier is None:
                        self.assertTrue(
                            any(
                                error.startswith(
                                    "ext4 verify: Whole-image SHA-256 mismatch"
                                )
                                for error in report.errors
                            )
                        )
            tools.assert_not_called()
        unpaired_verify.assert_not_called()

        with mock.patch.object(
            self.ext4, "verify_ext4_image", return_value={"verified": True}
        ):
            report = self.explicit()
        self.assertFalse(report.passed)
        self.assertTrue(
            any("Malformed or incomplete" in error for error in report.errors)
        )

    def test_bundled_reopen_rejects_image_and_manifest_changes_after_native_verification(
        self,
    ) -> None:
        with mock.patch.object(
            native_boot, "_import_frico_native", return_value=self.native
        ):
            report = native_boot.verify_native_boot_inputs(
                self.bundle, self.root, manifest=self.runtime
            )
            self.assertTrue(report.passed, report.errors)

            with self.image.open("r+b") as image:
                changed = os.pread(image.fileno(), 1, 0)
                os.pwrite(image.fileno(), bytes((changed[0] ^ 1,)), 0)
                report = native_boot.verify_native_boot_inputs(
                    self.bundle, self.root, manifest=self.runtime
                )
                self.assertFalse(report.passed)
                self.assertIn(
                    "Bundled ext4 image changed after native bundle verification",
                    report.errors,
                )
                os.pwrite(image.fileno(), changed, 0)

            with self.manifest_path.open("ab") as handle:
                handle.write(b" ")
            report = native_boot.verify_native_boot_inputs(
                self.bundle, self.root, manifest=self.runtime
            )
            self.assertFalse(report.passed)
            self.assertIn(
                "Bundled ext4 manifest changed after native bundle verification",
                report.errors,
            )
