# SPDX-License-Identifier: MIT
"""Offline unit, patch, config, bundle, and custody checks for compat_input_candidate."""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from typing import ClassVar, NoReturn
import unittest
from unittest.mock import patch

import compat_input_candidate as candidate
import phoenix_kernel as production
from test_phoenix_kernel import set_config
import test_phoenix_source


def _valid_candidate_config() -> bytes:
    lines = [
        b"# Linux/arm64 7.2.0 Kernel Configuration",
        b"CONFIG_ARM64=y",
        b"CONFIG_64BIT=y",
        b"CONFIG_CC_IS_CLANG=y",
        b"CONFIG_CLANG_VERSION=210108",
        b"CONFIG_IKCONFIG=y",
        b"CONFIG_IKCONFIG_PROC=y",
        *(f"{sym}=y".encode("ascii") for sym in candidate.REQUIRED_INPUT_SYMBOLS),
        *(f"{sym}=y".encode("ascii") for sym in candidate.REQUIRED_COMMUNITY_DRIVERS),
    ]
    return b"\n".join(lines) + b"\n" + candidate.FRAGMENT.read_bytes()


def _synthetic_arm64_image(
    config: bytes,
    *,
    banner: bytes | None = None,
) -> bytes:
    release_banner = (
        banner
        if banner is not None
        else (
            f"Linux version {candidate.KERNEL_RELEASE} "
            "(frico@phoenix-compat-input) (clang version 21.1.8) #dc26a086d974\x00"
        ).encode("ascii")
    )
    ikcfg = b"IKCFG_ST" + gzip.compress(config, mtime=0) + b"IKCFG_ED"
    body = release_banner + b"\x00" * 64 + ikcfg
    total_size = max(0x10000, ((64 + len(body) + 4095) // 4096) * 4096)
    # ARM64 Image header: LE (bit 0 = 0), 4K pages (bits 2:1 = 1 -> flags=2), magic ARM\x64.
    header = struct.pack(
        "<IIQQQQQQII",
        0x91005A4D,
        0x14000000,
        0,
        total_size,
        2,
        0,
        0,
        0,
        0x644D5241,
        0,
    )
    return header + body + b"\x00" * (total_size - 64 - len(body))


class PatchSeriesTests(unittest.TestCase):
    def test_pinned_gpl_patch_series_and_targets(self) -> None:
        records = candidate.verify_patch_series()
        self.assertEqual(len(records), 3)
        self.assertEqual(
            [item["name"] for item in records],
            [name for name, _ in candidate.PATCH_SERIES],
        )
        all_targets: set[str] = set()
        for item in records:
            self.assertEqual(item["license"], "GPL-2.0-only")
            all_targets.update(item["targets"])
        self.assertEqual(all_targets, set(candidate.ALLOWED_PATCH_TARGETS))

    def test_rejects_tampered_extra_missing_or_symlink_patch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compat-patch-test-") as directory:
            patch_copy = Path(directory) / "patches"
            shutil.copytree(candidate.PATCH_DIR, patch_copy)
            self.assertEqual(len(candidate.verify_patch_series(patch_copy)), 3)

            extra = patch_copy / "0004-extra.patch"
            extra.write_text(
                "SPDX-License-Identifier: GPL-2.0-only\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(production.AuditError, "unexpected patch set"):
                candidate.verify_patch_series(patch_copy)
            extra.unlink()

            first = patch_copy / candidate.PATCH_SERIES[0][0]
            original = first.read_bytes()
            first.write_bytes(original + b"\n")
            with self.assertRaisesRegex(production.AuditError, "patch digest mismatch"):
                candidate.verify_patch_series(patch_copy)
            first.write_bytes(original)

            outside = Path(directory) / "outside.patch"
            outside.write_bytes(original)
            first.unlink()
            first.symlink_to(outside)
            with self.assertRaisesRegex(
                production.AuditError, "invalid artifact type or size"
            ):
                candidate.verify_patch_series(patch_copy)

    def test_rejects_unapproved_patch_target(self) -> None:
        bad = "--- a/arch/arm64/configs/pico4.config\n+++ b/arch/arm64/configs/pico4.config\n"
        with self.assertRaisesRegex(production.AuditError, "unapproved kernel path"):
            candidate._patch_targets(bad, "bad.patch")


class CandidateConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = _valid_candidate_config()

    def test_valid_candidate_config_is_disjoint_from_diagnostic(self) -> None:
        cfg = candidate.audit_config(self.config)
        self.assertTrue(cfg.is_explicitly_disabled("CONFIG_COMPAT"))
        self.assertEqual(cfg.get("CONFIG_64BIT"), "y")
        self.assertEqual(cfg.get("CONFIG_LOCALVERSION"), f'"{candidate.LOCALVERSION}"')
        with self.assertRaises(production.AuditError):
            production.audit_config(self.config)

    def test_rejects_config_compat_enabled_or_stock_localversion(self) -> None:
        with self.assertRaisesRegex(production.AuditError, "CONFIG_COMPAT"):
            candidate.audit_config(set_config(self.config, "CONFIG_COMPAT", b"y"))
        with self.assertRaisesRegex(production.AuditError, "CONFIG_LOCALVERSION"):
            candidate.audit_config(
                set_config(self.config, "CONFIG_LOCALVERSION", b'"-pico4"')
            )
        with self.assertRaisesRegex(production.AuditError, "CONFIG_LOCALVERSION"):
            candidate.audit_config(
                set_config(self.config, "CONFIG_LOCALVERSION_AUTO", b"y")
            )
        with self.assertRaisesRegex(production.AuditError, "64-bit ARM64"):
            candidate.audit_config(set_config(self.config, "CONFIG_64BIT", b"n"))

    def test_rejects_missing_input_or_community_driver_symbols(self) -> None:
        for sym in (
            *candidate.REQUIRED_INPUT_SYMBOLS,
            *candidate.REQUIRED_COMMUNITY_DRIVERS,
        ):
            with (
                self.subTest(sym=sym),
                self.assertRaisesRegex(production.AuditError, sym),
            ):
                candidate.audit_config(set_config(self.config, sym, b"n"))

    def test_rejects_unresolved_fragment(self) -> None:
        with self.assertRaisesRegex(production.AuditError, "resolved"):
            candidate.audit_config(candidate.FRAGMENT.read_bytes())


class CandidatePayloadAndBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = _valid_candidate_config()
        self.image = _synthetic_arm64_image(self.config)
        self.image_gz = gzip.compress(self.image, mtime=0)
        self.dtb = b"synthetic-pico4-dtb"
        self.dtb_sha = production.digest(self.dtb)
        self.files = {
            "Image": self.image,
            "Image.gz": self.image_gz,
            candidate.DT_NAME: self.dtb,
            "config": self.config,
            "version": f"{candidate.KERNEL_RELEASE}\n".encode("ascii"),
        }
        self.enterContext(patch.object(candidate, "RELEASE_DTB_SHA256", self.dtb_sha))
        self.enterContext(
            patch.object(candidate, "parse_dtb_bytes", return_value=object())
        )
        self.board_audit = self.enterContext(
            patch.object(
                candidate,
                "audit_board",
                return_value={"overall_status": candidate.EXPECTED_BOARD_AUDIT_STATUS},
            )
        )

    def _write_bundle(self, directory: Path) -> Path:
        report = candidate.verify_payloads(self.files)
        bundle = directory / "bundle"
        bundle.mkdir(mode=0o700)
        for name, data in self.files.items():
            (bundle / name).write_bytes(data)
        (bundle / candidate.RECORD).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return bundle

    def test_pinned_snapshot_binds_exact_receipt_and_payloads(self) -> None:
        bundle = self._write_bundle(
            Path(self.enterContext(tempfile.TemporaryDirectory()))
        )
        receipt = bundle / candidate.RECORD
        pin = production.digest(receipt.read_bytes())
        snapshot = candidate.pinned_payloads(bundle, pin)
        for wrong in ("", "0" * 64, pin.upper(), production.digest(self.image_gz)):
            with (
                self.subTest(wrong=wrong),
                self.assertRaisesRegex(ValueError, "manifest"),
            ):
                candidate.pinned_payloads(bundle, wrong)
        original = receipt.read_bytes()
        receipt.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "manifest"):
            candidate.pinned_payloads(bundle, pin)
        receipt.write_bytes(original)
        # A second valid gzip encoding still differs from the approved release.
        (bundle / "Image.gz").write_bytes(gzip.compress(self.image, mtime=1))
        with self.assertRaisesRegex(ValueError, "receipt mismatch"):
            candidate.pinned_payloads(bundle, pin)
        self.assertEqual(snapshot, self.files)

    def test_valid_bundle_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compat-bundle-test-") as directory:
            bundle = self._write_bundle(Path(directory))
            report = candidate.audit_bundle(bundle)
            self.assertTrue(report["verified"])
            self.assertFalse(report["config_compat"])
            self.assertTrue(report["config_64bit"])
            self.assertTrue(report["dtb_matches_release_pin"])
            self.assertFalse(report["physical_validation"])
            self.assertEqual(report["kernel_release"], candidate.KERNEL_RELEASE)
            self.assertEqual(len(report["patch_series"]), 3)

    def test_rejects_stock_banner_and_version_collisions(self) -> None:
        stock_img = _synthetic_arm64_image(
            self.config,
            banner=b"Linux version 7.2.0-pico4 (frico@pico4) #dc26a086d974\x00",
        )
        bad_banner = {
            **self.files,
            "Image": stock_img,
            "Image.gz": gzip.compress(stock_img, mtime=0),
        }
        with self.assertRaisesRegex(production.AuditError, "candidate kernel version"):
            candidate.verify_payloads(bad_banner)

        bad_version = {**self.files, "version": b"7.2.0-pico4\n"}
        with self.assertRaisesRegex(production.AuditError, "version file"):
            candidate.verify_payloads(bad_version)

    def test_rejects_gzip_ikconfig_dtb_and_board_audit_failures(self) -> None:
        with self.assertRaisesRegex(production.AuditError, "Image.gz"):
            candidate.verify_payloads(
                {**self.files, "Image.gz": gzip.compress(self.image + b"\x00", mtime=0)}
            )

        alt_img = _synthetic_arm64_image(self.config + b"# trailing\n")
        with self.assertRaisesRegex(production.AuditError, "embedded config"):
            candidate.verify_payloads(
                {
                    **self.files,
                    "Image": alt_img,
                    "Image.gz": gzip.compress(alt_img, mtime=0),
                }
            )

        with self.assertRaisesRegex(production.AuditError, "DTB drifted"):
            candidate.verify_payloads({**self.files, candidate.DT_NAME: b"drifted"})

        self.board_audit.return_value = {"overall_status": "board-audit-failed"}
        with self.assertRaisesRegex(production.AuditError, "full-board DTB/Kconfig"):
            candidate.verify_payloads(self.files)

    def test_rejects_tampered_receipt_extra_member_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compat-bundle-neg-") as directory:
            root = Path(directory)
            bundle = self._write_bundle(root)

            (bundle / "extra.txt").write_text("extra", encoding="utf-8")
            with self.assertRaisesRegex(production.AuditError, "unexpected candidate"):
                candidate.audit_bundle(bundle)
            (bundle / "extra.txt").unlink()

            rec_path = bundle / candidate.RECORD
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            rec["patch_series"][0]["sha256"] = "0" * 64
            rec_path.write_text(json.dumps(rec), encoding="utf-8")
            with self.assertRaisesRegex(production.AuditError, "receipt mismatch"):
                candidate.audit_bundle(bundle)

            outside = root / "outside-version"
            outside.write_bytes(self.files["version"])
            (bundle / "version").unlink()
            (bundle / "version").symlink_to(outside)
            with self.assertRaisesRegex(
                production.AuditError, "invalid artifact type or size"
            ):
                candidate.audit_bundle(bundle)


class CandidateSourceCustodyTests(test_phoenix_source.PhoenixSourceCustodyTests):
    builder: ClassVar[test_phoenix_source._KernelBuilder] = candidate
    consumer: ClassVar[str] = "plan_kernel_build"

    def setUp(self) -> None:
        super().setUp()
        self.apply_patches = self.enterContext(
            patch.object(
                candidate,
                "apply_patch_series",
                return_value=candidate.verify_patch_series(),
            )
        )

    def observe_tree(
        self, tree: Path, output: Path, *args: object, **kwargs: object
    ) -> NoReturn:
        self.assertTrue(tree.parent.name.startswith("compat-input-kbuild-"))
        self.assertEqual(kwargs.get("build_host"), "phoenix-compat-input")
        self.assertEqual(
            kwargs.get("targets"),
            ["Image", "Image.gz", candidate.DEFAULT_DTB_TARGET],
        )
        self.assertEqual(
            kwargs.get("fragments"),
            [tree / candidate.DEFAULT_COMMUNITY_FRAGMENT_REL, candidate.FRAGMENT],
        )
        self.apply_patches.assert_called_once_with(tree)
        super().observe_tree(tree, output, *args, **kwargs)


class CandidateReadOnlyEntryTests(unittest.TestCase):
    def test_help_verify_patches_and_audit_do_not_load_bridge(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="compat-ro-test-") as directory,
            patch.dict(sys.modules, {"frico_system._file_integrity": None}),
            patch.dict(os.environ, {"FRICO_RS_BIN": "/unavailable/frico-rs"}),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            for args in (["--help"], ["build", "--help"]):
                with (
                    patch.object(sys, "argv", ["compat_input_candidate.py", *args]),
                    self.assertRaises(SystemExit) as exc,
                ):
                    candidate.main()
                self.assertEqual(exc.exception.code, 0)
            self.assertIn("--source-archive", stdout.getvalue())

            with patch.object(
                sys, "argv", ["compat_input_candidate.py", "verify-patches"]
            ):
                self.assertEqual(candidate.main(), 0)
            self.assertIn("GPL-2.0-only", stdout.getvalue())

            with patch.object(
                sys,
                "argv",
                ["compat_input_candidate.py", "audit", "--bundle", directory],
            ):
                self.assertEqual(candidate.main(), 1)
            self.assertIn(
                "compat-input-candidate: unexpected candidate bundle members",
                stderr.getvalue(),
            )


@unittest.skipUnless(
    os.environ.get("FRICO_COMPAT_INPUT_TEST_BUNDLE"),
    "actual candidate bundle not supplied",
)
class BuiltCandidateBundleTests(unittest.TestCase):
    def test_built_candidate_bundle_verified_and_isolated(self) -> None:
        bundle = Path(os.environ["FRICO_COMPAT_INPUT_TEST_BUNDLE"])
        report = candidate.audit_bundle(bundle)
        self.assertTrue(report["verified"])
        self.assertFalse(report["config_compat"])
        self.assertTrue(report["config_64bit"])
        self.assertTrue(report["dtb_matches_release_pin"])
        self.assertEqual(
            report["board_audit_status"], candidate.EXPECTED_BOARD_AUDIT_STATUS
        )
        self.assertFalse(report["physical_validation"])
        self.assertEqual(report["kernel_release"], candidate.KERNEL_RELEASE)
        self.assertEqual(
            set(report["sha256"]), set(candidate.LIMITS) - {candidate.RECORD}
        )

        with self.assertRaises(production.AuditError):
            production.audit_bundle(bundle)
        real_config = (bundle / "config").read_bytes()
        with self.assertRaises(production.AuditError):
            candidate.audit_config(set_config(real_config, "CONFIG_COMPAT", b"y"))
        with self.assertRaises(production.AuditError):
            candidate.audit_config(
                set_config(real_config, "CONFIG_LOCALVERSION", b'"-pico4"')
            )


if __name__ == "__main__":
    unittest.main()
