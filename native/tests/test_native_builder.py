# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded offline positive/negative tests for ``frico_native`` board bundle builder."""

from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest

from fixtures import (
    build_synthetic_kernel_dir,
    build_synthetic_target_pkg_dir,
    make_synthetic_arm64_image_gz,
)
from frico_native import (
    KERNEL_PIN,
    BundleBuildError,
    build_native_bundle,
    verify_native_bundle,
)
from frico_native._imports import import_frico_target, repo_root
from frico_native.cli import main as cli_main


def _require_dtc() -> None:
    if shutil.which("dtc") is None:
        raise unittest.SkipTest("dtc not available in PATH")


class TestNativeBundleBuilder(unittest.TestCase):
    def test_cli_plan_reports_exact_upstream_pins_without_writes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["plan", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["kernel"]["pin"]["tag"], "phoenix/7.2-15")
        self.assertEqual(
            doc["kernel"]["pin"]["commit"],
            "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
        )
        kfiles = {f["canonical_name"]: f for f in doc["kernel"]["files"]}
        self.assertEqual(
            set(kfiles.keys()),
            {"Image.gz", "sm8250-pico4-phoenix.dtb", "config", "version"},
        )
        self.assertEqual(
            kfiles["Image.gz"]["accepted_input_names"],
            ["Image.gz", "phoenix-7.2-15-Image.gz"],
        )
        self.assertEqual(
            kfiles["Image.gz"]["sha256"],
            "d6dd40013764f7bc4cbc510d892ce82aacc3ccad9a75fdb41df4c7925c80dc89",
        )
        self.assertEqual(
            kfiles["sm8250-pico4-phoenix.dtb"]["sha256"],
            "d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69",
        )
        self.assertEqual(
            kfiles["config"]["sha256"],
            "1a11b02cfcce1f6b937b1b2958fd9e9a9c0b5c0b26cc0da6f2bb6323b0f981e3",
        )
        self.assertEqual(
            kfiles["version"]["sha256"],
            "09c671222d5f2fced0b46bdcd76e4c98c55b06ab74f1847a95ceb88a61ac1049",
        )
        self.assertEqual(doc["target"]["upstream_pin"]["tag"], "2026.12.6")
        self.assertEqual(len(doc["target"]["selected_packages"]), 12)
        self.assertFalse(doc["boundaries"]["boot_ready"])
        self.assertFalse(doc["boundaries"]["flashable_image"])

    def test_cli_plan_fails_closed_on_missing_or_mismatched_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-nat-plan-") as td:
            root = Path(td)
            inp = root / "inputs"
            inp.mkdir()
            (inp / "version").write_text("7.2.0-pico4\n", encoding="utf-8")
            (inp / "config").write_text("wrong-config\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["plan", "--inputs-dir", str(inp), "--format", "json"])
            self.assertEqual(rc, 2)
            doc = json.loads(buf.getvalue())
            self.assertFalse(doc["all_inputs_ready"])
            kfiles = {f["canonical_name"]: f for f in doc["kernel"]["files"]}
            self.assertTrue(kfiles["version"]["pin_verified"])
            self.assertFalse(kfiles["config"]["pin_verified"])
            self.assertFalse(kfiles["Image.gz"]["present"])

    def test_end_to_end_build_and_verify_with_image_aliases_and_opt_in_manager_profile(
        self,
    ) -> None:
        _require_dtc()
        _, _, target_verifier = import_frico_target()
        with tempfile.TemporaryDirectory(prefix="frico-nat-e2e-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(
                kdir,
                image_filename="phoenix-7.2-15-Image.gz",  # vm/ alias!
                optional_modules=("CONFIG_SND_ALOOP", "CONFIG_VIRTIO_PCI"),
            )
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)

            # 1. Default build (no --include-manager-profile)
            out1 = root / "bundle-default"
            man1 = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out1,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=False,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            self.assertEqual(stat.S_IMODE(out1.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((out1 / "board").stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((out1 / "manifest.json").stat().st_mode), 0o600
            )
            self.assertTrue((out1 / "board" / "Image.gz").is_file())
            self.assertFalse(man1["boot_ready"])
            self.assertFalse(man1["flashable_image"])
            self.assertEqual(
                man1["verdict_status"],
                "verified-offline-board-bundle-not-hardware-boot-ready",
            )
            # Recorded input alias provenance
            img_rec = next(
                f for f in man1["board"]["files"] if f["canonical_name"] == "Image.gz"
            )
            self.assertEqual(img_rec["input_filename"], "phoenix-7.2-15-Image.gz")

            drv = man1["board"]["driver_module_analysis"]
            self.assertTrue(drv["all_required_pico4_drivers_builtin"])
            self.assertFalse(drv["required_loadable_modules_needed"])
            self.assertFalse(drv["host_modules_copied"])
            self.assertEqual(drv["optional_unshipped_modules_count"], 2)
            self.assertEqual(
                drv["optional_unshipped_modules"],
                ["CONFIG_SND_ALOOP", "CONFIG_VIRTIO_PCI"],
            )

            sm = man1["board"]["steamos_manager_dtb_match"]
            self.assertTrue(sm["matched"])
            self.assertFalse(sm["ambiguous_shadowing"])
            self.assertEqual(sm["device_model"], ["pico_4", "phoenix"])
            self.assertFalse(sm["manager_binary_executed"])
            self.assertFalse(sm["manager_service_running"])

            self.assertIsNone(man1["manager_profile"])
            self.assertFalse((out1 / "manager-profile").exists())
            self.assertTrue(man1["target"]["xr_contract_validation"]["passed"])

            ver1 = verify_native_bundle(out1, kernel_pin_spec=kpin)
            self.assertTrue(ver1["verified"], ver1["errors"])
            self.assertIsNone(ver1["manager_profile_verified"])

            # 2. Opt-in --include-manager-profile build must NOT alter target/ overlay!
            out2 = root / "bundle-with-mgr"
            previous_umask = os.umask(0o077)
            try:
                man2 = build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=out2,
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    include_manager_profile=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            finally:
                os.umask(previous_umask)
            self.assertIsNotNone(man2["manager_profile"])
            self.assertTrue(man2["manager_profile"]["separate_from_target_overlay"])
            self.assertTrue(man2["manager_profile"]["identity_only"])
            self.assertFalse(man2["manager_profile"]["auto_tuning"])
            mgr_file = (
                out2
                / "manager-profile"
                / "overlay"
                / "usr/share/steamos-manager/devices/pico-phoenix.toml"
            )
            self.assertTrue(mgr_file.is_file())
            self.assertEqual(stat.S_IMODE(mgr_file.stat().st_mode), 0o644)
            manager_dir = out2 / "manager-profile"
            self.assertEqual(stat.S_IMODE(manager_dir.stat().st_mode), 0o700)
            for directory in mgr_file.parents:
                if directory == manager_dir:
                    break
                self.assertEqual(
                    stat.S_IMODE(directory.stat().st_mode), 0o755, directory
                )

            # target/ overlay tree digest is byte-for-byte identical and independently verified!
            self.assertEqual(
                man1["target"]["overlay_tree_sha256"],
                man2["target"]["overlay_tree_sha256"],
            )
            tgt_only_ver = target_verifier.verify_staged_target(
                out2 / "target", validate_xr=True
            )
            self.assertTrue(tgt_only_ver["verified"], tgt_only_ver["errors"])
            self.assertFalse(
                (
                    out2
                    / "target"
                    / "overlay"
                    / "usr/share/steamos-manager/devices/pico-phoenix.toml"
                ).exists()
            )

            ver2 = verify_native_bundle(out2, kernel_pin_spec=kpin)
            self.assertTrue(ver2["verified"], ver2["errors"])
            self.assertTrue(ver2["manager_profile_verified"])

            # Tampering with manager-profile fails read-only verify
            mgr_file.write_text(
                '[[device]]\ndt.compatible = "qcom,sm8650"\ndevice = "x"\nvariant = "y"\n',
                encoding="utf-8",
            )
            ver2_bad = verify_native_bundle(out2, kernel_pin_spec=kpin)
            self.assertFalse(ver2_bad["verified"])
            self.assertFalse(ver2_bad["manager_profile_verified"])

            # Tampering with board/ fails read-only verify
            (out1 / "board" / "extra.ko").write_bytes(b"host-module-forbidden")
            ver1_bad = verify_native_bundle(out1, kernel_pin_spec=kpin)
            self.assertFalse(ver1_bad["verified"])
            self.assertTrue(any("extra.ko" in e for e in ver1_bad["errors"]))

    def test_verify_rejects_malformed_metadata_and_unexpected_optional_artifacts(
        self,
    ) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-verify-") as td:
            root = Path(td)
            kdir, pdir, out = root / "kernel", root / "pkgs", root / "bundle"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            path = out / "manifest.json"
            original = path.read_bytes()
            manifest = json.loads(original)
            self.assertTrue(verify_native_bundle(out, kernel_pin_spec=kpin)["verified"])
            cases = (
                ("schema_version", {"schema_version": 77}),
                ("schema_version", {"schema_version": True}),
                ("boot_ready", {"boot_ready": True}),
                ("flashable_image", {"flashable_image": 0}),
                ("verdict_status", {"verdict_status": "Ready to flash"}),
                ("reports", {"reports": {}}),
                (
                    "board.files",
                    {"board": {"files": [None, *manifest["board"]["files"][1:]]}},
                ),
                ("combined_rootfs", {"combined_rootfs": []}),
            )
            for error, changes in cases:
                with self.subTest(changes=changes):
                    path.write_text(
                        json.dumps({**manifest, **changes}), encoding="utf-8"
                    )
                    result = verify_native_bundle(out, kernel_pin_spec=kpin)
                    self.assertFalse(result["verified"])
                    self.assertIn(error, result["errors"][0])
                    self.assertEqual(
                        result["verdict_status"], manifest["verdict_status"]
                    )

            modified = deepcopy(manifest)
            modified["reports"]["board_audit"]["relative_path"] = "../outside.json"
            path.write_text(json.dumps(modified), encoding="utf-8")
            result = verify_native_bundle(out, kernel_pin_spec=kpin)
            self.assertFalse(result["verified"])
            self.assertIn("reports.board_audit.relative_path", result["errors"][0])
            path.write_bytes(original)

            (out / "rootfs").mkdir()
            (out / "manager-profile").symlink_to(
                root / "missing", target_is_directory=True
            )
            reports = out / "reports"
            reports.rename(root / "outside-reports")
            reports.symlink_to(root / "outside-reports", target_is_directory=True)
            result = verify_native_bundle(out, kernel_pin_spec=kpin)
            self.assertFalse(result["verified"])
            for error in (
                "Unexpected rootfs/",
                "Unexpected manager-profile/",
                "reports/ verification error",
            ):
                self.assertTrue(any(error in line for line in result["errors"]), result)

    def test_negative_mismatched_pins_and_duplicate_corrupt_image_alias(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-neg-pins-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)

            # 1. Default production KERNEL_PIN rejects synthetic files
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-default-pin-fail",
                    sha256sums_path=sums_path,
                    kernel_pin_spec=KERNEL_PIN,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-default-pin-fail").exists())

            # 2. Both Image.gz and corrupt phoenix-7.2-15-Image.gz present -> fail closed
            (kdir / "phoenix-7.2-15-Image.gz").write_bytes(b"corrupt-alias")
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-dup-alias-fail",
                    sha256sums_path=sums_path,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            (kdir / "phoenix-7.2-15-Image.gz").unlink()

            # 3. Mismatched SHA256SUMS pin fails closed and leaves no partial output
            bad_sums = root / "BAD_SHA256SUMS"
            bad_sums.write_text("0" * 64 + "  fake.pkg.tar.zst\n", encoding="utf-8")
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-bad-sums",
                    sha256sums_path=bad_sums,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-bad-sums").exists())

            # 4. Existing output dir refused
            existing_out = root / "existing-out"
            existing_out.mkdir()
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=existing_out,
                    sha256sums_path=sums_path,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )

    def test_negative_required_pico4_driver_as_module_without_module_tree_fails(
        self,
    ) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-mod-fail-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(
                kdir,
                config_overrides={"CONFIG_DRM_PANEL_PICO4_LS026B3SA": "m"},
            )
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-mod-fail",
                    sha256sums_path=sums_path,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertIn("CONFIG_DRM_PANEL_PICO4_LS026B3SA", str(ctx.exception))
            self.assertFalse((root / "out-mod-fail").exists())

    def test_negative_non_pico4_dtb_rejected(self) -> None:
        _require_dtc()
        generic_dts = (
            repo_root() / "board" / "tests" / "fixtures" / "mainline_sm8250_generic.dts"
        )
        with tempfile.TemporaryDirectory(prefix="frico-nat-bad-dtb-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(kdir, dts_source=generic_dts)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-bad-dtb",
                    sha256sums_path=sums_path,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            msg = str(ctx.exception)
            self.assertIn("steamos-manager offline DTB check", msg)

    def test_negative_non_4k_arm64_image_header_rejected(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-16k-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(kdir)
            # Replace Image.gz with 16K page flag (bits 2:1 = 0b10 -> 0x4) and update pin to reach header gate
            img_sha, img_size, raw_sha, raw_size = make_synthetic_arm64_image_gz(
                kdir / "Image.gz", flags=0x4
            )
            bad_files = list(kpin.files)
            bad_files[0] = type(bad_files[0])(
                canonical_name="Image.gz",
                accepted_input_names=("Image.gz",),
                sha256=img_sha,
                expected_size=img_size,
                max_bytes=16 * 1024 * 1024,
                upstream_license="GPL-2.0-only",
                role="16K test",
                url="https://example.invalid/Image.gz",
            )
            bad_pin = type(kpin)(
                repository=kpin.repository,
                tag=kpin.tag,
                commit=kpin.commit,
                source_pin_url=kpin.source_pin_url,
                release_base_url=kpin.release_base_url,
                expected_version_text=kpin.expected_version_text,
                expected_banner_substrings=kpin.expected_banner_substrings,
                decompressed_image_sha256=raw_sha,
                decompressed_image_size=raw_size,
                max_decompressed_image_bytes=kpin.max_decompressed_image_bytes,
                files=tuple(bad_files),
            )
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-16k",
                    sha256sums_path=sums_path,
                    kernel_pin_spec=bad_pin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertIn("page size mismatch", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
