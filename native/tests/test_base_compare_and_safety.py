# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline base comparison, conflict reporting, path safety, and frico_system handoff tests."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from functools import partial
import io
import json
import os
from pathlib import Path
import py_compile
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from frico_native import (
    BaseCompareError,
    BundleBuildError,
    BundleVerifyError,
    PathSafetyError,
    build_native_bundle,
    compare_bundle_to_base,
    verify_native_bundle,
)
from frico_native._imports import repo_root
from frico_native.cli import _render_build_text, build_parser, main as cli_main
from frico_native.safety import (
    create_private_bundle_root,
    validate_existing_input_dir,
    validate_offline_base_dir,
)
from fixtures import (
    build_complete_integration_kernel_dir,
    build_full_integration_target_pkg_dir,
    build_synthetic_kernel_dir,
    build_synthetic_target_pkg_dir,
    make_minimal_elf64,
    populate_full_pico4_runtime_base,
    populate_minimal_steamframe_base,
)


def _require_dtc() -> None:
    if shutil.which("dtc") is None:
        raise unittest.SkipTest("dtc not available in PATH")


def _require_e2fsprogs() -> None:
    for tool in ("mke2fs", "e2fsck", "debugfs"):
        if not (Path("/usr/bin") / tool).is_file() and shutil.which(tool) is None:
            raise unittest.SkipTest(f"Required e2fsprogs tool {tool!r} unavailable")


class TestPathSafetyConfinement(unittest.TestCase):
    def test_refuses_host_system_home_repo_symlink_and_live_proc_paths(self) -> None:
        for forbidden in (
            Path("/"),
            Path("/etc"),
            Path("/usr"),
            Path("/dev"),
            Path("/proc"),
            Path("/sys"),
            Path("/var"),
            Path("/root"),
            Path.home(),
            Path.home() / "private-subdir",
            repo_root(),
            repo_root() / "native" / "forbidden-out",
        ):
            with self.subTest(path=str(forbidden)):
                with self.assertRaises(PathSafetyError):
                    create_private_bundle_root(forbidden)
                with self.assertRaises(PathSafetyError):
                    validate_offline_base_dir(forbidden)

        with tempfile.TemporaryDirectory(prefix="frico-nat-safe-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            os.symlink(real_dir, sym_dir)

            with self.assertRaises(PathSafetyError):
                validate_existing_input_dir(sym_dir, "kernel_dir")
            with self.assertRaises(PathSafetyError):
                validate_offline_base_dir(sym_dir)
            with self.assertRaises(PathSafetyError):
                create_private_bundle_root(sym_dir / "out")

            # Live /proc/1 indicator in base_dir must be refused
            live_base = root / "live-base"
            (live_base / "proc" / "1").mkdir(parents=True)
            with self.assertRaises(PathSafetyError):
                validate_offline_base_dir(live_base)


class TestBaseComparisonAndCombinedRootfs(unittest.TestCase):
    def test_private_stage_paths_are_rejected_before_bundle_or_base_contents(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-firmware-paths-") as tmp:
            root = Path(tmp)
            bundle, base = root / "bundle", root / "base"
            stage_name = "private-stage-sentinel"
            leaf_name = "private-firmware-filename-sentinel"
            separate = root / stage_name
            in_bundle = bundle / "target/overlay" / stage_name
            in_base = base / "usr/lib" / stage_name
            for path in (separate, in_bundle, in_base):
                path.mkdir(parents=True)
                (path / leaf_name).write_text("synthetic private marker", encoding="ascii")
            nested_input = separate / "nested-input"
            nested_input.mkdir()
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)

            overlap = "separate from the base and bundle"
            spelling = "single leading slash and no '..' components"
            confined = "without symlink components"
            cases = (
                ("stage inside target overlay", bundle, base, in_bundle, overlap),
                ("stage inside base", bundle, base, in_base, overlap),
                ("bundle inside stage", nested_input, base, separate, overlap),
                ("base inside stage", bundle, nested_input, separate, overlap),
                ("dot in nested stage", bundle, base, f"{in_bundle.parent}/./{stage_name}", overlap),
                ("double-slash stage", bundle, base, f"/{in_bundle}", spelling),
                ("double-slash bundle", f"/{bundle}", base, in_bundle, spelling),
                ("double-slash base", bundle, f"/{base}", in_base, spelling),
                ("parent component in stage", bundle, base, f"{alias}/../{stage_name}", spelling),
                ("parent component in bundle", f"{base}/../bundle", base, separate, spelling),
                ("parent component in base", bundle, f"{bundle}/../base", separate, spelling),
                ("symlink component in external stage", bundle, base, alias / stage_name, confined),
                ("symlink component in external bundle", alias / bundle.name, base, separate, confined),
                ("symlink component in external base", bundle, alias / base.name, separate, confined),
            )

            def args(b, a, s):
                return ["compare-base", "--bundle", str(b), "--base-dir", str(a),
                        "--firmware-stage", str(s), "--format", "json"]

            with (
                mock.patch("frico_native.builder.verify_native_bundle", return_value={"verified": False}) as verify,
                mock.patch("frico_native.builder.compare_base_rootfs") as compare_base,
                mock.patch("frico_native.firmware_stage.check_firmware_stage") as check_stage,
            ):
                for label, b, a, s, expected in cases:
                    with self.subTest(label=label):
                        output, error = io.StringIO(), io.StringIO()
                        with redirect_stdout(output), redirect_stderr(error):
                            self.assertEqual(cli_main(args(b, a, s)), 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertIn(expected, error.getvalue())
                        self.assertNotIn(stage_name, error.getvalue())
                        self.assertNotIn(leaf_name, error.getvalue())
                verify.assert_not_called()
                compare_base.assert_not_called()
                check_stage.assert_not_called()

                # A legal external path with a dot still reaches pinned verification,
                # which must finish successfully before any stage or base content reads.
                error = io.StringIO()
                with redirect_stderr(error):
                    self.assertEqual(cli_main(args(bundle, base, f"{root}/./{stage_name}")), 2)
                self.assertIn("invalid or unverified bundle", error.getvalue())
                self.assertNotIn(stage_name, error.getvalue())
                self.assertNotIn(leaf_name, error.getvalue())
                self.assertEqual(verify.call_count, 1)
                self.assertEqual(verify.call_args.args, (bundle,))
                compare_base.assert_not_called()
                check_stage.assert_not_called()

    def test_default_compare_does_not_load_private_firmware_tools(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-native-no-firmware-") as tmp:
            root = Path(tmp)
            kdir, pdir, bundle = root / "kernel", root / "packages", root / "bundle"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums, sums_sha = build_synthetic_target_pkg_dir(pdir)
            base = populate_minimal_steamframe_base(root / "base")
            build_native_bundle(
                kernel_dir=kdir, pkg_dir=pdir, out_dir=bundle, sha256sums_path=sums,
                kernel_pin_spec=kpin, target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            args = ["compare-base", "--bundle", str(bundle), "--base-dir", str(base), "--format", "json"]
            with (
                mock.patch("frico_native.cli.compare_bundle_to_base", side_effect=partial(compare_bundle_to_base, kernel_pin_spec=kpin)),
                mock.patch("frico_native.firmware_stage._load_sibling_module") as load_producer,
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(cli_main(args), 0)
                self.assertNotIn("firmware_stage", json.loads(output.getvalue()))

                error = io.StringIO()
                with redirect_stderr(error):
                    self.assertEqual(cli_main([*args, "--firmware-stage", str(base)]), 2)
                self.assertIn("separate from the base and bundle", error.getvalue())
                self.assertNotIn(str(base), error.getvalue())

                (base / "etc/os-release").write_text("ID=steamos\nVARIANT_ID=steamdeck\n", encoding="ascii")
                stage = root / "private-stage"
                stage.mkdir(mode=0o700)
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(cli_main([*args, "--firmware-stage", str(stage)]), 2)
                self.assertFalse(json.loads(output.getvalue())["firmware_stage"]["passed"])
                load_producer.assert_not_called()

    def test_build_handoff_only_recommends_assembly_for_a_clean_subset(self) -> None:
        _require_dtc()
        from frico_native import base_compare

        with tempfile.TemporaryDirectory(prefix="frico handoff's $-") as td:
            root = Path(td)
            kdir, pdir, work = root / "kernel", root / "packages", root / "work"
            kpin = build_complete_integration_kernel_dir(kdir)
            selections, sums, sums_sha, _ = build_full_integration_target_pkg_dir(pdir)
            fixture_build = partial(
                build_native_bundle,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
                verify_integration_pins=False,
            )

            clean, _ = populate_full_pico4_runtime_base(root / "clean base")
            conflicting = populate_minimal_steamframe_base(root / "conflicting base")
            (conflicting / "etc/iwd").mkdir(parents=True, exist_ok=True)
            (conflicting / "etc/iwd/main.conf").write_text("[General]\n", encoding="utf-8")
            semantic = populate_minimal_steamframe_base(root / "shadowed OpenXR")
            xr_override = semantic / "etc/xdg/openxr/1/active_runtime.aarch64.json"
            xr_override.parent.mkdir(parents=True)
            xr_override.write_text("{}", encoding="utf-8")
            blocked = populate_minimal_steamframe_base(root / "blocked base")
            (blocked / "etc/iwd/main.conf").mkdir(parents=True)
            full = populate_minimal_steamframe_base(root / "full-style base")
            suid = full / "usr/bin/sudo"
            suid.write_bytes(make_minimal_elf64())
            suid.chmod(0o4755)

            cases = (
                ("absent", None, None),
                ("clean", clean, "eligible_for_optional_frico_system_assembly"),
                ("conflicting", conflicting, "keep_separate_overlay_and_review_conflicts"),
                ("semantic", semantic, "eligible_for_optional_frico_system_assembly"),
                ("blocked", blocked, "keep_separate_overlay_and_resolve_blockers"),
                ("full", full, "keep_separate_overlay_only_ext4_assembly_ineligible"),
                ("capped", clean, "inconclusive_base_scan_capped"),
            )
            opt_ins = [
                "--include-manager-profile", "--include-standalone-session",
                "--include-wifi", "--include-audio",
            ]
            for case, base, verdict in cases:
                with self.subTest(case=case):
                    out = root / f"bundle {case}"
                    build_args = [
                        "build", "--kernel-dir", str(kdir), "--pkg-dir", str(pdir),
                        "--sha256sums", str(sums), "--work-dir", str(work), "--output", str(out),
                        "--format", "json",
                    ]
                    if base is not None:
                        build_args.extend(["--base-dir", str(base)])
                    if case == "clean":
                        build_args.extend(opt_ins)
                    max_entries = 2 if case == "capped" else base_compare.MAX_BASE_ENTRIES
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with (
                        mock.patch("frico_native.cli.build_native_bundle", side_effect=fixture_build),
                        mock.patch.object(base_compare, "MAX_BASE_ENTRIES", max_entries),
                        redirect_stdout(stdout),
                        redirect_stderr(stderr),
                    ):
                        code = cli_main(build_args)
                    self.assertEqual(code, 0, stderr.getvalue())
                    payload = json.loads(stdout.getvalue())
                    plan = payload["base_comparison_summary"]
                    self.assertEqual(plan["recommended_action"] if plan else None, verdict)
                    if case == "semantic":
                        self.assertEqual(plan["counts"]["semantic_conflicts"], 1)

                    handoff = payload["system_handoff_interface"]
                    manifest_path = out / "manifest.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    self.assertEqual(manifest["system_handoff_interface"], handoff)
                    self.assertIsNone(payload["combined_rootfs"])
                    rendered = _render_build_text(payload)
                    self.assertIn(handoff["guidance"], rendered)
                    self.assertIn(handoff["example_command"], rendered)
                    self.assertNotIn("frico_system assemble", rendered)
                    argv = shlex.split(handoff["example_command"])
                    self.assertEqual(argv[:4], ["PYTHONPATH=native/src", "python3", "-m", "frico_native"])
                    self.assertNotIn("--allow-overlay-replace", argv)
                    parsed = build_parser().parse_args(argv[4:])
                    if case == "clean":
                        self.assertEqual(handoff["action"], "assemble-rootfs")
                        self.assertEqual(parsed.command, "build")
                        self.assertTrue(parsed.assemble_rootfs)
                        self.assertEqual(parsed.base_dir, base)
                        self.assertEqual(
                            (parsed.kernel_dir, parsed.pkg_dir, parsed.sha256sums, parsed.work_dir),
                            (kdir, pdir, sums, work),
                        )
                        self.assertTrue(all(flag in argv for flag in opt_ins))
                        self.assertEqual(parsed.output, Path("/path/to/new-private-native-bundle"))
                        self.assertIn("new private bundle path", handoff["guidance"])
                    else:
                        self.assertEqual(handoff["action"], "compare-base")
                        self.assertEqual(parsed.command, "compare-base")
                        self.assertEqual(parsed.bundle, out)
                        self.assertEqual(parsed.base_dir, base or Path("/path/to/offline-arm64-base"))

                    if case == "absent":
                        # Older manifests contain only the original handoff fields; verify never runs them.
                        legacy = manifest["system_handoff_interface"]
                        del legacy["action"], legacy["guidance"]
                        legacy["example_command"] = "PYTHONPATH=system/src python3 -m frico_system assemble ..."
                        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                        verified = verify_native_bundle(out, kernel_pin_spec=kpin, verify_integration_pins=False)
                        self.assertTrue(verified["verified"], verified["errors"])

    def test_suitable_base_with_opt_in_manager_profile_assembles_verified_ext4(self) -> None:
        _require_dtc()
        _require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-nat-asm-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            base_dir = populate_minimal_steamframe_base(root / "base-sf")
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)

            out = root / "bundle-combined"
            man = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_dir,
                include_manager_profile=True,
                assemble_rootfs=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            bc = man["base_comparison_summary"]
            self.assertEqual(bc["os_classification"], "steam_frame_os")
            self.assertEqual(bc["recommended_action"], "eligible_for_optional_frico_system_assembly")
            self.assertTrue(bc["suitable_for_frico_system_clean_assembly"])
            self.assertEqual(bc["counts"]["file_conflicts"], 0)
            self.assertEqual(bc["hard_blockers"], [])

            cr = man["combined_rootfs"]
            self.assertIsNotNone(cr)
            self.assertTrue(cr["verified"])
            self.assertTrue(cr["e2fsck_clean"])
            self.assertTrue(cr["includes_manager_profile"])
            self.assertFalse(cr["boot_ready"])
            self.assertFalse(cr["flashable_image"])

            # Verify ext4 manifest entries contain both target overlay and opt-in manager profile,
            # with clean 0644 mode and ZERO /manifest.json rootfs pollution.
            ext4_man = json.loads(
                (out / cr["manifest_relative_path"]).read_text(encoding="utf-8")
            )
            entries_by_path = {e["path"]: e for e in ext4_man["entries"]}
            self.assertNotIn("/manifest.json", entries_by_path)
            self.assertIn("/etc/openxr/1/active_runtime.json", entries_by_path)
            self.assertIn("/usr/bin/monado-service", entries_by_path)
            self.assertIn("/usr/share/steamos-manager/devices/steam-frame.toml", entries_by_path)
            mgr_ent = entries_by_path["/usr/share/steamos-manager/devices/pico-phoenix.toml"]
            self.assertEqual(mgr_ent["mode"], "0644")
            self.assertEqual(mgr_ent["uid"], 0)
            self.assertEqual(mgr_ent["gid"], 0)

            # Read-only verify re-verifies board, target, manager-profile, reports, AND combined ext4!
            ver = verify_native_bundle(out, kernel_pin_spec=kpin)
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["manager_profile_verified"])
            self.assertTrue(ver["combined_rootfs_verified"])

            manifest_path = out / "manifest.json"
            original_manifest = manifest_path.read_bytes()
            tampered = json.loads(original_manifest)
            tampered["combined_rootfs"]["manifest_relative_path"] = str(out / cr["manifest_relative_path"])
            manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
            self.assertIn(
                "combined_rootfs.manifest_relative_path",
                verify_native_bundle(out, kernel_pin_spec=kpin)["errors"][0],
            )
            manifest_path.write_bytes(original_manifest)
            rootfs_dir = out / "rootfs"
            external_rootfs = root / "outside-rootfs"
            rootfs_dir.rename(external_rootfs)
            rootfs_dir.symlink_to(external_rootfs, target_is_directory=True)
            try:
                ver = verify_native_bundle(out, kernel_pin_spec=kpin)
                self.assertFalse(ver["verified"])
                self.assertFalse(ver["combined_rootfs_verified"])
                self.assertTrue(any("rootfs/" in error and "symlink" in error for error in ver["errors"]))
            finally:
                rootfs_dir.unlink()
                external_rootfs.rename(rootfs_dir)

            # Standalone CLI compare-base enforces production KERNEL_PIN (rejects synthetic bundle)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "compare-base",
                        "--bundle",
                        str(out),
                        "--base-dir",
                        str(base_dir),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("invalid or unverified bundle", err_buf.getvalue())

            # Python API with explicit synthetic fixture pin succeeds read-only
            cmp_doc = compare_bundle_to_base(out, base_dir, kernel_pin_spec=kpin)
            self.assertTrue(cmp_doc["read_only"])
            self.assertFalse(cmp_doc["base_binaries_executed"])
            self.assertEqual(cmp_doc["merge_plan"]["counts"]["file_conflicts"], 0)

    def test_per_file_and_semantic_conflicts_reported_and_refuse_silent_replace(self) -> None:
        _require_dtc()
        _require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-nat-conf-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            base_dir = populate_minimal_steamframe_base(root / "base-conf")

            # Introduce realistic per-file conflicts & semantic conflicts in base fixture
            (base_dir / "etc" / "iwd").mkdir(parents=True, exist_ok=True)
            (base_dir / "etc" / "iwd" / "main.conf").write_text(
                "[General]\nEnableNetworkConfiguration=true\n", encoding="utf-8"
            )
            (base_dir / "etc" / "openxr" / "1").mkdir(parents=True, exist_ok=True)
            os.symlink(
                "/opt/steamvr/steamxr_linuxarm64.json",
                base_dir / "etc" / "openxr" / "1" / "active_runtime.json",
            )
            # Higher-precedence OpenXR path shadowing /etc/openxr/1/active_runtime.json
            (base_dir / "etc" / "xdg" / "openxr" / "1").mkdir(parents=True, exist_ok=True)
            (base_dir / "etc" / "xdg" / "openxr" / "1" / "active_runtime.aarch64.json").write_text(
                '{"file_format_version":"1.0.0","runtime":{"library_path":"/usr/lib/libopenxr_loader.so.1"}}\n',
                encoding="utf-8",
            )
            # Valve Steam Frame eye-tracking layer conflict
            (base_dir / "usr" / "share" / "openxr" / "1" / "api_layers" / "implicit.d").mkdir(
                parents=True, exist_ok=True
            )
            (
                base_dir
                / "usr"
                / "share"
                / "openxr"
                / "1"
                / "api_layers"
                / "implicit.d"
                / "XrApiLayer_VALVE_fdm_injection.json"
            ).write_text("{}\n", encoding="utf-8")
            # Conflicting existing steamos-manager profile at exact pico-phoenix.toml path
            (base_dir / "usr" / "share" / "steamos-manager" / "devices" / "pico-phoenix.toml").write_text(
                '[[device]]\ndt.compatible = "pico,phoenix"\ndevice = "custom"\nvariant = "custom"\n',
                encoding="utf-8",
            )

            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)

            # 1. Without --assemble-rootfs: succeeds and writes exact conflict report + merge plan
            out_plan = root / "bundle-plan-only"
            man = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_plan,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_dir,
                include_manager_profile=True,
                assemble_rootfs=False,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            self.assertIsNone(man["combined_rootfs"])
            cmp_doc = json.loads(
                (out_plan / "reports" / "base-comparison.json").read_text(encoding="utf-8")
            )
            conflicts_by_path = {c["path"]: c for c in cmp_doc["file_conflicts"]}
            self.assertEqual(conflicts_by_path["/etc/iwd/main.conf"]["conflict_kind"], "content_differs")
            self.assertEqual(
                conflicts_by_path["/etc/openxr/1/active_runtime.json"]["conflict_kind"],
                "symlink_target_differs",
            )
            self.assertEqual(
                conflicts_by_path["/usr/share/steamos-manager/devices/pico-phoenix.toml"]["conflict_kind"],
                "content_differs",
            )
            sem_ids = {s["id"] for s in cmp_doc["runtime_prerequisites"]["semantic_conflicts"]}
            self.assertIn("openxr_search_order_shadowing", sem_ids)
            self.assertIn("steam_frame_foveation_layer_conflict", sem_ids)
            self.assertEqual(
                cmp_doc["merge_plan"]["recommended_action"],
                "keep_separate_overlay_and_review_conflicts",
            )
            self.assertFalse(cmp_doc["merge_plan"]["suitable_for_frico_system_clean_assembly"])

            # 2. --assemble-rootfs WITHOUT --allow-overlay-replace MUST refuse silent replacement!
            with self.assertRaises(BundleBuildError) as ctx:
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "bundle-silent-replace-refused",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=base_dir,
                    include_manager_profile=True,
                    assemble_rootfs=True,
                    allow_overlay_replace=False,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertIn("silently replace", str(ctx.exception))
            self.assertFalse((root / "bundle-silent-replace-refused").exists())

            # 3. Explicit --allow-overlay-replace succeeds when base has no hard suitability blockers
            out_rep = root / "bundle-explicit-replace"
            man_rep = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=out_rep,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                base_dir=base_dir,
                include_manager_profile=True,
                assemble_rootfs=True,
                allow_overlay_replace=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            self.assertTrue(man_rep["combined_rootfs"]["verified"])
            self.assertTrue(man_rep["combined_rootfs"]["allow_overlay_replace_used"])
            self.assertGreaterEqual(man_rep["combined_rootfs"]["overridden_paths_count"], 3)
            self.assertEqual(man_rep["system_handoff_interface"]["action"], "compare-base")

    def test_steamos_manager_unsorted_shadowing_and_hard_blockers_always_refuse_assembly(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-blockers-") as td:
            root = Path(td)
            kdir = root / "kernel"
            pdir = root / "pkgs"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)

            # Build one reference bundle (with opt-in manager profile) for compare-base checks
            ref_bundle = root / "ref-bundle"
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=ref_bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            # Blocker A: differently-named steamos-manager profile matching qcom,sm8250 shadows opt-in profile
            b_shadow = populate_minimal_steamframe_base(root / "base-shadow")
            (b_shadow / "usr/share/steamos-manager/devices/generic-sm8250.toml").write_text(
                '[[device]]\ndt.compatible = "qcom,sm8250"\ndevice = "generic"\nvariant = "sm8250"\n',
                encoding="utf-8",
            )
            cmp_shadow = compare_bundle_to_base(ref_bundle, b_shadow, kernel_pin_spec=kpin)
            self.assertTrue(
                cmp_shadow["runtime_prerequisites"]["steamos_manager_profiles_comparison"][
                    "ambiguous_shadowing_with_opt_in_profile"
                ]
            )
            self.assertFalse(
                cmp_shadow["merge_plan"]["suitable_for_frico_system_with_explicit_replace"]
            )

            # Blocker B: structural type collision (directory at /etc/iwd/main.conf)
            b_type = populate_minimal_steamframe_base(root / "base-type-coll")
            (b_type / "etc/iwd/main.conf").mkdir(parents=True)
            cmp_type = compare_bundle_to_base(ref_bundle, b_type, kernel_pin_spec=kpin)
            self.assertEqual(cmp_type["merge_plan"]["counts"]["blocking_type_collisions"], 1)
            self.assertFalse(cmp_type["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])

            # Blocker C: x86_64 Steam Deck base
            b_x86 = root / "base-x86"
            (b_x86 / "etc").mkdir(parents=True)
            (b_x86 / "etc/os-release").write_text("ID=steamos\nVARIANT_ID=steamdeck\nVERSION_ID=3.6\n", encoding="utf-8")
            (b_x86 / "usr/bin").mkdir(parents=True)
            (b_x86 / "usr/bin/app").write_bytes(make_minimal_elf64(machine=62, extra=b"X86"))
            cmp_x86 = compare_bundle_to_base(ref_bundle, b_x86, kernel_pin_spec=kpin)
            self.assertFalse(cmp_x86["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(any("Steam Deck OS" in b for b in cmp_x86["merge_plan"]["hard_blockers"]))

            # Blocker D: setuid binary in base
            b_suid = populate_minimal_steamframe_base(root / "base-suid")
            suid_bin = b_suid / "usr/bin/suid-helper"
            suid_bin.write_bytes(make_minimal_elf64(extra=b"SUID"))
            os.chmod(suid_bin, 0o4755)
            cmp_suid = compare_bundle_to_base(ref_bundle, b_suid, kernel_pin_spec=kpin)
            self.assertFalse(cmp_suid["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(any("setuid/setgid" in b for b in cmp_suid["merge_plan"]["hard_blockers"]))

            # Blocker E: escaping symlink in base
            b_esc = populate_minimal_steamframe_base(root / "base-escape")
            os.symlink("../../../../etc/shadow", b_esc / "usr/bin/escape")
            cmp_esc = compare_bundle_to_base(ref_bundle, b_esc, kernel_pin_spec=kpin)
            self.assertFalse(cmp_esc["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(any("escaping symlink" in b for b in cmp_esc["merge_plan"]["hard_blockers"]))

            # Blocker F: non-empty /home/ user data in base
            b_home = populate_minimal_steamframe_base(root / "base-home")
            (b_home / "home/owner").mkdir(parents=True)
            (b_home / "home/owner/token.txt").write_text("do-not-bundle\n", encoding="utf-8")
            cmp_home = compare_bundle_to_base(ref_bundle, b_home, kernel_pin_spec=kpin)
            self.assertFalse(cmp_home["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(any("/home" in b for b in cmp_home["merge_plan"]["hard_blockers"]))

            # Even --allow-overlay-replace MUST NOT bypass hard blockers!
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-suid-refused",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=b_suid,
                    include_manager_profile=True,
                    assemble_rootfs=True,
                    allow_overlay_replace=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-suid-refused").exists())

            # Blocker G: parent-not-dir structural collision (file at /etc/openxr/1)
            b_parent = populate_minimal_steamframe_base(root / "base-parent")
            (b_parent / "etc/openxr").mkdir(parents=True)
            (b_parent / "etc/openxr/1").write_text("not-a-dir\n", encoding="utf-8")
            cmp_parent = compare_bundle_to_base(ref_bundle, b_parent, kernel_pin_spec=kpin)
            parent_confs = [c for c in cmp_parent["file_conflicts"] if c["conflict_kind"] == "parent_not_dir"]
            self.assertEqual(len(parent_confs), 1)
            self.assertEqual(parent_confs[0]["path"], "/etc/openxr/1/active_runtime.json")
            self.assertFalse(cmp_parent["merge_plan"]["suitable_for_frico_system_with_explicit_replace"])

            # Identical entry + non-root /etc/passwd caveat + PipeWire 1:1.6.8 ABI detection
            b_ident = populate_minimal_steamframe_base(root / "base-ident")
            (b_ident / "etc/iwd").mkdir(parents=True)
            (b_ident / "etc/iwd/main.conf").write_bytes(
                b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n"
            )
            (b_ident / "etc/passwd").write_text(
                "root:x:0:0::/root:/bin/bash\ndeck:x:1000:1000::/home/deck:/bin/bash\n",
                encoding="utf-8",
            )
            (b_ident / "var/lib/pacman/local/pipewire-audio-1:1.6.8-1").mkdir(parents=True)
            cmp_ident = compare_bundle_to_base(ref_bundle, b_ident, kernel_pin_spec=kpin)
            self.assertEqual(cmp_ident["merge_plan"]["counts"]["file_conflicts"], 0)
            self.assertEqual(cmp_ident["merge_plan"]["counts"]["identical_entries"], 1)
            self.assertTrue(cmp_ident["merge_plan"]["suitable_for_frico_system_clean_assembly"])
            self.assertTrue(cmp_ident["merge_plan"]["ownership_and_mode_fidelity"]["warnings"])
            pipewire = cmp_ident["runtime_prerequisites"]["pipewire_spa_alsa"]
            self.assertEqual(pipewire["abi_status"], "unknown")
            self.assertIsNone(pipewire["matches_overpressure_abi_1_6_8"])

    def test_compare_bundle_verifies_first_and_avoids_collateral_reads(self) -> None:
        _require_dtc()
        from frico_native import builder as native_builder

        with tempfile.TemporaryDirectory(prefix="frico-nat-cmp-ver-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            base_dir = populate_minimal_steamframe_base(root / "base-sf")
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            real_read_json = native_builder._read_json_nofollow
            manifest_path = bundle / "manifest.json"
            original_manifest = manifest_path.read_bytes()

            # 1. Bad bundle paths (.., symlink root, symlink ancestor, non-0700 dir) fail with zero reads
            sym_bundle = root / "sym-bundle"
            sym_bundle.symlink_to(bundle, target_is_directory=True)
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(root, target_is_directory=True)
            loose_dir = root / "loose-bundle"
            loose_dir.mkdir(mode=0o755)
            os.chmod(loose_dir, 0o755)
            (loose_dir / "manifest.json").write_text("{}\n", encoding="utf-8")

            bad_paths = (
                bundle / ".." / "bundle",
                sym_bundle,
                sym_parent / "bundle",
                loose_dir,
                Path("/etc"),
            )
            for bad_path in bad_paths:
                with self.subTest(bad_path=str(bad_path)):
                    with (
                        mock.patch.object(native_builder, "_read_json_nofollow", wraps=real_read_json) as read_spy,
                        mock.patch.object(native_builder, "compare_base_rootfs") as cmp_spy,
                    ):
                        with self.assertRaises(BundleVerifyError):
                            compare_bundle_to_base(bad_path, base_dir, kernel_pin_spec=kpin)
                        read_spy.assert_not_called()
                        cmp_spy.assert_not_called()

            # 2. Tampered / malformed manifest rejects before reading target/manager manifests or base
            tampered_payloads = (
                "{not-json",
                json.dumps({**json.loads(original_manifest), "boot_ready": True}),
                json.dumps({**json.loads(original_manifest), "reports": {}}),
            )
            for payload in tampered_payloads:
                with self.subTest(payload=payload[:32]):
                    manifest_path.write_text(payload, encoding="utf-8")
                    read_paths: list[str] = []

                    def _spy_read(p: Path, label: str) -> tuple[dict, str]:
                        read_paths.append(label)
                        return real_read_json(p, label)

                    with (
                        mock.patch.object(native_builder, "_read_json_nofollow", side_effect=_spy_read),
                        mock.patch.object(native_builder, "compare_base_rootfs") as cmp_spy,
                    ):
                        with self.assertRaises(BundleVerifyError):
                            compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)
                        self.assertEqual(read_paths, ["bundle manifest.json"])
                        cmp_spy.assert_not_called()
            manifest_path.write_bytes(original_manifest)

            # 3. Tampered target overlay rejects before compare_base_rootfs or target/manager reads
            iwd_conf = bundle / "target" / "overlay" / "etc" / "iwd" / "main.conf"
            orig_iwd = iwd_conf.read_bytes()
            iwd_conf.write_bytes(b"[DriverQuirks]\nDefaultInterface=tampered\n")
            try:
                with mock.patch.object(native_builder, "compare_base_rootfs") as cmp_spy:
                    with self.assertRaises(BundleVerifyError) as ctx:
                        compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)
                    self.assertIn("target/", str(ctx.exception))
                    cmp_spy.assert_not_called()
            finally:
                iwd_conf.write_bytes(orig_iwd)

            # 4. Tampered manager-profile rejects before compare_base_rootfs
            mgr_toml = (
                bundle / "manager-profile" / "overlay" / "usr/share/steamos-manager/devices/pico-phoenix.toml"
            )
            orig_mgr = mgr_toml.read_bytes()
            mgr_toml.write_bytes(b'[[device]]\ndt.compatible = "qcom,sm8650"\ndevice = "x"\nvariant = "y"\n')
            try:
                with mock.patch.object(native_builder, "compare_base_rootfs") as cmp_spy:
                    with self.assertRaises(BundleVerifyError) as ctx:
                        compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)
                    self.assertIn("manager-profile/", str(ctx.exception))
                    cmp_spy.assert_not_called()
            finally:
                mgr_toml.write_bytes(orig_mgr)

            # 5. CLI compare-base never reads base_dir when rejecting synthetic/unpinned bundle
            err_buf = io.StringIO()
            with (
                mock.patch.object(native_builder, "compare_base_rootfs") as cmp_spy,
                redirect_stderr(err_buf),
            ):
                rc = cli_main(
                    ["compare-base", "--bundle", str(bundle), "--base-dir", str(base_dir)]
                )
            self.assertEqual(rc, 2)
            cmp_spy.assert_not_called()


class TestSeparateOverlayReviewVsSubsetExt4(unittest.TestCase):
    """Verify separation of read-only PICO 4 overlay review vs rootless subset ext4 eligibility."""

    def test_clean_base_reports_live_resource_limits_and_both_eligibilities(self) -> None:
        _require_dtc()
        from frico_native._imports import import_frico_system

        _, _, _, sys_vfs = import_frico_system()
        live_defaults = sys_vfs.ResourceLimits()

        with tempfile.TemporaryDirectory(prefix="frico-nat-clean-sep-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            base_dir = populate_minimal_steamframe_base(root / "base-clean")
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            cmp_doc = compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)
            mp = cmp_doc["merge_plan"]
            self.assertTrue(cmp_doc["scan_complete"])
            self.assertFalse(cmp_doc["tree_scan_truncated"])
            self.assertEqual(cmp_doc["unanswered_overlay_paths"], [])
            self.assertTrue(mp["suitable_for_separate_overlay_review"])
            self.assertEqual(mp["separate_overlay_review_status"], "eligible_for_separate_overlay_review")
            self.assertTrue(mp["suitable_for_frico_system_clean_assembly"])
            self.assertTrue(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(mp["recommended_action"], "eligible_for_optional_frico_system_assembly")
            self.assertEqual(mp["base_compatibility_blockers"], [])
            self.assertEqual(mp["rootless_ext4_assembly_blockers"], [])
            self.assertEqual(mp["hard_blockers"], [])
            self.assertFalse(mp["silent_replacement_permitted"])
            self.assertFalse(mp["boot_ready"])

            pre = mp["frico_system_limits_preflight"]
            self.assertTrue(pre["scan_complete"])
            self.assertEqual(
                pre["resource_limits_defaults"],
                {
                    "max_entries": live_defaults.max_entries,
                    "max_uncompressed_bytes": live_defaults.max_uncompressed_bytes,
                    "max_file_bytes": live_defaults.max_file_bytes,
                    "max_image_mib": live_defaults.max_image_mib,
                },
            )
            self.assertEqual(
                pre["exceeded_defaults"],
                {
                    "max_entries": False,
                    "max_uncompressed_bytes": False,
                    "max_file_bytes": False,
                },
            )
            self.assertGreater(pre["observed"]["estimated_regular_file_bytes"], 0)
            self.assertGreater(pre["observed"]["largest_regular_file_bytes"], 0)
            self.assertIsNotNone(pre["observed"]["largest_regular_file_path"])
            self.assertGreater(pre["observed"]["sampled_elf_count"], 0)
            self.assertEqual(pre["observed"]["sampled_elf_cap"], 64)
            notes_joined = " ".join(pre["accuracy_notes"])
            self.assertIn("lstat", notes_joined)
            self.assertIn("bounded sampling", notes_joined)
            self.assertIn("does not authorize overwriting owner files", notes_joined)

    def test_mixed_full_os_assembly_only_traits_allow_overlay_review_but_refuse_ext4(self) -> None:
        _require_dtc()
        from frico_native import base_compare as native_base_compare
        from frico_native._imports import import_frico_system
        from frico_native.cli import _render_build_text, _render_compare_text

        _, _, _, sys_vfs = import_frico_system()

        with tempfile.TemporaryDirectory(prefix="frico-nat-full-traits-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            # Synthetic full-style ARM64 Steam Frame base with shared SteamOS 3.x / holo branding,
            # SUID helper, mixed sampled x86_64 binary alongside native AArch64 core, mixed UID/GID,
            # and a distinct largest regular file.
            b_full = populate_minimal_steamframe_base(root / "base-full-style")
            (b_full / "etc/os-release").write_text(
                'ID=steamos\nVERSION_ID=3.7\nVERSION_CODENAME=holo\nPRETTY_NAME="SteamOS Holo ARM64"\n',
                encoding="utf-8",
            )
            suid_bin = b_full / "usr/bin/sudo"
            suid_bin.write_bytes(make_minimal_elf64(extra=b"SUID-AARCH64"))
            os.chmod(suid_bin, 0o4755)
            (b_full / "usr/libexec").mkdir(parents=True, exist_ok=True)
            fex_bin = b_full / "usr/libexec/fex_x86_64_helper"
            fex_bin.write_bytes(make_minimal_elf64(machine=62, extra=b"FEX-X86_64"))
            os.chmod(fex_bin, 0o755)
            big_blob = b_full / "usr/share/steam/big_fixture.bin"
            big_blob.parent.mkdir(parents=True, exist_ok=True)
            big_blob.write_bytes(b"B" * 4096)
            owner_marker = b_full / "etc/dbus-owned.conf"
            owner_marker.write_text("# synthetic mixed owner entry\n", encoding="utf-8")

            # Unprivileged simulation of mixed host UID/GID on one file during lstat walk
            real_lstat = os.lstat

            def _mixed_uid_lstat(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> os.stat_result:
                st = real_lstat(path, *args, **kwargs)
                if os.path.basename(os.fspath(path)) == "dbus-owned.conf":
                    fields = list(st)
                    fields[4] = st.st_uid + 1  # st_uid
                    return os.stat_result(fields)
                return st

            # 1. Mixed traits (SUID + mixed sampled x86_64 + mixed UID/GID) alone:
            #    eligible for read-only separate overlay review, ineligible for rootless subset ext4.
            with mock.patch.object(native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat):
                cmp_mixed = compare_bundle_to_base(bundle, b_full, kernel_pin_spec=kpin)

            mp = cmp_mixed["merge_plan"]
            self.assertEqual(mp["os_classification"], "steam_frame_os")
            self.assertFalse(cmp_mixed["base_credibility"]["confirmed_steam_deck_block"])
            self.assertTrue(cmp_mixed["base_credibility"]["credible_arm64_base"])
            self.assertTrue(mp["suitable_for_separate_overlay_review"])
            self.assertEqual(mp["separate_overlay_review_status"], "eligible_for_separate_overlay_review")
            self.assertEqual(mp["recommended_action"], "keep_separate_overlay_only_ext4_assembly_ineligible")
            self.assertEqual(mp["base_compatibility_blockers"], [])
            self.assertFalse(mp["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(mp["hard_blockers"], mp["rootless_ext4_assembly_blockers"])
            self.assertTrue(any("setuid/setgid" in b for b in mp["rootless_ext4_assembly_blockers"]))
            self.assertTrue(any("mixed host UID/GID" in b for b in mp["rootless_ext4_assembly_blockers"]))
            self.assertTrue(any("x86/x86_64" in b and "bounded ELF sampling" in b for b in mp["rootless_ext4_assembly_blockers"]))

            rendered_cmp = _render_compare_text(cmp_mixed)
            self.assertIn("Rootless subset ext4 assembly-only blockers", rendered_cmp)
            self.assertIn("does not authorize overwriting owner files", rendered_cmp)
            self.assertIn("lstat sum", rendered_cmp)

            # 2. Separate overlay build (assemble_rootfs=False) succeeds and verifies;
            #    combined ext4 assembly (assemble_rootfs=True, even with allow_overlay_replace=True) refuses.
            out_sep = root / "bundle-sep-only"
            with mock.patch.object(native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat):
                man_sep = build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=out_sep,
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=b_full,
                    include_manager_profile=True,
                    assemble_rootfs=False,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertIsNone(man_sep["combined_rootfs"])
            bc = man_sep["base_comparison_summary"]
            self.assertTrue(bc["suitable_for_separate_overlay_review"])
            self.assertFalse(bc["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(bc["base_compatibility_blockers"], [])
            self.assertEqual(bc["hard_blockers"], bc["rootless_ext4_assembly_blockers"])
            self.assertIn("overlay_review=eligible_for_separate_overlay_review", _render_build_text(man_sep))
            self.assertTrue(verify_native_bundle(out_sep, kernel_pin_spec=kpin)["verified"])

            with (
                mock.patch.object(native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat),
                self.assertRaises(BundleBuildError),
            ):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "bundle-ext4-refused",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=b_full,
                    include_manager_profile=True,
                    assemble_rootfs=True,
                    allow_overlay_replace=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "bundle-ext4-refused").exists())

            # 3. Monkeypatched frico_system ResourceLimits caps (entries, regular bytes, largest file):
            #    flagged as assembly-only findings without disqualifying separate overlay review.
            tight_limits = sys_vfs.ResourceLimits(
                max_entries=5,
                max_uncompressed_bytes=1024,
                max_file_bytes=2048,
                max_image_mib=1024,
            )
            with mock.patch.object(sys_vfs, "ResourceLimits", return_value=tight_limits):
                cmp_lim = compare_bundle_to_base(bundle, b_full, kernel_pin_spec=kpin)

            mp_lim = cmp_lim["merge_plan"]
            self.assertTrue(mp_lim["suitable_for_separate_overlay_review"])
            self.assertFalse(mp_lim["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(mp_lim["base_compatibility_blockers"], [])
            pre_lim = mp_lim["frico_system_limits_preflight"]
            self.assertEqual(
                pre_lim["exceeded_defaults"],
                {
                    "max_entries": True,
                    "max_uncompressed_bytes": True,
                    "max_file_bytes": True,
                },
            )
            self.assertEqual(pre_lim["observed"]["largest_regular_file_bytes"], 4096)
            self.assertEqual(pre_lim["observed"]["largest_regular_file_path"], "/usr/share/steam/big_fixture.bin")
            self.assertTrue(any("ResourceLimits.max_entries" in b for b in mp_lim["rootless_ext4_assembly_blockers"]))
            self.assertTrue(
                any("ResourceLimits.max_uncompressed_bytes" in b for b in mp_lim["rootless_ext4_assembly_blockers"])
            )
            self.assertTrue(any("ResourceLimits.max_file_bytes" in b for b in mp_lim["rootless_ext4_assembly_blockers"]))

            # 4. With replaceable file conflicts + assembly-only blockers: review_conflicts_separate_overlay_only
            (b_full / "etc/iwd").mkdir(parents=True, exist_ok=True)
            (b_full / "etc/iwd/main.conf").write_text("[DriverQuirks]\nDefaultInterface=custom\n", encoding="utf-8")
            cmp_conf = compare_bundle_to_base(bundle, b_full, kernel_pin_spec=kpin)
            mp_conf = cmp_conf["merge_plan"]
            self.assertTrue(mp_conf["suitable_for_separate_overlay_review"])
            self.assertEqual(mp_conf["separate_overlay_review_status"], "review_conflicts_separate_overlay_only")
            self.assertEqual(mp_conf["recommended_action"], "keep_separate_overlay_only_and_review_conflicts")
            self.assertFalse(mp_conf["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp_conf["suitable_for_frico_system_with_explicit_replace"])
            self.assertFalse(mp_conf["silent_replacement_permitted"])

    def test_capped_tree_is_inconclusive_and_never_approves_unanswered_paths(self) -> None:
        _require_dtc()
        from frico_native import base_compare as native_base_compare

        with tempfile.TemporaryDirectory(prefix="frico-nat-capped-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            base_dir = populate_minimal_steamframe_base(root / "base-cap")
            # Add extra tail files after usr/ so the core paths are seen BEFORE truncation hits!
            (base_dir / "z_extra").mkdir(parents=True)
            for i in range(6):
                (base_dir / "z_extra" / f"pad_{i}.txt").write_text("pad\n", encoding="utf-8")

            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            # Cap right after core ARM64 paths are visited (before z_extra finishes):
            # even though every visited known path looks valid, the capped tree MUST be inconclusive!
            with mock.patch.object(native_base_compare, "MAX_BASE_ENTRIES", 20):
                cmp_cap = compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)

            mp = cmp_cap["merge_plan"]
            self.assertFalse(cmp_cap["scan_complete"])
            self.assertTrue(cmp_cap["tree_scan_truncated"])
            self.assertFalse(cmp_cap["base_credibility"]["credible_arm64_base"])
            self.assertTrue(cmp_cap["base_credibility"]["aarch64_loader"]["verified"])
            self.assertTrue(cmp_cap["base_credibility"]["aarch64_libc"]["verified"])
            self.assertTrue(cmp_cap["base_credibility"]["aarch64_init"]["verified"])
            # Critical invariant: ZERO unanswered paths approved as clean additions or identical entries!
            self.assertEqual(cmp_cap["clean_additions"], [])
            self.assertEqual(cmp_cap["identical_entries"], [])
            self.assertEqual(
                len(cmp_cap["file_conflicts"]) + len(cmp_cap["unanswered_overlay_paths"]),
                mp["counts"]["overlay_entries_checked"],
            )
            self.assertGreater(len(cmp_cap["unanswered_overlay_paths"]), 0)
            self.assertFalse(mp["suitable_for_separate_overlay_review"])
            self.assertEqual(mp["separate_overlay_review_status"], "inconclusive_scan_capped")
            self.assertEqual(mp["recommended_action"], "inconclusive_base_scan_capped")
            self.assertFalse(mp["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(any("inconclusive" in b for b in mp["base_compatibility_blockers"]))
            self.assertTrue(any("inconclusive" in b for b in mp["rootless_ext4_assembly_blockers"]))
            self.assertIsNone(mp["frico_system_limits_preflight"]["exceeded_defaults"]["max_entries"])
            self.assertIsNone(mp["frico_system_limits_preflight"]["exceeded_defaults"]["max_uncompressed_bytes"])

            # Assembly AND opt-in integrations MUST both fail closed on a capped/inconclusive base
            with (
                mock.patch.object(native_base_compare, "MAX_BASE_ENTRIES", 20),
                self.assertRaises(BundleBuildError),
            ):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-cap-asm",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=base_dir,
                    assemble_rootfs=True,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-cap-asm").exists())

            with (
                mock.patch.object(native_base_compare, "MAX_BASE_ENTRIES", 20),
                self.assertRaises(BundleBuildError),
            ):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-cap-optin",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=base_dir,
                    include_standalone_session=True,
                    assemble_rootfs=False,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-cap-optin").exists())

    def test_true_base_incompatibilities_never_become_safe_for_separate_overlay_review(self) -> None:
        _require_dtc()
        with tempfile.TemporaryDirectory(prefix="frico-nat-incompat-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            kpin = build_synthetic_kernel_dir(kdir)
            selections, sums_path, sums_sha = build_synthetic_target_pkg_dir(pdir)
            build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums_path,
                work_dir=root / "work",
                include_manager_profile=True,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )

            cases: list[tuple[str, Path, str]] = []

            # 1. Special FIFO node (unprivileged os.mkfifo)
            b_fifo = populate_minimal_steamframe_base(root / "base-fifo")
            (b_fifo / "var/run").mkdir(parents=True, exist_ok=True)
            os.mkfifo(b_fifo / "var/run/test.fifo")
            cases.append(("special_fifo", b_fifo, "special device/FIFO/socket"))

            # 2. Missing AArch64 core (libc absent)
            b_nocore = populate_minimal_steamframe_base(root / "base-nocore")
            (b_nocore / "usr/lib/libc.so.6").unlink()
            cases.append(("missing_core", b_nocore, "lacks credible verified AArch64 ELF OS core"))

            # 3. Non-x86 foreign architecture ELF (EM_RISCV = 243) alongside AArch64
            b_riscv = populate_minimal_steamframe_base(root / "base-riscv")
            (b_riscv / "usr/bin/foreign_riscv").write_bytes(make_minimal_elf64(machine=243, extra=b"RV64"))
            cases.append(("foreign_riscv", b_riscv, "non-aarch64/ABI-incompatible"))

            # 4a. Steam Deck explicit variant even if AArch64 ELFs and archlinux-deckard mirror exist
            b_deck = populate_minimal_steamframe_base(root / "base-deck")
            (b_deck / "etc/os-release").write_text(
                "ID=steamos\nVARIANT_ID=steamdeck\nVERSION_ID=3.6\n", encoding="utf-8"
            )
            cases.append(("steam_deck_explicit_variant", b_deck, "Steam Deck OS"))

            # 4b. Shared SteamOS 3.x / holo branding WITHOUT VARIANT_ID=steamdeck, x86_64-only ELFs
            b_deck_shared = root / "base-deck-shared-x86"
            (b_deck_shared / "etc").mkdir(parents=True)
            (b_deck_shared / "etc/os-release").write_text(
                "ID=steamos\nVERSION_ID=3.7\nVERSION_CODENAME=holo\n", encoding="utf-8"
            )
            (b_deck_shared / "usr/bin").mkdir(parents=True)
            (b_deck_shared / "usr/bin/app").write_bytes(make_minimal_elf64(machine=62, extra=b"X86"))
            cases.append(("steam_deck_shared_x86_only", b_deck_shared, "Steam Deck OS"))

            # 5. VM mock contamination (synthetic machine-id)
            b_vm = populate_minimal_steamframe_base(root / "base-vm")
            (b_vm / "etc/machine-id").write_text("0" * 32 + "\n", encoding="utf-8")
            cases.append(("vm_contamination", b_vm, "VM/QEMU test artifact"))

            # 6. Personal data under /home
            b_home = populate_minimal_steamframe_base(root / "base-home")
            (b_home / "home/owner").mkdir(parents=True)
            (b_home / "home/owner/save.dat").write_text("private\n", encoding="utf-8")
            cases.append(("home_data", b_home, "/home"))

            # 7. Escaping symlink
            b_esc = populate_minimal_steamframe_base(root / "base-esc")
            os.symlink("../../../../etc/passwd", b_esc / "usr/bin/escape")
            cases.append(("escaping_symlink", b_esc, "escaping symlink"))

            # 8. Structural type collision
            b_coll = populate_minimal_steamframe_base(root / "base-coll")
            (b_coll / "etc/iwd/main.conf").mkdir(parents=True)
            cases.append(("type_collision", b_coll, "Structural type/parent collision"))

            # 9. Ambiguous steamos-manager profile shadowing
            b_shadow = populate_minimal_steamframe_base(root / "base-shadow-sep")
            (b_shadow / "usr/share/steamos-manager/devices/generic-sm8250.toml").write_text(
                '[[device]]\ndt.compatible = "qcom,sm8250"\ndevice = "generic"\nvariant = "sm8250"\n',
                encoding="utf-8",
            )
            cases.append(("manager_shadowing", b_shadow, "unsorted read_dir shadowing"))

            for label, bpath, expected_substr in cases:
                with self.subTest(case=label):
                    cmp_res = compare_bundle_to_base(bundle, bpath, kernel_pin_spec=kpin)
                    mp = cmp_res["merge_plan"]
                    self.assertFalse(mp["suitable_for_separate_overlay_review"], mp)
                    self.assertEqual(mp["separate_overlay_review_status"], "blocked", mp)
                    self.assertEqual(mp["recommended_action"], "keep_separate_overlay_and_resolve_blockers", mp)
                    self.assertFalse(mp["suitable_for_frico_system_clean_assembly"], mp)
                    self.assertFalse(mp["suitable_for_frico_system_with_explicit_replace"], mp)
                    self.assertTrue(
                        any(expected_substr in b for b in mp["base_compatibility_blockers"]),
                        mp["base_compatibility_blockers"],
                    )
                    self.assertTrue(
                        any(expected_substr in b for b in mp["hard_blockers"]),
                        mp["hard_blockers"],
                    )

            # 10. Failed opt-in prerequisite (missing standalone session prereqs) must also disqualify
            #     separate overlay review on a bundle that includes the opt-in integration.
            from frico_native.base_compare import compare_base_rootfs

            b_clean_no_optin = populate_minimal_steamframe_base(root / "base-no-optin")
            cmp_optin_fail = compare_base_rootfs(
                b_clean_no_optin,
                [],
                include_standalone_session=True,
                include_wifi=True,
            )
            mp_opt = cmp_optin_fail["merge_plan"]
            self.assertFalse(mp_opt["suitable_for_separate_overlay_review"])
            self.assertEqual(mp_opt["separate_overlay_review_status"], "blocked")
            self.assertFalse(mp_opt["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(
                any("--include-standalone-session" in b for b in mp_opt["base_compatibility_blockers"])
            )
            self.assertTrue(
                any("--include-wifi" in b for b in mp_opt["base_compatibility_blockers"])
            )

            # Special node must also fail closed on opt-in native integration build
            with self.assertRaises(BundleBuildError):
                build_native_bundle(
                    kernel_dir=kdir,
                    pkg_dir=pdir,
                    out_dir=root / "out-fifo-optin",
                    sha256sums_path=sums_path,
                    work_dir=root / "work",
                    base_dir=b_fifo,
                    include_standalone_session=True,
                    assemble_rootfs=False,
                    kernel_pin_spec=kpin,
                    target_selections_override=selections,
                    expected_sha256sums_sha256=sums_sha,
                )
            self.assertFalse((root / "out-fifo-optin").exists())

    def test_device_firmware_check_adreno650_kernel_dt_contract_and_confinement(self) -> None:
        """Offline base_compare matches DT zap, qcom/legacy SQE+GMU latching, and confined symlinks."""
        from frico_native.base_compare import compare_base_rootfs

        with tempfile.TemporaryDirectory(prefix="frico-nat-adreno-fw-") as td:
            root = Path(td)
            outside = root / "outside-host.bin"
            outside.write_bytes(b"OUTSIDE")

            def _put_file(base: Path, rel: str, content: bytes = b"SYNTH") -> None:
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)

            def _put_link(base: Path, rel: str, target: str) -> None:
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, p)

            # 1. Clean base with no firmware reports exact DT zap + preferred qcom ucode missing
            b_empty = populate_minimal_steamframe_base(root / "base-empty")
            fw_empty = compare_base_rootfs(b_empty, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_empty["present_count"], 0)
            self.assertEqual(fw_empty["missing_count"], 11)
            self.assertFalse(fw_empty["contents_validated"])
            self.assertIn("/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", fw_empty["missing_paths"])
            self.assertIn("/usr/lib/firmware/qcom/a650_sqe.fw", fw_empty["missing_paths"])
            self.assertIn("/usr/lib/firmware/qcom/a650_gmu.bin", fw_empty["missing_paths"])
            self.assertFalse(fw_empty["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_empty["adreno_gpu_firmware"]["ucode_location_mode"], "missing")

            # 2. Preferred qcom/ layout with unsplit .mdt (no .b00..b02) succeeds
            b_qcom = populate_minimal_steamframe_base(root / "base-qcom")
            _put_file(b_qcom, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP_UNSPLIT")
            _put_file(b_qcom, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_qcom, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_qcom = compare_base_rootfs(b_qcom, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_qcom["present_count"], 3)
            self.assertEqual(fw_qcom["missing_count"], 8)
            self.assertTrue(fw_qcom["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_qcom["adreno_gpu_firmware"]["ucode_location_mode"], "qcom")
            self.assertFalse(fw_qcom["adreno_gpu_firmware"]["zap"]["split_segments_required_for_presence"])
            self.assertFalse(fw_qcom["adreno_gpu_firmware"]["contents_validated"])

            # 3. Co-located legacy flat SQE+GMU fallback with DT zap succeeds
            b_flat = populate_minimal_steamframe_base(root / "base-legacy-flat")
            _put_file(b_flat, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(b_flat, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_flat, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_flat = compare_base_rootfs(b_flat, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_flat["present_count"], 3)
            self.assertEqual(fw_flat["missing_count"], 8)
            self.assertTrue(fw_flat["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_flat["adreno_gpu_firmware"]["ucode_location_mode"], "legacy_flat")
            self.assertIn("/usr/lib/firmware/a650_sqe.fw", fw_flat["present_paths"])
            self.assertIn("/usr/lib/firmware/a650_gmu.bin", fw_flat["present_paths"])

            # 4. Safe confined in-root symlinks (leaf + ancestor directory symlink) succeed
            b_sym = populate_minimal_steamframe_base(root / "base-confined-sym")
            _put_file(b_sym, "var/lib/pico4-stock/fw/a650_zap.mdt", b"ZAP")
            _put_file(b_sym, "usr/lib/custom-qcom/a650_sqe.fw", b"SQE")
            _put_file(b_sym, "usr/lib/custom-qcom/a650_gmu.bin", b"GMU")
            _put_link(b_sym, "usr/lib/firmware/qcom", "../custom-qcom")
            _put_link(
                b_sym,
                "usr/lib/custom-qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/var/lib/pico4-stock/fw/a650_zap.mdt",
            )
            fw_sym = compare_base_rootfs(b_sym, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_sym["present_count"], 3)
            self.assertTrue(fw_sym["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_sym["adreno_gpu_firmware"]["zap"]["resolved_path"],
                "/var/lib/pico4-stock/fw/a650_zap.mdt",
            )

            # 5. Stale flat-only a650_zap.mdt MUST NOT satisfy DT zap check
            b_stale = populate_minimal_steamframe_base(root / "base-stale-zap")
            _put_file(b_stale, "usr/lib/firmware/a650_zap.mdt", b"ZAP_FLAT")
            _put_file(b_stale, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_stale, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_stale = compare_base_rootfs(b_stale, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_stale["present_count"], 2)
            self.assertEqual(fw_stale["missing_count"], 9)
            self.assertFalse(fw_stale["adreno_gpu_firmware"]["all_present"])
            self.assertFalse(fw_stale["adreno_gpu_firmware"]["zap"]["present"])
            self.assertTrue(fw_stale["adreno_gpu_firmware"]["zap"]["stale_flat_present"])
            self.assertIn("/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", fw_stale["missing_paths"])

            # 6. Mixed SQE/GMU locations fail in both directions (kernel fwloc latch)
            b_mix1 = populate_minimal_steamframe_base(root / "base-mix-qcom-sqe")
            _put_file(b_mix1, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(b_mix1, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_mix1, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_mix1 = compare_base_rootfs(b_mix1, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertFalse(fw_mix1["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_mix1["adreno_gpu_firmware"]["ucode_location_mode"], "mismatched")
            self.assertEqual(fw_mix1["adreno_gpu_firmware"]["gmu"]["status"], "mismatched_location")
            self.assertIn("/usr/lib/firmware/qcom/a650_gmu.bin", fw_mix1["missing_paths"])

            b_mix2 = populate_minimal_steamframe_base(root / "base-mix-flat-sqe")
            _put_file(b_mix2, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(b_mix2, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_mix2, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            fw_mix2 = compare_base_rootfs(b_mix2, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertFalse(fw_mix2["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_mix2["adreno_gpu_firmware"]["ucode_location_mode"], "mismatched")
            self.assertEqual(fw_mix2["adreno_gpu_firmware"]["gmu"]["status"], "mismatched_location")
            self.assertIn("/usr/lib/firmware/a650_gmu.bin", fw_mix2["missing_paths"])

            # 7. Dangling symlink, host-escaping symlink, and directory decoy must NOT count as present
            b_bad = populate_minimal_steamframe_base(root / "base-bad-fw")
            _put_link(b_bad, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", "../../../../../../../../outside-host.bin")
            _put_link(b_bad, "usr/lib/firmware/qcom/a650_sqe.fw", "../nonexistent.fw")
            (b_bad / "usr/lib/firmware/qcom/a650_gmu.bin").mkdir(parents=True, exist_ok=True)
            fw_bad = compare_base_rootfs(b_bad, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_bad["present_count"], 0)
            self.assertEqual(fw_bad["missing_count"], 11)
            self.assertFalse(fw_bad["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_bad["adreno_gpu_firmware"]["zap"]["status"], "escaping_symlink")
            self.assertEqual(fw_bad["adreno_gpu_firmware"]["sqe"]["status"], "dangling_symlink")
            self.assertEqual(fw_bad["adreno_gpu_firmware"]["gmu"]["status"], "not_regular_file")

            # 8. Escaping symlink at qcom/a650_sqe.fw must NOT silently fall back to flat a650_sqe.fw
            b_esc_sqe = populate_minimal_steamframe_base(root / "base-esc-sqe")
            _put_file(b_esc_sqe, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_link(b_esc_sqe, "usr/lib/firmware/qcom/a650_sqe.fw", "../../../../../outside-host.bin")
            _put_file(b_esc_sqe, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(b_esc_sqe, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            fw_esc_sqe = compare_base_rootfs(b_esc_sqe, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertFalse(fw_esc_sqe["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_esc_sqe["adreno_gpu_firmware"]["sqe"]["status"], "escaping_symlink")

    def test_base_compare_lazy_frico_target_import_and_sourceless_pyc(self) -> None:
        """Importing frico_native.base_compare must not eagerly import frico_target and must work sourceless."""
        from frico_native import base_compare as bc_mod
        from frico_native._imports import import_frico_target

        target_catalog, _, _ = import_frico_target()
        contract = target_catalog.ADRENO_650_FIRMWARE_CONTRACT
        self.assertEqual(
            bc_mod.KEY_FIRMWARE_CHECK_PATHS[:3],
            (
                contract["zap_mdt_rel"],
                contract["sqe_preferred_rel"],
                contract["gmu_preferred_rel"],
            ),
        )

        # 1. Clean import of frico_native.base_compare from repo source must NOT pull in frico_target
        native_src = str(repo_root() / "native" / "src")
        lazy_probe = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import frico_native.base_compare as bc\n"
            "loaded = [m for m in sys.modules if m == 'frico_target' or m.startswith('frico_target.')]\n"
            "assert not loaded, f'eager frico_target import detected: {loaded}'\n"
            "assert bc.KEY_FIRMWARE_CHECK_PATHS[0] == 'usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt'\n"
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LC_ALL": "C",
        }
        proc_lazy = subprocess.run(
            [sys.executable, "-I", "-c", lazy_probe, native_src],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(proc_lazy.returncode, 0, f"stderr={proc_lazy.stderr!r}")

        # 2. Sourceless .pyc-only import of frico_native.base_compare succeeds without .py or frico_target
        src_pkg = Path(bc_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix="frico-sourceless-native-") as td:
            pyc_root = Path(td)
            pkg_dir = pyc_root / "frico_native"
            pkg_dir.mkdir(mode=0o700)
            for mod_name in ("_imports.py", "pins.py", "safety.py", "base_compare.py"):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pkg_dir / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_native/{mod_name}",
                    doraise=True,
                )
            # Minimal package marker .pyc so importing base_compare stays isolated to its module deps
            stub_init = pyc_root / "_stub_init.py"
            stub_init.write_text("# sourceless package init\n", encoding="utf-8")
            py_compile.compile(
                str(stub_init),
                cfile=str(pkg_dir / "__init__.pyc"),
                dfile="/sourceless/frico_native/__init__.py",
                doraise=True,
            )
            stub_init.unlink()
            self.assertEqual(list(pkg_dir.glob("*.py")), [])

            pyc_probe = (
                "import sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_native.base_compare as bc\n"
                "p = Path(bc.__file__)\n"
                "assert p.suffix == '.pyc', f'expected .pyc, got {p}'\n"
                "assert not p.with_suffix('.py').exists()\n"
                "assert not any(m == 'frico_target' or m.startswith('frico_target.') for m in sys.modules)\n"
                "assert len(bc.KEY_FIRMWARE_CHECK_PATHS) == 11\n"
            )
            proc_pyc = subprocess.run(
                [sys.executable, "-I", "-c", pyc_probe, str(pyc_root)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc_pyc.returncode, 0, f"stderr={proc_pyc.stderr!r}")

    def test_split_usr_implicit_usr_and_recombined_symlink_alias_canonicalization(self) -> None:
        """Split-usr trees lacking physical usr/ and symlinks to / + lib/... or /usr + lib64/... resolve safely."""
        from frico_native._imports import import_frico_system
        from frico_native.base_compare import (
            _probe_base_firmware_file,
            _resolve_entry_in_base,
            _scan_base_metadata,
            compare_base_rootfs,
        )

        _, _, _, sys_vfs = import_frico_system()

        def _put_file(base: Path, rel: str, content: bytes = b"SYNTH", mode: int = 0o644) -> None:
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, mode)

        def _put_link(base: Path, rel: str, target: str) -> None:
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.symlink_to(target)

        with tempfile.TemporaryDirectory(prefix="frico-nat-split-usr-") as td:
            root = Path(td)

            # 1. Real split-usr tree: physical bin/ + lib/ mapped into usr/bin + usr/lib, NO physical usr/ dir
            b_split = root / "base-split-usr"
            _put_file(b_split, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(b_split, "bin/sh", make_minimal_elf64(machine=183, extra=b"SH"), mode=0o755)
            _put_file(b_split, "lib/ld-linux-aarch64.so.1", make_minimal_elf64(machine=183, extra=b"LD"), mode=0o755)
            _put_file(b_split, "lib/libc.so.6", make_minimal_elf64(machine=183, extra=b"LIBC"), mode=0o755)
            _put_file(b_split, "lib/systemd/systemd", make_minimal_elf64(machine=183, extra=b"INIT"), mode=0o755)
            _put_file(b_split, "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(b_split, "lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_split, "lib/firmware/qcom/a650_gmu.bin", b"GMU")
            self.assertFalse((b_split / "usr").exists())

            scan_split = _scan_base_metadata(b_split, sys_vfs)
            self.assertNotIn("usr", scan_split["entries"])
            self.assertEqual(scan_split["usr_merge_violations"], [])

            sh_ent, sh_res, sh_err = _resolve_entry_in_base(scan_split["entries"], "usr/bin/sh", sys_vfs)
            self.assertIsNone(sh_err)
            self.assertIsNotNone(sh_ent)
            self.assertEqual(sh_res, "usr/bin/sh")

            bin_ent, bin_res, bin_err = _resolve_entry_in_base(scan_split["entries"], "bin/sh", sys_vfs)
            self.assertIsNone(bin_err)
            self.assertIsNotNone(bin_ent)
            self.assertEqual(bin_res, "usr/bin/sh")

            zap_st, zap_res, zap_err = _probe_base_firmware_file(
                scan_split["entries"],
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                sys_vfs,
                escaping_symlink_paths=scan_split["escaping_symlink_paths"],
            )
            self.assertEqual(zap_st, "present", zap_err)
            self.assertEqual(zap_res, "/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt")

            cmp_split = compare_base_rootfs(b_split, [])
            self.assertTrue(cmp_split["base_credibility"]["credible_arm64_base"])
            fw_split = cmp_split["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_split["present_count"], 3)
            self.assertTrue(fw_split["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(fw_split["adreno_gpu_firmware"]["ucode_location_mode"], "qcom")

            # 2. Usr-merged base (standard alias symlinks stripped by _map_usr_merge_path) with symlinks to / + lib/... and /usr + lib64/...
            b_alias = populate_minimal_steamframe_base(root / "base-alias-symlinks")
            for alias_rel, alias_tgt in (
                ("bin", "usr/bin"),
                ("lib", "usr/lib"),
                ("usr/lib64", "lib"),
                ("usr/sbin", "bin"),
            ):
                ap = b_alias / alias_rel
                if not (ap.exists() or ap.is_symlink()):
                    _put_link(b_alias, alias_rel, alias_tgt)
            _put_file(b_alias, "usr/bin/sh", make_minimal_elf64(machine=183, extra=b"SH"), mode=0o755)
            _put_file(b_alias, "usr/lib/custom-fw/a650_zap.mdt", b"ZAP")
            _put_file(b_alias, "usr/lib/custom-fw/a650_sqe.fw", b"SQE")
            _put_file(b_alias, "usr/lib/custom-fw/a650_gmu.bin", b"GMU")
            _put_link(b_alias, "opt/rootlink", "/")
            _put_link(b_alias, "opt/usrlink", "/usr")
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/opt/rootlink/lib/custom-fw/a650_zap.mdt",
            )
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/a650_sqe.fw",
                "/opt/usrlink/lib64/custom-fw/a650_sqe.fw",
            )
            _put_link(
                b_alias,
                "usr/lib/firmware/qcom/a650_gmu.bin",
                "/opt/usrlink/lib64/custom-fw/a650_gmu.bin",
            )
            scan_alias = _scan_base_metadata(b_alias, sys_vfs)
            self.assertEqual(scan_alias["usr_merge_violations"], [])
            self.assertNotIn("lib", scan_alias["entries"])
            self.assertNotIn("usr/lib64", scan_alias["entries"])

            for lookup, expected_res in (
                ("opt/rootlink/lib/custom-fw/a650_zap.mdt", "usr/lib/custom-fw/a650_zap.mdt"),
                ("opt/rootlink/bin/sh", "usr/bin/sh"),
                ("opt/usrlink/lib64/custom-fw/a650_sqe.fw", "usr/lib/custom-fw/a650_sqe.fw"),
                ("opt/usrlink/sbin/sh", "usr/bin/sh"),
            ):
                ent, res, err = _resolve_entry_in_base(scan_alias["entries"], lookup, sys_vfs)
                self.assertIsNone(err, f"lookup={lookup}: {err}")
                self.assertIsNotNone(ent)
                self.assertEqual(res, expected_res)

            fw_alias = compare_base_rootfs(b_alias, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_alias["present_count"], 3)
            self.assertTrue(fw_alias["adreno_gpu_firmware"]["all_present"])
            self.assertEqual(
                fw_alias["adreno_gpu_firmware"]["zap"]["resolved_path"],
                "/usr/lib/custom-fw/a650_zap.mdt",
            )
            self.assertEqual(
                fw_alias["adreno_gpu_firmware"]["sqe"]["resolved_path"],
                "/usr/lib/custom-fw/a650_sqe.fw",
            )

            # 3. Combined: split-usr (no physical usr/) PLUS symlinks to / + lib/... and /usr + lib64/...
            b_both = root / "base-split-plus-alias"
            _put_file(b_both, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(b_both, "lib/custom-fw/a650_zap.mdt", b"ZAP")
            _put_file(b_both, "lib/custom-fw/a650_sqe.fw", b"SQE")
            _put_file(b_both, "lib/custom-fw/a650_gmu.bin", b"GMU")
            _put_link(b_both, "opt/rootlink", "/")
            _put_link(b_both, "opt/usrlink", "/usr")
            _put_link(
                b_both,
                "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "/opt/rootlink/lib/custom-fw/a650_zap.mdt",
            )
            _put_link(b_both, "lib/firmware/qcom/a650_sqe.fw", "/opt/usrlink/lib64/custom-fw/a650_sqe.fw")
            _put_link(b_both, "lib/firmware/qcom/a650_gmu.bin", "/opt/usrlink/lib64/custom-fw/a650_gmu.bin")
            self.assertFalse((b_both / "usr").exists())

            fw_both = compare_base_rootfs(b_both, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_both["present_count"], 3)
            self.assertTrue(fw_both["adreno_gpu_firmware"]["all_present"])

            # 4. Confinement negative checks: escaping /usr in split-usr, .. escape after / or /usr link, loop via alias
            _, _, err_esc_root = _resolve_entry_in_base(scan_alias["entries"], "opt/rootlink/../outside", sys_vfs)
            self.assertEqual(err_esc_root, "escaping_symlink")
            _, _, err_esc_usr = _resolve_entry_in_base(scan_alias["entries"], "opt/usrlink/../../outside", sys_vfs)
            self.assertEqual(err_esc_usr, "escaping_symlink")

            _put_link(b_both, "lib/loop-fw", "/opt/rootlink/lib/loop-fw")
            _put_link(b_both, "lib/to-implicit-usr", "/usr")
            scan_both = _scan_base_metadata(b_both, sys_vfs)
            st_loop, _, _ = _probe_base_firmware_file(scan_both["entries"], "usr/lib/loop-fw", sys_vfs)
            self.assertEqual(st_loop, "symlink_loop")
            st_usrdir, _, _ = _probe_base_firmware_file(scan_both["entries"], "usr/lib/to-implicit-usr", sys_vfs)
            self.assertEqual(st_usrdir, "not_regular_file")

            b_esc_usr = root / "base-split-esc-usr"
            _put_file(b_esc_usr, "etc/os-release", b"ID=steamos\nVERSION_ID=3.9\n")
            _put_file(b_esc_usr, "lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(b_esc_usr, "lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(b_esc_usr, "lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _put_link(b_esc_usr, "usr", "../../outside-usr")
            fw_esc_usr = compare_base_rootfs(b_esc_usr, [])["runtime_prerequisites"]["device_firmware_check"]
            self.assertEqual(fw_esc_usr["present_count"], 0)
            self.assertEqual(fw_esc_usr["adreno_gpu_firmware"]["zap"]["status"], "escaping_symlink")
            self.assertEqual(fw_esc_usr["adreno_gpu_firmware"]["sqe"]["status"], "escaping_symlink")
            self.assertEqual(fw_esc_usr["adreno_gpu_firmware"]["gmu"]["status"], "escaping_symlink")


class TestNativeCliValidation(unittest.TestCase):
    def test_cli_build_argument_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-nat-cli-") as td:
            root = Path(td)
            # Missing kernel/pkg dirs
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli_main(["build", "--output", str(root / "out1")])
            self.assertEqual(rc, 2)
            self.assertIn("--inputs-dir", err.getvalue())

            # --assemble-rootfs without --base-dir
            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = cli_main(
                    [
                        "build",
                        "--inputs-dir",
                        str(root),
                        "--output",
                        str(root / "out2"),
                        "--assemble-rootfs",
                    ]
                )
            self.assertEqual(rc2, 2)
            self.assertIn("--base-dir", err2.getvalue())

            # --allow-overlay-replace without --assemble-rootfs
            err3 = io.StringIO()
            with redirect_stderr(err3):
                rc3 = cli_main(
                    [
                        "build",
                        "--inputs-dir",
                        str(root),
                        "--output",
                        str(root / "out3"),
                        "--allow-overlay-replace",
                    ]
                )
            self.assertEqual(rc3, 2)
            self.assertIn("--assemble-rootfs", err3.getvalue())


if __name__ == "__main__":
    unittest.main()
