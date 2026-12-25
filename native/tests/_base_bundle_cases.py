# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic native bundle composition and comparison checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from functools import partial
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import tempfile
from typing import TYPE_CHECKING, Any
import unittest
from unittest import mock

from frico_native import (
    BundleBuildError,
    BundleVerifyError,
    build_native_bundle,
    compare_bundle_to_base,
    verify_native_bundle,
)
from frico_native.cli import _render_build_text, build_parser
from frico_native.cli import main as cli_main

if TYPE_CHECKING or __package__:
    from .fixtures import (
        build_complete_integration_kernel_dir,
        build_full_integration_target_pkg_dir,
        build_synthetic_kernel_dir,
        build_synthetic_target_pkg_dir,
        make_minimal_elf64,
        populate_full_pico4_runtime_base,
        populate_minimal_steamframe_base,
    )
else:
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


class BundleComparisonCases(unittest.TestCase):
    def test_private_stage_paths_are_rejected_before_bundle_or_base_contents(
        self,
    ) -> None:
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
                (path / leaf_name).write_text(
                    "synthetic private marker", encoding="ascii"
                )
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
                (
                    "dot in nested stage",
                    bundle,
                    base,
                    f"{in_bundle.parent}/./{stage_name}",
                    overlap,
                ),
                ("double-slash stage", bundle, base, f"/{in_bundle}", spelling),
                ("double-slash bundle", f"/{bundle}", base, in_bundle, spelling),
                ("double-slash base", bundle, f"/{base}", in_base, spelling),
                (
                    "parent component in stage",
                    bundle,
                    base,
                    f"{alias}/../{stage_name}",
                    spelling,
                ),
                (
                    "parent component in bundle",
                    f"{base}/../bundle",
                    base,
                    separate,
                    spelling,
                ),
                (
                    "parent component in base",
                    bundle,
                    f"{bundle}/../base",
                    separate,
                    spelling,
                ),
                (
                    "symlink component in external stage",
                    bundle,
                    base,
                    alias / stage_name,
                    confined,
                ),
                (
                    "symlink component in external bundle",
                    alias / bundle.name,
                    base,
                    separate,
                    confined,
                ),
                (
                    "symlink component in external base",
                    bundle,
                    alias / base.name,
                    separate,
                    confined,
                ),
            )

            def args(b: Path | str, a: Path | str, s: Path | str) -> list[str]:
                return [
                    "compare-base",
                    "--bundle",
                    str(b),
                    "--base-dir",
                    str(a),
                    "--firmware-stage",
                    str(s),
                    "--format",
                    "json",
                ]

            with (
                mock.patch(
                    "frico_native.builder.verify_native_bundle",
                    return_value={"verified": False},
                ) as verify,
                mock.patch("frico_native.builder.compare_base_rootfs") as compare_base,
                mock.patch(
                    "frico_native.firmware_stage.check_firmware_stage"
                ) as check_stage,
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
                    self.assertEqual(
                        cli_main(args(bundle, base, f"{root}/./{stage_name}")), 2
                    )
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
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=bundle,
                sha256sums_path=sums,
                kernel_pin_spec=kpin,
                target_selections_override=selections,
                expected_sha256sums_sha256=sums_sha,
            )
            args = [
                "compare-base",
                "--bundle",
                str(bundle),
                "--base-dir",
                str(base),
                "--format",
                "json",
            ]
            with (
                mock.patch(
                    "frico_native.cli.compare_bundle_to_base",
                    side_effect=partial(compare_bundle_to_base, kernel_pin_spec=kpin),
                ),
                mock.patch(
                    "frico_native.firmware_stage._load_sibling_module"
                ) as load_producer,
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(cli_main(args), 0)
                self.assertNotIn("firmware_stage", json.loads(output.getvalue()))

                error = io.StringIO()
                with redirect_stderr(error):
                    self.assertEqual(
                        cli_main([*args, "--firmware-stage", str(base)]), 2
                    )
                self.assertIn("separate from the base and bundle", error.getvalue())
                self.assertNotIn(str(base), error.getvalue())

                (base / "etc/os-release").write_text(
                    "ID=steamos\nVARIANT_ID=steamdeck\n", encoding="ascii"
                )
                stage = root / "private-stage"
                stage.mkdir(mode=0o700)
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(
                        cli_main([*args, "--firmware-stage", str(stage)]), 2
                    )
                self.assertFalse(
                    json.loads(output.getvalue())["firmware_stage"]["passed"]
                )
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
            (conflicting / "etc/iwd/main.conf").write_text(
                "[General]\n", encoding="utf-8"
            )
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
                (
                    "conflicting",
                    conflicting,
                    "keep_separate_overlay_and_review_conflicts",
                ),
                ("semantic", semantic, "eligible_for_optional_frico_system_assembly"),
                ("blocked", blocked, "keep_separate_overlay_and_resolve_blockers"),
                ("full", full, "keep_separate_overlay_only_ext4_assembly_ineligible"),
                ("capped", clean, "inconclusive_base_scan_capped"),
            )
            opt_ins = [
                "--include-manager-profile",
                "--include-standalone-session",
                "--include-wifi",
                "--include-audio",
            ]
            for case, base, verdict in cases:
                with self.subTest(case=case):
                    out = root / f"bundle {case}"
                    build_args = [
                        "build",
                        "--kernel-dir",
                        str(kdir),
                        "--pkg-dir",
                        str(pdir),
                        "--sha256sums",
                        str(sums),
                        "--work-dir",
                        str(work),
                        "--output",
                        str(out),
                        "--format",
                        "json",
                    ]
                    if base is not None:
                        build_args.extend(["--base-dir", str(base)])
                    if case == "clean":
                        build_args.extend(opt_ins)
                    max_entries = (
                        2 if case == "capped" else base_compare.MAX_BASE_ENTRIES
                    )
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with (
                        mock.patch(
                            "frico_native.cli.build_native_bundle",
                            side_effect=fixture_build,
                        ),
                        mock.patch.object(
                            base_compare, "MAX_BASE_ENTRIES", max_entries
                        ),
                        redirect_stdout(stdout),
                        redirect_stderr(stderr),
                    ):
                        code = cli_main(build_args)
                    self.assertEqual(code, 0, stderr.getvalue())
                    payload = json.loads(stdout.getvalue())
                    plan = payload["base_comparison_summary"]
                    self.assertEqual(
                        plan["recommended_action"] if plan else None, verdict
                    )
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
                    self.assertEqual(
                        argv[:4],
                        ["PYTHONPATH=native/src", "python3", "-m", "frico_native"],
                    )
                    self.assertNotIn("--allow-overlay-replace", argv)
                    parsed = build_parser().parse_args(argv[4:])
                    if case == "clean":
                        self.assertEqual(handoff["action"], "assemble-rootfs")
                        self.assertEqual(parsed.command, "build")
                        self.assertTrue(parsed.assemble_rootfs)
                        self.assertEqual(parsed.base_dir, base)
                        self.assertEqual(
                            (
                                parsed.kernel_dir,
                                parsed.pkg_dir,
                                parsed.sha256sums,
                                parsed.work_dir,
                            ),
                            (kdir, pdir, sums, work),
                        )
                        self.assertTrue(all(flag in argv for flag in opt_ins))
                        self.assertEqual(
                            parsed.output, Path("/path/to/new-private-native-bundle")
                        )
                        self.assertIn("new private bundle path", handoff["guidance"])
                    else:
                        self.assertEqual(handoff["action"], "compare-base")
                        self.assertEqual(parsed.command, "compare-base")
                        self.assertEqual(parsed.bundle, out)
                        self.assertEqual(
                            parsed.base_dir, base or Path("/path/to/offline-arm64-base")
                        )

                    if case == "absent":
                        # Older manifests contain only the original handoff fields; verify never runs them.
                        legacy = manifest["system_handoff_interface"]
                        del legacy["action"], legacy["guidance"]
                        legacy["example_command"] = (
                            "PYTHONPATH=system/src python3 -m frico_system assemble ..."
                        )
                        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                        verified = verify_native_bundle(
                            out, kernel_pin_spec=kpin, verify_integration_pins=False
                        )
                        self.assertTrue(verified["verified"], verified["errors"])

    def test_native_init_conflict_is_not_an_overlay_replacement(self) -> None:
        _require_dtc()
        _require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-init-conflict-") as td:
            root = Path(td)
            base = populate_minimal_steamframe_base(root / "base")
            pin = build_synthetic_kernel_dir(root / "kernel")
            selected, sums, digest = build_synthetic_target_pkg_dir(root / "pkgs")
            init = base / "usr/bin/init"
            init.parent.mkdir(exist_ok=True)
            init.symlink_to("../lib/libc.so.6")
            with self.assertRaisesRegex(BundleBuildError, "Conflict at /usr/bin/init"):
                build_native_bundle(
                    kernel_dir=root / "kernel",
                    pkg_dir=root / "pkgs",
                    out_dir=root / "bundle",
                    sha256sums_path=sums,
                    base_dir=base,
                    assemble_rootfs=True,
                    allow_overlay_replace=True,
                    kernel_pin_spec=pin,
                    target_selections_override=selected,
                    expected_sha256sums_sha256=digest,
                )
            self.assertEqual(os.readlink(init), "../lib/libc.so.6")

    def test_suitable_base_with_opt_in_manager_profile_assembles_verified_ext4(
        self,
    ) -> None:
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
            self.assertEqual(
                bc["recommended_action"], "eligible_for_optional_frico_system_assembly"
            )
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
            self.assertEqual(entries_by_path["/sbin"]["linkname"], "usr/bin")
            self.assertEqual(
                entries_by_path["/usr/bin/init"]["linkname"], "../lib/systemd/systemd"
            )
            self.assertFalse(os.path.lexists(base_dir / "usr/bin/init"))
            self.assertNotIn("/manifest.json", entries_by_path)
            self.assertIn("/etc/openxr/1/active_runtime.json", entries_by_path)
            self.assertIn("/usr/bin/monado-service", entries_by_path)
            self.assertIn(
                "/usr/share/steamos-manager/devices/steam-frame.toml", entries_by_path
            )
            mgr_ent = entries_by_path[
                "/usr/share/steamos-manager/devices/pico-phoenix.toml"
            ]
            self.assertEqual(mgr_ent["mode"], "0644")
            self.assertEqual(mgr_ent["uid"], 0)
            self.assertEqual(mgr_ent["gid"], 0)

            # Read-only verify re-verifies board, target, manager-profile, reports, AND combined ext4!
            ver = verify_native_bundle(out, kernel_pin_spec=kpin)
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["manager_profile_verified"])
            self.assertTrue(ver["combined_rootfs_verified"])
            self.assertNotIn("pico_only_driver", cr)
            self.assertNotIn("pico_only_driver_verified", ver)

            manifest_path = out / "manifest.json"
            original_manifest = manifest_path.read_bytes()
            tampered = json.loads(original_manifest)
            tampered["combined_rootfs"]["manifest_relative_path"] = str(
                out / cr["manifest_relative_path"]
            )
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
                self.assertTrue(
                    any(
                        "rootfs/" in error and "symlink" in error
                        for error in ver["errors"]
                    )
                )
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

    def test_per_file_and_semantic_conflicts_reported_and_refuse_silent_replace(
        self,
    ) -> None:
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
            (base_dir / "etc" / "xdg" / "openxr" / "1").mkdir(
                parents=True, exist_ok=True
            )
            (
                base_dir
                / "etc"
                / "xdg"
                / "openxr"
                / "1"
                / "active_runtime.aarch64.json"
            ).write_text(
                '{"file_format_version":"1.0.0","runtime":{"library_path":"/usr/lib/libopenxr_loader.so.1"}}\n',
                encoding="utf-8",
            )
            # Valve Steam Frame eye-tracking layer conflict
            (
                base_dir
                / "usr"
                / "share"
                / "openxr"
                / "1"
                / "api_layers"
                / "implicit.d"
            ).mkdir(parents=True, exist_ok=True)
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
            (
                base_dir
                / "usr"
                / "share"
                / "steamos-manager"
                / "devices"
                / "pico-phoenix.toml"
            ).write_text(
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
                (out_plan / "reports" / "base-comparison.json").read_text(
                    encoding="utf-8"
                )
            )
            conflicts_by_path = {c["path"]: c for c in cmp_doc["file_conflicts"]}
            self.assertEqual(
                conflicts_by_path["/etc/iwd/main.conf"]["conflict_kind"],
                "content_differs",
            )
            self.assertEqual(
                conflicts_by_path["/etc/openxr/1/active_runtime.json"]["conflict_kind"],
                "symlink_target_differs",
            )
            self.assertEqual(
                conflicts_by_path[
                    "/usr/share/steamos-manager/devices/pico-phoenix.toml"
                ]["conflict_kind"],
                "content_differs",
            )
            sem_ids = {
                s["id"] for s in cmp_doc["runtime_prerequisites"]["semantic_conflicts"]
            }
            self.assertIn("openxr_search_order_shadowing", sem_ids)
            self.assertIn("steam_frame_foveation_layer_conflict", sem_ids)
            self.assertEqual(
                cmp_doc["merge_plan"]["recommended_action"],
                "keep_separate_overlay_and_review_conflicts",
            )
            self.assertFalse(
                cmp_doc["merge_plan"]["suitable_for_frico_system_clean_assembly"]
            )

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
            self.assertGreaterEqual(
                man_rep["combined_rootfs"]["overridden_paths_count"], 3
            )
            self.assertEqual(
                man_rep["system_handoff_interface"]["action"], "compare-base"
            )

    def test_steamos_manager_unsorted_shadowing_and_hard_blockers_always_refuse_assembly(
        self,
    ) -> None:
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
            (
                b_shadow / "usr/share/steamos-manager/devices/generic-sm8250.toml"
            ).write_text(
                '[[device]]\ndt.compatible = "qcom,sm8250"\ndevice = "generic"\nvariant = "sm8250"\n',
                encoding="utf-8",
            )
            cmp_shadow = compare_bundle_to_base(
                ref_bundle, b_shadow, kernel_pin_spec=kpin
            )
            self.assertTrue(
                cmp_shadow["runtime_prerequisites"][
                    "steamos_manager_profiles_comparison"
                ]["ambiguous_shadowing_with_opt_in_profile"]
            )
            self.assertFalse(
                cmp_shadow["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )

            # Blocker B: structural type collision (directory at /etc/iwd/main.conf)
            b_type = populate_minimal_steamframe_base(root / "base-type-coll")
            (b_type / "etc/iwd/main.conf").mkdir(parents=True)
            cmp_type = compare_bundle_to_base(ref_bundle, b_type, kernel_pin_spec=kpin)
            self.assertEqual(
                cmp_type["merge_plan"]["counts"]["blocking_type_collisions"], 1
            )
            self.assertFalse(
                cmp_type["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )

            # Blocker C: x86_64 Steam Deck base
            b_x86 = root / "base-x86"
            (b_x86 / "etc").mkdir(parents=True)
            (b_x86 / "etc/os-release").write_text(
                "ID=steamos\nVARIANT_ID=steamdeck\nVERSION_ID=3.6\n", encoding="utf-8"
            )
            (b_x86 / "usr/bin").mkdir(parents=True)
            (b_x86 / "usr/bin/app").write_bytes(
                make_minimal_elf64(machine=62, extra=b"X86")
            )
            cmp_x86 = compare_bundle_to_base(ref_bundle, b_x86, kernel_pin_spec=kpin)
            self.assertFalse(
                cmp_x86["merge_plan"]["suitable_for_frico_system_with_explicit_replace"]
            )
            self.assertTrue(
                any(
                    "Steam Deck OS" in b for b in cmp_x86["merge_plan"]["hard_blockers"]
                )
            )

            # Blocker D: setuid binary in base
            b_suid = populate_minimal_steamframe_base(root / "base-suid")
            suid_bin = b_suid / "usr/bin/suid-helper"
            suid_bin.write_bytes(make_minimal_elf64(extra=b"SUID"))
            os.chmod(suid_bin, 0o4755)
            cmp_suid = compare_bundle_to_base(ref_bundle, b_suid, kernel_pin_spec=kpin)
            self.assertFalse(
                cmp_suid["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )
            self.assertTrue(
                any(
                    "setuid/setgid" in b
                    for b in cmp_suid["merge_plan"]["hard_blockers"]
                )
            )

            # Blocker E: escaping symlink in base
            b_esc = populate_minimal_steamframe_base(root / "base-escape")
            os.symlink("../../../../etc/shadow", b_esc / "usr/bin/escape")
            cmp_esc = compare_bundle_to_base(ref_bundle, b_esc, kernel_pin_spec=kpin)
            self.assertFalse(
                cmp_esc["merge_plan"]["suitable_for_frico_system_with_explicit_replace"]
            )
            self.assertTrue(
                any(
                    "escaping symlink" in b
                    for b in cmp_esc["merge_plan"]["hard_blockers"]
                )
            )

            # Blocker F: non-empty /home/ user data in base
            b_home = populate_minimal_steamframe_base(root / "base-home")
            (b_home / "home/owner").mkdir(parents=True)
            (b_home / "home/owner/token.txt").write_text(
                "do-not-bundle\n", encoding="utf-8"
            )
            cmp_home = compare_bundle_to_base(ref_bundle, b_home, kernel_pin_spec=kpin)
            self.assertFalse(
                cmp_home["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )
            self.assertTrue(
                any("/home" in b for b in cmp_home["merge_plan"]["hard_blockers"])
            )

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
            cmp_parent = compare_bundle_to_base(
                ref_bundle, b_parent, kernel_pin_spec=kpin
            )
            parent_confs = [
                c
                for c in cmp_parent["file_conflicts"]
                if c["conflict_kind"] == "parent_not_dir"
            ]
            self.assertEqual(len(parent_confs), 1)
            self.assertEqual(
                parent_confs[0]["path"], "/etc/openxr/1/active_runtime.json"
            )
            self.assertFalse(
                cmp_parent["merge_plan"][
                    "suitable_for_frico_system_with_explicit_replace"
                ]
            )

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
            (b_ident / "var/lib/pacman/local/pipewire-audio-1:1.6.8-1").mkdir(
                parents=True
            )
            cmp_ident = compare_bundle_to_base(
                ref_bundle, b_ident, kernel_pin_spec=kpin
            )
            self.assertEqual(cmp_ident["merge_plan"]["counts"]["file_conflicts"], 0)
            self.assertEqual(cmp_ident["merge_plan"]["counts"]["identical_entries"], 1)
            self.assertTrue(
                cmp_ident["merge_plan"]["suitable_for_frico_system_clean_assembly"]
            )
            self.assertTrue(
                cmp_ident["merge_plan"]["ownership_and_mode_fidelity"]["warnings"]
            )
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
                with (
                    self.subTest(bad_path=str(bad_path)),
                    mock.patch.object(
                        native_builder, "_read_json_nofollow", wraps=real_read_json
                    ) as read_spy,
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

                    def _spy_read(
                        p: Path, label: str, *, read_paths: list[str] = read_paths
                    ) -> tuple[dict[str, Any], str]:
                        read_paths.append(label)
                        return real_read_json(p, label)

                    with (
                        mock.patch.object(
                            native_builder, "_read_json_nofollow", side_effect=_spy_read
                        ),
                        mock.patch.object(
                            native_builder, "compare_base_rootfs"
                        ) as cmp_spy,
                    ):
                        with self.assertRaises(BundleVerifyError):
                            compare_bundle_to_base(
                                bundle, base_dir, kernel_pin_spec=kpin
                            )
                        self.assertEqual(read_paths, ["bundle manifest.json"])
                        cmp_spy.assert_not_called()
            manifest_path.write_bytes(original_manifest)

            # 3. Tampered target overlay rejects before compare_base_rootfs or target/manager reads
            iwd_conf = bundle / "target" / "overlay" / "etc" / "iwd" / "main.conf"
            orig_iwd = iwd_conf.read_bytes()
            iwd_conf.write_bytes(b"[DriverQuirks]\nDefaultInterface=tampered\n")
            try:
                with mock.patch.object(
                    native_builder, "compare_base_rootfs"
                ) as cmp_spy:
                    with self.assertRaises(BundleVerifyError) as ctx:
                        compare_bundle_to_base(bundle, base_dir, kernel_pin_spec=kpin)
                    self.assertIn("target/", str(ctx.exception))
                    cmp_spy.assert_not_called()
            finally:
                iwd_conf.write_bytes(orig_iwd)

            # 4. Tampered manager-profile rejects before compare_base_rootfs
            mgr_toml = (
                bundle
                / "manager-profile"
                / "overlay"
                / "usr/share/steamos-manager/devices/pico-phoenix.toml"
            )
            orig_mgr = mgr_toml.read_bytes()
            mgr_toml.write_bytes(
                b'[[device]]\ndt.compatible = "qcom,sm8650"\ndevice = "x"\nvariant = "y"\n'
            )
            try:
                with mock.patch.object(
                    native_builder, "compare_base_rootfs"
                ) as cmp_spy:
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
                    [
                        "compare-base",
                        "--bundle",
                        str(bundle),
                        "--base-dir",
                        str(base_dir),
                    ]
                )
            self.assertEqual(rc, 2)
            cmp_spy.assert_not_called()
