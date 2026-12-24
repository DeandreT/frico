# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline base review and rootless assembly eligibility checks."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING
import unittest
from unittest import mock

from frico_native import (
    BundleBuildError,
    build_native_bundle,
    compare_bundle_to_base,
    verify_native_bundle,
)

if TYPE_CHECKING or __package__:
    from ._base_bundle_cases import _require_dtc
    from .fixtures import (
        build_synthetic_kernel_dir,
        build_synthetic_target_pkg_dir,
        make_minimal_elf64,
        populate_minimal_steamframe_base,
    )
else:
    from _base_bundle_cases import _require_dtc
    from fixtures import (
        build_synthetic_kernel_dir,
        build_synthetic_target_pkg_dir,
        make_minimal_elf64,
        populate_minimal_steamframe_base,
    )


class BaseEligibilityCases(unittest.TestCase):
    def test_clean_base_reports_live_resource_limits_and_both_eligibilities(
        self,
    ) -> None:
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
            self.assertEqual(
                mp["separate_overlay_review_status"],
                "eligible_for_separate_overlay_review",
            )
            self.assertTrue(mp["suitable_for_frico_system_clean_assembly"])
            self.assertTrue(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(
                mp["recommended_action"], "eligible_for_optional_frico_system_assembly"
            )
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

    def test_mixed_full_os_assembly_only_traits_allow_overlay_review_but_refuse_ext4(
        self,
    ) -> None:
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

            def _mixed_uid_lstat(
                path: os.PathLike[str] | str, *, dir_fd: int | None = None
            ) -> os.stat_result:
                st = real_lstat(path, dir_fd=dir_fd)
                if os.path.basename(os.fspath(path)) == "dbus-owned.conf":
                    fields = list(st)
                    fields[4] = st.st_uid + 1  # st_uid
                    return os.stat_result(fields)
                return st

            # 1. Mixed traits (SUID + mixed sampled x86_64 + mixed UID/GID) alone:
            #    eligible for read-only separate overlay review, ineligible for rootless subset ext4.
            with mock.patch.object(
                native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat
            ):
                cmp_mixed = compare_bundle_to_base(bundle, b_full, kernel_pin_spec=kpin)

            mp = cmp_mixed["merge_plan"]
            self.assertEqual(mp["os_classification"], "steam_frame_os")
            self.assertFalse(
                cmp_mixed["base_credibility"]["confirmed_steam_deck_block"]
            )
            self.assertTrue(cmp_mixed["base_credibility"]["credible_arm64_base"])
            self.assertTrue(mp["suitable_for_separate_overlay_review"])
            self.assertEqual(
                mp["separate_overlay_review_status"],
                "eligible_for_separate_overlay_review",
            )
            self.assertEqual(
                mp["recommended_action"],
                "keep_separate_overlay_only_ext4_assembly_ineligible",
            )
            self.assertEqual(mp["base_compatibility_blockers"], [])
            self.assertFalse(mp["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertEqual(mp["hard_blockers"], mp["rootless_ext4_assembly_blockers"])
            self.assertTrue(
                any("setuid/setgid" in b for b in mp["rootless_ext4_assembly_blockers"])
            )
            self.assertTrue(
                any(
                    "mixed host UID/GID" in b
                    for b in mp["rootless_ext4_assembly_blockers"]
                )
            )
            self.assertTrue(
                any(
                    "x86/x86_64" in b and "bounded ELF sampling" in b
                    for b in mp["rootless_ext4_assembly_blockers"]
                )
            )

            rendered_cmp = _render_compare_text(cmp_mixed)
            self.assertIn("Rootless subset ext4 assembly-only blockers", rendered_cmp)
            self.assertIn("does not authorize overwriting owner files", rendered_cmp)
            self.assertIn("lstat sum", rendered_cmp)

            # 2. Separate overlay build (assemble_rootfs=False) succeeds and verifies;
            #    combined ext4 assembly (assemble_rootfs=True, even with allow_overlay_replace=True) refuses.
            out_sep = root / "bundle-sep-only"
            with mock.patch.object(
                native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat
            ):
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
            self.assertIn(
                "overlay_review=eligible_for_separate_overlay_review",
                _render_build_text(man_sep),
            )
            self.assertTrue(
                verify_native_bundle(out_sep, kernel_pin_spec=kpin)["verified"]
            )

            with (
                mock.patch.object(
                    native_base_compare.os, "lstat", side_effect=_mixed_uid_lstat
                ),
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
            with mock.patch.object(
                sys_vfs, "ResourceLimits", return_value=tight_limits
            ):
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
            self.assertEqual(
                pre_lim["observed"]["largest_regular_file_path"],
                "/usr/share/steam/big_fixture.bin",
            )
            self.assertTrue(
                any(
                    "ResourceLimits.max_entries" in b
                    for b in mp_lim["rootless_ext4_assembly_blockers"]
                )
            )
            self.assertTrue(
                any(
                    "ResourceLimits.max_uncompressed_bytes" in b
                    for b in mp_lim["rootless_ext4_assembly_blockers"]
                )
            )
            self.assertTrue(
                any(
                    "ResourceLimits.max_file_bytes" in b
                    for b in mp_lim["rootless_ext4_assembly_blockers"]
                )
            )

            # 4. With replaceable file conflicts + assembly-only blockers: review_conflicts_separate_overlay_only
            (b_full / "etc/iwd").mkdir(parents=True, exist_ok=True)
            (b_full / "etc/iwd/main.conf").write_text(
                "[DriverQuirks]\nDefaultInterface=custom\n", encoding="utf-8"
            )
            cmp_conf = compare_bundle_to_base(bundle, b_full, kernel_pin_spec=kpin)
            mp_conf = cmp_conf["merge_plan"]
            self.assertTrue(mp_conf["suitable_for_separate_overlay_review"])
            self.assertEqual(
                mp_conf["separate_overlay_review_status"],
                "review_conflicts_separate_overlay_only",
            )
            self.assertEqual(
                mp_conf["recommended_action"],
                "keep_separate_overlay_only_and_review_conflicts",
            )
            self.assertFalse(mp_conf["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp_conf["suitable_for_frico_system_with_explicit_replace"])
            self.assertFalse(mp_conf["silent_replacement_permitted"])

    def test_capped_tree_is_inconclusive_and_never_approves_unanswered_paths(
        self,
    ) -> None:
        _require_dtc()
        from frico_native import base_compare as native_base_compare

        with tempfile.TemporaryDirectory(prefix="frico-nat-capped-") as td:
            root = Path(td)
            kdir, pdir, bundle = root / "kernel", root / "pkgs", root / "bundle"
            base_dir = populate_minimal_steamframe_base(root / "base-cap")
            # Add extra tail files after usr/ so the core paths are seen BEFORE truncation hits!
            (base_dir / "z_extra").mkdir(parents=True)
            for i in range(6):
                (base_dir / "z_extra" / f"pad_{i}.txt").write_text(
                    "pad\n", encoding="utf-8"
                )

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
                len(cmp_cap["file_conflicts"])
                + len(cmp_cap["unanswered_overlay_paths"]),
                mp["counts"]["overlay_entries_checked"],
            )
            self.assertGreater(len(cmp_cap["unanswered_overlay_paths"]), 0)
            self.assertFalse(mp["suitable_for_separate_overlay_review"])
            self.assertEqual(
                mp["separate_overlay_review_status"], "inconclusive_scan_capped"
            )
            self.assertEqual(mp["recommended_action"], "inconclusive_base_scan_capped")
            self.assertFalse(mp["suitable_for_frico_system_clean_assembly"])
            self.assertFalse(mp["suitable_for_frico_system_with_explicit_replace"])
            self.assertTrue(
                any("inconclusive" in b for b in mp["base_compatibility_blockers"])
            )
            self.assertTrue(
                any("inconclusive" in b for b in mp["rootless_ext4_assembly_blockers"])
            )
            self.assertIsNone(
                mp["frico_system_limits_preflight"]["exceeded_defaults"]["max_entries"]
            )
            self.assertIsNone(
                mp["frico_system_limits_preflight"]["exceeded_defaults"][
                    "max_uncompressed_bytes"
                ]
            )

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

    def test_true_base_incompatibilities_never_become_safe_for_separate_overlay_review(
        self,
    ) -> None:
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
            cases.append(
                (
                    "missing_core",
                    b_nocore,
                    "lacks credible verified AArch64 ELF OS core",
                )
            )

            # 3. Non-x86 foreign architecture ELF (EM_RISCV = 243) alongside AArch64
            b_riscv = populate_minimal_steamframe_base(root / "base-riscv")
            (b_riscv / "usr/bin/foreign_riscv").write_bytes(
                make_minimal_elf64(machine=243, extra=b"RV64")
            )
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
            (b_deck_shared / "usr/bin/app").write_bytes(
                make_minimal_elf64(machine=62, extra=b"X86")
            )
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
            (
                b_shadow / "usr/share/steamos-manager/devices/generic-sm8250.toml"
            ).write_text(
                '[[device]]\ndt.compatible = "qcom,sm8250"\ndevice = "generic"\nvariant = "sm8250"\n',
                encoding="utf-8",
            )
            cases.append(("manager_shadowing", b_shadow, "unsorted read_dir shadowing"))

            for label, bpath, expected_substr in cases:
                with self.subTest(case=label):
                    cmp_res = compare_bundle_to_base(
                        bundle, bpath, kernel_pin_spec=kpin
                    )
                    mp = cmp_res["merge_plan"]
                    self.assertFalse(mp["suitable_for_separate_overlay_review"], mp)
                    self.assertEqual(
                        mp["separate_overlay_review_status"], "blocked", mp
                    )
                    self.assertEqual(
                        mp["recommended_action"],
                        "keep_separate_overlay_and_resolve_blockers",
                        mp,
                    )
                    self.assertFalse(mp["suitable_for_frico_system_clean_assembly"], mp)
                    self.assertFalse(
                        mp["suitable_for_frico_system_with_explicit_replace"], mp
                    )
                    self.assertTrue(
                        any(
                            expected_substr in b
                            for b in mp["base_compatibility_blockers"]
                        ),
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
                any(
                    "--include-standalone-session" in b
                    for b in mp_opt["base_compatibility_blockers"]
                )
            )
            self.assertTrue(
                any(
                    "--include-wifi" in b for b in mp_opt["base_compatibility_blockers"]
                )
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
