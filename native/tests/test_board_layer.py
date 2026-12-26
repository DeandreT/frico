# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline tests for standalone read-only PICO 4 board-layer ext4 export and verification."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
from typing import Any
import unittest
from unittest import mock

from _board_layer_fixtures import (
    debugfs_mutate,
    helper_pin_env,
    require_dtc,
    require_e2fsprogs,
    rewrite_manifest_image_pin,
    synthetic_default_catalog,
)
from fixtures import (
    build_complete_integration_kernel_dir,
    build_synthetic_kernel_dir,
    build_synthetic_target_pkg_dir,
    populate_full_pico4_runtime_base,
)
from frico_native import (
    BundleVerifyError,
    PathSafetyError,
    build_native_bundle,
    export_board_layer,
    verify_board_layer,
    verify_native_bundle,
)
from frico_native._board_layer_ext4 import BoardLayerEntry
from frico_native._board_layer_index import merge_overlay_entries
from frico_native._imports import (
    import_frico_steamframe,
    import_system_audio,
)
from frico_native.board_layer import (
    BOARD_LAYER_IMAGE,
    BOARD_LAYER_INDEX,
    BOARD_LAYER_MANIFEST,
    parse_board_layer_index,
)
from frico_native.cli import main as cli_main


class TestBoardLayerExportAndVerify(unittest.TestCase):
    def test_reproducible_export_across_independent_path_lengths_and_zero_host_paths(
        self,
    ) -> None:
        require_dtc()
        require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-bl-repro-") as td:
            root = Path(td)
            with helper_pin_env(root):
                kdir_a, pdir_a = root / "ka", root / "pa"
                kpin_a = build_complete_integration_kernel_dir(kdir_a)
                base_a, _ = populate_full_pico4_runtime_base(
                    root / "ba", include_wireplumber_template=True
                )

                long_root = (
                    root
                    / "independent-long-prefix-0123456789-abcdefghijklmnopqrstuvwxyz"
                    / "second-level-nested-directory"
                )
                kdir_b, pdir_b = long_root / "kernel-inputs", long_root / "pkg-inputs"
                kpin_b = build_complete_integration_kernel_dir(kdir_b)
                base_b, _ = populate_full_pico4_runtime_base(
                    long_root / "base-rootfs-copy", include_wireplumber_template=True
                )

                bundle_a = root / "short-bundle-sentinel"
                bundle_b = long_root / "production-bundle-with-all-four-optins"
                export_a = root / "short-export-sentinel"
                export_b = long_root / "board-layer-export-independent-long-name"

                with synthetic_default_catalog(pdir_a) as (sums_a, sums_sha_a):
                    build_native_bundle(
                        kernel_dir=kdir_a,
                        pkg_dir=pdir_a,
                        out_dir=bundle_a,
                        sha256sums_path=sums_a,
                        work_dir=root / "wa",
                        base_dir=base_a,
                        include_manager_profile=True,
                        include_standalone_session=True,
                        include_wifi=True,
                        include_audio=True,
                        kernel_pin_spec=kpin_a,
                        expected_sha256sums_sha256=sums_sha_a,
                        verify_integration_pins=False,
                    )
                    res_a = export_board_layer(
                        bundle_a,
                        export_a,
                        work_dir=root / "w-exp-a",
                        kernel_pin_spec=kpin_a,
                        verify_integration_pins=False,
                    )

                    for fname in (
                        BOARD_LAYER_IMAGE,
                        BOARD_LAYER_INDEX,
                        BOARD_LAYER_MANIFEST,
                    ):
                        os.chmod(export_a / fname, 0o400)
                    os.chmod(export_a, 0o500)
                    try:
                        checked = verify_board_layer(
                            export_a,
                            bundle=bundle_a,
                            expected_manifest_sha256=res_a["manifest_sha256"],
                            expected_image_sha256=res_a["image_sha256"],
                            kernel_pin_spec=kpin_a,
                            verify_integration_pins=False,
                        )
                        self.assertEqual(checked, res_a)
                        with self.assertRaises(BundleVerifyError):
                            verify_board_layer(
                                export_a,
                                bundle=bundle_a,
                                expected_manifest_sha256="0" * 64,
                                kernel_pin_spec=kpin_a,
                                verify_integration_pins=False,
                            )
                        with self.assertRaises(BundleVerifyError):
                            verify_board_layer(
                                export_a,
                                bundle=bundle_a,
                                expected_image_sha256="f" * 64,
                                kernel_pin_spec=kpin_a,
                                verify_integration_pins=False,
                            )
                    finally:
                        os.chmod(export_a, 0o700)
                        for fname in (
                            BOARD_LAYER_IMAGE,
                            BOARD_LAYER_INDEX,
                            BOARD_LAYER_MANIFEST,
                        ):
                            os.chmod(export_a / fname, 0o600)

                with synthetic_default_catalog(pdir_b) as (sums_b, sums_sha_b):
                    build_native_bundle(
                        kernel_dir=kdir_b,
                        pkg_dir=pdir_b,
                        out_dir=bundle_b,
                        sha256sums_path=sums_b,
                        work_dir=long_root / "work-dir-two",
                        base_dir=base_b,
                        include_manager_profile=True,
                        include_standalone_session=True,
                        include_wifi=True,
                        include_audio=True,
                        kernel_pin_spec=kpin_b,
                        expected_sha256sums_sha256=sums_sha_b,
                        verify_integration_pins=False,
                    )
                    res_b = export_board_layer(
                        bundle_b,
                        export_b,
                        work_dir=long_root / "work-export-b",
                        kernel_pin_spec=kpin_b,
                        verify_integration_pins=False,
                    )

                for fname in (
                    BOARD_LAYER_IMAGE,
                    BOARD_LAYER_INDEX,
                    BOARD_LAYER_MANIFEST,
                ):
                    raw_a = (export_a / fname).read_bytes()
                    raw_b = (export_b / fname).read_bytes()
                    self.assertEqual(
                        hashlib.sha256(raw_a).hexdigest(),
                        hashlib.sha256(raw_b).hexdigest(),
                        f"{fname} diverged across independent path lengths",
                    )
                    self.assertEqual(len(raw_a), len(raw_b))
                    self.assertEqual(
                        stat.S_IMODE((export_b / fname).lstat().st_mode), 0o600
                    )
                self.assertEqual(stat.S_IMODE(export_b.lstat().st_mode), 0o700)
                self.assertEqual(res_a, res_b)

                man_text = (export_a / BOARD_LAYER_MANIFEST).read_text(encoding="utf-8")
                idx_bytes = (export_a / BOARD_LAYER_INDEX).read_bytes()
                idx_text = idx_bytes.decode("utf-8")
                for forbidden in (
                    str(root),
                    "short-bundle-sentinel",
                    "short-export-sentinel",
                    "source_bundle_manifest_sha256",
                    "target_manifest_sha256",
                    "output_dir",
                    "bundle_dir",
                    "export_dir",
                ):
                    self.assertNotIn(forbidden, man_text)
                    self.assertNotIn(forbidden, idx_text)

                idx_lines = idx_text.splitlines()
                self.assertTrue(idx_bytes.endswith(b"\n"))
                self.assertNotIn(b"\r", idx_bytes)
                self.assertEqual(idx_lines[0], "frico-board-layer-index-v1")
                self.assertEqual(idx_lines[1], "features=audio,manager,standalone,wifi")
                self.assertEqual(
                    idx_lines[2],
                    "audio_units=pipewire.service,wireplumber.service,wireplumber@.service",
                )
                parsed_idx = parse_board_layer_index(idx_bytes)
                self.assertEqual(
                    parsed_idx.features, ("audio", "manager", "standalone", "wifi")
                )
                self.assertEqual(
                    res_a["entry_counts"]["total"], len(parsed_idx.entries)
                )
                self.assertFalse(res_a["boot_ready"])
                self.assertFalse(res_a["flashable_image"])
                self.assertFalse(res_a["services_activated"])
                self.assertTrue(res_a["metadata_is_not_authentication"])

    def test_optin_combinations_and_audio_unit_sets(self) -> None:
        require_dtc()
        require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-bl-combos-") as td:
            root = Path(td)
            with helper_pin_env(root):
                kdir, pdir = root / "kernel", root / "pkgs"
                kpin = build_complete_integration_kernel_dir(kdir)
                base_two_units, _ = populate_full_pico4_runtime_base(
                    root / "base-2u", include_wireplumber_template=False
                )
                base_three_units, _ = populate_full_pico4_runtime_base(
                    root / "base-3u", include_wireplumber_template=True
                )

                cases: list[
                    tuple[
                        str,
                        Path | None,
                        bool,
                        bool,
                        bool,
                        bool,
                        list[str],
                        list[str],
                    ]
                ] = [
                    ("default", None, False, False, False, False, [], []),
                    ("manager", None, True, False, False, False, ["manager"], []),
                    ("wifi", None, False, False, True, False, ["wifi"], []),
                    ("standalone", None, False, True, False, False, ["standalone"], []),
                    (
                        "audio-2u",
                        base_two_units,
                        False,
                        False,
                        False,
                        True,
                        ["audio"],
                        ["pipewire.service", "wireplumber.service"],
                    ),
                    (
                        "audio-3u-mgr-wifi",
                        base_three_units,
                        True,
                        False,
                        True,
                        True,
                        ["audio", "manager", "wifi"],
                        [
                            "pipewire.service",
                            "wireplumber.service",
                            "wireplumber@.service",
                        ],
                    ),
                ]
                with synthetic_default_catalog(pdir) as (sums, sums_sha):
                    exported: dict[str, tuple[Path, Path, dict[str, Any]]] = {}
                    for (
                        name,
                        base_dir,
                        inc_mgr,
                        inc_ss,
                        inc_wifi,
                        inc_aud,
                        exp_feats,
                        exp_units,
                    ) in cases:
                        with self.subTest(combo=name):
                            bundle = root / f"bundle-{name}"
                            out = root / f"export-{name}"
                            build_native_bundle(
                                kernel_dir=kdir,
                                pkg_dir=pdir,
                                out_dir=bundle,
                                sha256sums_path=sums,
                                work_dir=root / f"work-{name}",
                                base_dir=base_dir,
                                include_manager_profile=inc_mgr,
                                include_standalone_session=inc_ss,
                                include_wifi=inc_wifi,
                                include_audio=inc_aud,
                                kernel_pin_spec=kpin,
                                expected_sha256sums_sha256=sums_sha,
                                verify_integration_pins=False,
                            )
                            res = export_board_layer(
                                bundle,
                                out,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                            self.assertEqual(res["features"], exp_feats)
                            self.assertEqual(res["audio_units"], exp_units)
                            exported[name] = (bundle, out, res)

                    _, default_out, _ = exported["default"]
                    mgr_bundle, _, _ = exported["manager"]
                    with self.assertRaises(BundleVerifyError):
                        verify_board_layer(
                            default_out,
                            bundle=mgr_bundle,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

    def test_rejects_missing_historical_legacy_and_unknown_helper_slippage(
        self,
    ) -> None:
        require_dtc()
        require_e2fsprogs()
        from frico_target import dsp_helper_asset, standalone_session

        with tempfile.TemporaryDirectory(prefix="frico-bl-slip-") as td:
            root = Path(td)

            kdir_min, pdir_min = root / "kmin", root / "pmin"
            kpin_min = build_synthetic_kernel_dir(kdir_min)
            sel_min, sums_min, sums_sha_min = build_synthetic_target_pkg_dir(pdir_min)
            bundle_nodsp = root / "bundle-nodsp"
            build_native_bundle(
                kernel_dir=kdir_min,
                pkg_dir=pdir_min,
                out_dir=bundle_nodsp,
                sha256sums_path=sums_min,
                work_dir=root / "work-min",
                kernel_pin_spec=kpin_min,
                target_selections_override=sel_min,
                expected_sha256sums_sha256=sums_sha_min,
            )
            self.assertTrue(
                verify_native_bundle(bundle_nodsp, kernel_pin_spec=kpin_min)["verified"]
            )
            out_nodsp = root / "out-nodsp"
            with self.assertRaises(BundleVerifyError):
                export_board_layer(bundle_nodsp, out_nodsp, kernel_pin_spec=kpin_min)
            self.assertFalse(out_nodsp.exists())

            with helper_pin_env(root):
                kdir, pdir = root / "kfull", root / "pfull"
                kpin = build_complete_integration_kernel_dir(kdir)
                bundle_hist = root / "bundle-hist"
                with synthetic_default_catalog(pdir) as (sums, sums_sha):
                    build_native_bundle(
                        kernel_dir=kdir,
                        pkg_dir=pdir,
                        out_dir=bundle_hist,
                        sha256sums_path=sums,
                        work_dir=root / "work-hist",
                        include_standalone_session=True,
                        kernel_pin_spec=kpin,
                        expected_sha256sums_sha256=sums_sha,
                        verify_integration_pins=False,
                    )

                    cur_dsp = dsp_helper_asset.DSP_RUNTIME_ELF
                    cur_ss = standalone_session.STANDALONE_RUST
                    other_dsp = dsp_helper_asset.DspHelperIdentity(
                        hashlib.sha256(b"NEWER-DSP-ROTATED").hexdigest(),
                        1234,
                        "aarch64",
                    )
                    other_ss = standalone_session.AssetIdentity(
                        hashlib.sha256(b"NEWER-SS-ROTATED").hexdigest(),
                        5678,
                        "aarch64",
                    )

                    with (
                        mock.patch.object(
                            dsp_helper_asset, "DSP_RUNTIME_ELF", other_dsp
                        ),
                        mock.patch.object(
                            dsp_helper_asset,
                            "_PREVIOUS_RUST_HELPERS",
                            (cur_dsp, *dsp_helper_asset._PREVIOUS_RUST_HELPERS),
                        ),
                    ):
                        self.assertTrue(
                            verify_native_bundle(
                                bundle_hist,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )["verified"]
                        )
                        out_hdsp = root / "out-hist-dsp"
                        with self.assertRaises(BundleVerifyError) as ctx_dsp:
                            export_board_layer(
                                bundle_hist,
                                out_hdsp,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                        self.assertIn("DSP", str(ctx_dsp.exception))
                        self.assertFalse(out_hdsp.exists())

                    with (
                        mock.patch.object(
                            standalone_session, "STANDALONE_RUST", other_ss
                        ),
                        mock.patch.object(
                            standalone_session,
                            "_PREVIOUS_RUST_HELPERS",
                            (cur_ss, *standalone_session._PREVIOUS_RUST_HELPERS),
                        ),
                    ):
                        self.assertTrue(
                            verify_native_bundle(
                                bundle_hist,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )["verified"]
                        )
                        out_hss = root / "out-hist-ss"
                        with self.assertRaises(BundleVerifyError) as ctx_ss:
                            export_board_layer(
                                bundle_hist,
                                out_hss,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                        self.assertIn("standalone", str(ctx_ss.exception))
                        self.assertFalse(out_hss.exists())

                    with (
                        mock.patch.object(
                            dsp_helper_asset, "DSP_RUNTIME_ELF", other_dsp
                        ),
                        mock.patch.object(
                            dsp_helper_asset, "DSP_RUNTIME_LEGACY", cur_dsp
                        ),
                    ):
                        self.assertTrue(
                            verify_native_bundle(
                                bundle_hist,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )["verified"]
                        )
                        out_ldsp = root / "out-leg-dsp"
                        with self.assertRaises(BundleVerifyError):
                            export_board_layer(
                                bundle_hist,
                                out_ldsp,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                        self.assertFalse(out_ldsp.exists())

                    dsp_file = (
                        bundle_hist
                        / "target/overlay"
                        / dsp_helper_asset.DSP_RUNTIME_HELPER_REL
                    )
                    orig_dsp = dsp_file.read_bytes()
                    dsp_file.write_bytes(b"TAMPERED-UNKNOWN-HELPER")
                    try:
                        out_unk = root / "out-unk-dsp"
                        with self.assertRaises(BundleVerifyError):
                            export_board_layer(
                                bundle_hist,
                                out_unk,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )
                        self.assertFalse(out_unk.exists())
                    finally:
                        dsp_file.write_bytes(orig_dsp)

    def test_rejects_mutated_hidden_injected_hardlink_suid_owner_and_xattr_ext4(
        self,
    ) -> None:
        require_dtc()
        require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-bl-tamper-") as td:
            root = Path(td)
            with helper_pin_env(root):
                kdir, pdir = root / "kernel", root / "pkgs"
                kpin = build_complete_integration_kernel_dir(kdir)
                bundle = root / "bundle"
                with synthetic_default_catalog(pdir) as (sums, sums_sha):
                    build_native_bundle(
                        kernel_dir=kdir,
                        pkg_dir=pdir,
                        out_dir=bundle,
                        sha256sums_path=sums,
                        work_dir=root / "work",
                        include_manager_profile=True,
                        include_standalone_session=True,
                        include_wifi=True,
                        kernel_pin_spec=kpin,
                        expected_sha256sums_sha256=sums_sha,
                        verify_integration_pins=False,
                    )
                    clean_export = root / "export-clean"
                    export_board_layer(
                        bundle,
                        clean_export,
                        kernel_pin_spec=kpin,
                        verify_integration_pins=False,
                    )

                    _, _, sf_manager = import_frico_steamframe()
                    payload_file = root / "mut.bin"
                    payload_file.write_bytes(b"MUTATED-PAYLOAD\n")
                    manifest_target = (
                        "/overlay/usr/share/frico/pico4-target-manifest.json"
                    )
                    mgr_target = f"/overlay/{sf_manager.PICO4_PROFILE_RELPATH}"

                    mutations: list[tuple[str, list[str], str]] = [
                        (
                            "modified-file-bytes",
                            [
                                f'rm "{manifest_target}"',
                                f'write "{payload_file}" "{manifest_target}"',
                                f'sif "{manifest_target}" uid 0',
                                f'sif "{manifest_target}" gid 0',
                                f'sif "{manifest_target}" mode 0100644',
                            ],
                            "mismatch",
                        ),
                        (
                            "hidden-overlay-file",
                            [
                                f'write "{payload_file}" "/overlay/etc/hidden.conf"',
                                'sif "/overlay/etc/hidden.conf" uid 0',
                                'sif "/overlay/etc/hidden.conf" gid 0',
                                'sif "/overlay/etc/hidden.conf" mode 0100644',
                            ],
                            "extra",
                        ),
                        (
                            "non-empty-lost-and-found",
                            [
                                f'write "{payload_file}" "/lost+found/secret"',
                                'sif "/lost+found/secret" uid 0',
                                'sif "/lost+found/secret" gid 0',
                                'sif "/lost+found/secret" mode 0100644',
                            ],
                            "lost+found",
                        ),
                        (
                            "injected-root-usr-merge-symlink",
                            ['symlink "/bin" "usr/bin"'],
                            "root '/'",
                        ),
                        (
                            "injected-xattr-on-file",
                            [f'ea_set "{mgr_target}" user.frico_evil "1"'],
                            "extended attributes",
                        ),
                        (
                            "injected-xattr-on-overlay-dir",
                            ['ea_set "/overlay" trusted.overlay.opaque "y"'],
                            "extended attributes",
                        ),
                        (
                            "non-root-owner",
                            [f'sif "{mgr_target}" uid 1000'],
                            "owner",
                        ),
                        (
                            "suid-mode",
                            [f'sif "{mgr_target}" mode 0104644'],
                            "mode",
                        ),
                        (
                            "hardlink-leaf",
                            [
                                f'ln "{mgr_target}" "/overlay/etc/pico4.hardlink"',
                                f'sif "{mgr_target}" links_count 2',
                            ],
                            "extra",
                        ),
                        (
                            "shared-inode-hardlink-identical-files",
                            [
                                'rm "/overlay/usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json"',
                                'ln "/overlay/usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json" "/overlay/usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json"',
                                'sif "/overlay/usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json" links_count 2',
                            ],
                            "hardlinks forbidden",
                        ),
                    ]

                    for case_name, cmds, expected_substr in mutations:
                        with self.subTest(mutation=case_name):
                            bad_dir = root / f"mut-{case_name}"
                            shutil.copytree(clean_export, bad_dir)
                            os.chmod(bad_dir, 0o700)
                            for fname in (
                                BOARD_LAYER_IMAGE,
                                BOARD_LAYER_INDEX,
                                BOARD_LAYER_MANIFEST,
                            ):
                                os.chmod(bad_dir / fname, 0o600)
                            debugfs_mutate(bad_dir / BOARD_LAYER_IMAGE, cmds)
                            rewrite_manifest_image_pin(bad_dir)
                            with self.assertRaises(BundleVerifyError) as ctx:
                                verify_board_layer(
                                    bad_dir,
                                    bundle=bundle,
                                    kernel_pin_spec=kpin,
                                    verify_integration_pins=False,
                                )
                            self.assertIn(expected_substr, str(ctx.exception).lower())

    def test_rejects_index_manifest_export_dir_and_collision_violations(self) -> None:
        require_dtc()
        require_e2fsprogs()
        audio_mod = import_system_audio()

        bad_indexes = [
            b"wrong-header\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t0\t-\tusr\n",
            b"frico-board-layer-index-v1\r\nfeatures=none\r\naudio_units=none\r\n",
            b"frico-board-layer-index-v1\nfeatures=wifi,audio\naudio_units=none\ndir\t0755\t0:0\t0\t-\tusr\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=pipewire.service\ndir\t0755\t0:0\t0\t-\tusr\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t1000:0\t0\t-\tusr\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t00\t-\tusr\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t0\t-\tbin\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t0\t-\tetc\ndir\t0755\t0:0\t0\t-\tetc/systemd\ndir\t0755\t0:0\t0\t-\tetc/systemd/user\ndir\t0755\t0:0\t0\t-\tetc/systemd/user/default.target.wants\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t0\t-\tetc\ndir\t0755\t0:0\t0\t-\tetc/systemd\nsymlink\t0777\t0:0\t0\t/dev/null\tetc/systemd/mask.service\n",
            b"frico-board-layer-index-v1\nfeatures=none\naudio_units=none\ndir\t0755\t0:0\t0\t-\tusr\nsymlink\t0777\t0:0\t0\t../../etc/passwd\tusr/escape\n",
        ]
        for idx_raw in bad_indexes:
            with self.assertRaises(BundleVerifyError):
                parse_board_layer_index(idx_raw)

        file_a = BoardLayerEntry("file", 0o644, 3, "a" * 64, "etc/foo.conf")
        file_b = BoardLayerEntry("file", 0o644, 3, "b" * 64, "etc/foo.conf")
        dir_etc = BoardLayerEntry("dir", 0o755, 0, "-", "etc")
        dir_foo = BoardLayerEntry("dir", 0o755, 0, "-", "etc/foo.conf")
        dir_etc_badmode = BoardLayerEntry("dir", 0o700, 0, "-", "etc")
        for sets in (
            [
                ("target/overlay", {"etc": dir_etc, "etc/foo.conf": file_a}),
                ("wifi-overlay/overlay", {"etc": dir_etc, "etc/foo.conf": file_b}),
            ],
            [
                ("target/overlay", {"etc": dir_etc, "etc/foo.conf": file_a}),
                ("wifi-overlay/overlay", {"etc": dir_etc, "etc/foo.conf": dir_foo}),
            ],
            [
                ("target/overlay", {"etc": dir_etc}),
                ("wifi-overlay/overlay", {"etc": dir_etc_badmode}),
            ],
        ):
            with self.assertRaises(BundleVerifyError):
                merge_overlay_entries(sets)

        with tempfile.TemporaryDirectory(prefix="frico-bl-neg-") as td:
            root = Path(td)
            with helper_pin_env(root):
                kdir, pdir = root / "kernel", root / "pkgs"
                kpin = build_complete_integration_kernel_dir(kdir)
                bundle = root / "bundle"
                with synthetic_default_catalog(pdir) as (sums, sums_sha):
                    build_native_bundle(
                        kernel_dir=kdir,
                        pkg_dir=pdir,
                        out_dir=bundle,
                        sha256sums_path=sums,
                        work_dir=root / "work",
                        kernel_pin_spec=kpin,
                        expected_sha256sums_sha256=sums_sha,
                        verify_integration_pins=False,
                    )
                    export_dir = root / "export"
                    export_board_layer(
                        bundle,
                        export_dir,
                        kernel_pin_spec=kpin,
                        verify_integration_pins=False,
                    )

                    with self.assertRaises(PathSafetyError):
                        export_board_layer(
                            bundle,
                            export_dir,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    sym_export = root / "export-link"
                    os.symlink(export_dir, sym_export)
                    with self.assertRaises(PathSafetyError):
                        verify_board_layer(
                            sym_export,
                            bundle=bundle,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    stray_dir = root / "export-stray"
                    shutil.copytree(export_dir, stray_dir)
                    os.chmod(stray_dir, 0o700)
                    (stray_dir / "extra.txt").write_text("stray\n", encoding="utf-8")
                    os.chmod(stray_dir / "extra.txt", 0o600)
                    with self.assertRaises(BundleVerifyError):
                        verify_board_layer(
                            stray_dir,
                            bundle=bundle,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    perm_dir = root / "export-perm"
                    shutil.copytree(export_dir, perm_dir)
                    os.chmod(perm_dir, 0o755)
                    with self.assertRaises(BundleVerifyError):
                        verify_board_layer(
                            perm_dir,
                            bundle=bundle,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    for extra_key, extra_val in (
                        ("source_bundle_manifest_sha256", "a" * 64),
                        ("target_manifest_sha256", "b" * 64),
                        ("output_dir", "/tmp/evil"),
                        ("manifest_sha256", "c" * 64),
                    ):
                        bad_man_dir = root / f"export-key-{extra_key}"
                        shutil.copytree(export_dir, bad_man_dir)
                        os.chmod(bad_man_dir, 0o700)
                        man_path = bad_man_dir / BOARD_LAYER_MANIFEST
                        os.chmod(man_path, 0o600)
                        doc = json.loads(man_path.read_text(encoding="utf-8"))
                        doc[extra_key] = extra_val
                        man_path.write_text(
                            json.dumps(doc, indent=2, sort_keys=True) + "\n",
                            encoding="utf-8",
                        )
                        with self.assertRaises(BundleVerifyError):
                            verify_board_layer(
                                bad_man_dir,
                                bundle=bundle,
                                kernel_pin_spec=kpin,
                                verify_integration_pins=False,
                            )

                    bad_idx_dir = root / "export-bad-idx"
                    shutil.copytree(export_dir, bad_idx_dir)
                    os.chmod(bad_idx_dir, 0o700)
                    idx_p = bad_idx_dir / BOARD_LAYER_INDEX
                    os.chmod(idx_p, 0o600)
                    idx_p.write_bytes(
                        idx_p.read_bytes().replace(b"features=none", b"features=audio")
                    )
                    with self.assertRaises(BundleVerifyError):
                        verify_board_layer(
                            bad_idx_dir,
                            bundle=bundle,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                self.assertEqual(
                    audio_mod.OPTIN_SPA_ALSA_REL,
                    "usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so",
                )

    def test_cli_export_and_verify_board_layer_text_json_and_errors(self) -> None:
        require_dtc()
        require_e2fsprogs()
        with tempfile.TemporaryDirectory(prefix="frico-bl-cli-") as td:
            root = Path(td)
            with helper_pin_env(root):
                kdir, pdir = root / "kernel", root / "pkgs"
                kpin = build_complete_integration_kernel_dir(kdir)
                bundle = root / "bundle"
                with synthetic_default_catalog(pdir) as (sums, sums_sha):
                    build_native_bundle(
                        kernel_dir=kdir,
                        pkg_dir=pdir,
                        out_dir=bundle,
                        sha256sums_path=sums,
                        work_dir=root / "work",
                        include_manager_profile=True,
                        kernel_pin_spec=kpin,
                        expected_sha256sums_sha256=sums_sha,
                        verify_integration_pins=False,
                    )

                    from frico_native import board_layer as bl_mod
                    from frico_native import cli as cli_mod

                    orig_export = bl_mod.export_board_layer
                    orig_verify = bl_mod.verify_board_layer

                    def _export_with_synth(
                        bundle_dir: Path,
                        out_dir: Path,
                        *,
                        pico_only: bool,
                        work_dir: Path | None = None,
                    ) -> dict[str, Any]:
                        return orig_export(
                            bundle_dir,
                            out_dir,
                            pico_only=pico_only,
                            work_dir=work_dir,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    def _verify_with_synth(
                        export_dir: Path,
                        *,
                        bundle: Path,
                        pico_only: bool,
                        expected_manifest_sha256: str | None = None,
                        expected_image_sha256: str | None = None,
                    ) -> dict[str, Any]:
                        return orig_verify(
                            export_dir,
                            bundle=bundle,
                            pico_only=pico_only,
                            expected_manifest_sha256=expected_manifest_sha256,
                            expected_image_sha256=expected_image_sha256,
                            kernel_pin_spec=kpin,
                            verify_integration_pins=False,
                        )

                    out_cli = root / "cli-export"
                    with (
                        mock.patch.object(
                            cli_mod, "export_board_layer", _export_with_synth
                        ),
                        mock.patch.object(
                            cli_mod, "verify_board_layer", _verify_with_synth
                        ),
                    ):
                        out_buf = io.StringIO()
                        with redirect_stdout(out_buf):
                            rc = cli_main(
                                [
                                    "export-board-layer",
                                    "--bundle",
                                    str(bundle),
                                    "--output",
                                    str(out_cli),
                                    "--work-dir",
                                    str(root / "cli-work"),
                                    "--format",
                                    "json",
                                ]
                            )
                        self.assertEqual(rc, 0)
                        exp_doc = json.loads(out_buf.getvalue())
                        self.assertEqual(exp_doc["schema"], "frico.board_layer.v1")
                        self.assertEqual(exp_doc["features"], ["manager"])

                        ver_buf = io.StringIO()
                        with redirect_stdout(ver_buf):
                            rc_v = cli_main(
                                [
                                    "verify-board-layer",
                                    str(out_cli),
                                    "--bundle",
                                    str(bundle),
                                    "--expected-manifest-sha256",
                                    exp_doc["manifest_sha256"],
                                    "--expected-image-sha256",
                                    exp_doc["image_sha256"],
                                    "--format",
                                    "text",
                                ]
                            )
                        self.assertEqual(rc_v, 0)
                        self.assertIn("Board Layer (Verified)", ver_buf.getvalue())
                        self.assertIn(exp_doc["image_sha256"], ver_buf.getvalue())

                        err_buf = io.StringIO()
                        with redirect_stderr(err_buf):
                            rc_bad = cli_main(
                                [
                                    "verify-board-layer",
                                    str(out_cli),
                                    "--bundle",
                                    str(bundle),
                                    "--expected-manifest-sha256",
                                    "0" * 64,
                                ]
                            )
                        self.assertEqual(rc_bad, 2)
                        self.assertIn("error:", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
