# SPDX-License-Identifier: MIT
"""Transfer developer entry-point cases."""

from __future__ import annotations

import os
import stat

from .fixtures import frico_dev
from .loopback_fixture import LoopbackFixture


class TransferCases(LoopbackFixture):
    def test_stages_verified_files_into_new_private_dir_and_follows_allowed_redirect(
        self,
    ) -> None:
        dest = self.root / "staged-inputs"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertEqual(result["file_count"], 4)
        self.assertFalse(result["executed_or_installed"])
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)

        for fname, expected in (
            ("phoenix-7.2-15-Image.gz", self.kernel_bytes),
            ("filesystem-test.pkg.tar.zst", self.pkg_bytes),
            ("openxr-test.pkg.tar.zst", self.xr_bytes),
            ("pico4-base-test.pkg.tar.zst", self.sys_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)

    def test_stages_steamframe_integrated_flat_dir_dedups_and_rolls_back_tampered_sums(
        self,
    ) -> None:
        dest = self.root / "staged-steamframe"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertTrue(result["include_steamframe"])
        self.assertEqual(result["file_count"], 8)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertFalse((dest / "debian-trixie-arm64-linux").exists())
        self.assertFalse(
            (
                self.fake_repo / "target" / "src" / "frico_target" / "__pycache__"
            ).exists()
        )
        self.assertFalse((self.fake_repo / "xr" / "tools" / "__pycache__").exists())

        for fname, expected in (
            ("phoenix-7.2-15-Image.gz", self.kernel_bytes),
            ("filesystem-test.pkg.tar.zst", self.pkg_bytes),
            ("openxr-test.pkg.tar.zst", self.xr_bytes),
            ("pico4-base-test.pkg.tar.zst", self.sys_bytes),
            ("systemd-test.pkg.tar.zst", self.systemd_bytes),
            ("pico4-monado-test.pkg.tar.zst", self.target_bytes),
            ("SHA256SUMS", self.sums_bytes),
            ("vulkan-icd-loader-test.pkg.tar.zst", self.vk_loader_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)

        # Tampered SHA256SUMS must fail closed and roll back cleanly.
        self.routes["/SHA256SUMS"] = (200, {}, b"tampered-checksums\n")
        bad_dest = self.root / "staged-steamframe-bad-sums"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                kernel_profile="phoenix-7.2-15",
                include_xr=True,
                include_steamframe=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_native_and_segregated_audio_mismatch_fixtures_with_rollback(
        self,
    ) -> None:
        # 1. Standalone --native skips Holo/QEMU files and uses phoenix-7.2-15-Image.gz alias
        nat_dest = self.root / "staged-native"
        nat_res = frico_dev.stage_inputs(
            dest=nat_dest,
            repo_root=self.fake_repo,
            include_native=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(nat_res["file_count"], 7)
        self.assertTrue(nat_res["include_native"])
        self.assertFalse(nat_res["include_xr"])
        self.assertEqual(stat.S_IMODE(nat_dest.stat().st_mode), 0o700)
        self.assertTrue((nat_dest / "phoenix-7.2-15-Image.gz").is_file())
        self.assertTrue((nat_dest / "sm8250-pico4-phoenix.dtb").is_file())
        self.assertTrue((nat_dest / "config").is_file())
        self.assertTrue((nat_dest / "version").is_file())
        self.assertFalse((nat_dest / "filesystem-test.pkg.tar.zst").exists())
        self.assertFalse((nat_dest / "openxr-test.pkg.tar.zst").exists())
        self.assertFalse(
            (
                self.fake_repo / "native" / "src" / "frico_native" / "__pycache__"
            ).exists()
        )

        # 2. Combined --native --steamframe --include xr-runtime --include audio --include audio-mismatch-fixtures
        full_dest = self.root / "staged-unified"
        full_res = frico_dev.stage_inputs(
            dest=full_dest,
            repo_root=self.fake_repo,
            include_native=True,
            include_steamframe=True,
            includes=("xr-runtime", "audio", "audio-mismatch-fixtures"),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(full_res["file_count"], 15)
        self.assertEqual(
            full_res["includes"], ["xr-runtime", "audio", "audio-mismatch-fixtures"]
        )
        self.assertTrue((full_dest / "blas-test.pkg.tar.zst").is_file())
        self.assertTrue((full_dest / "libbsd-test.pkg.tar.zst").is_file())
        self.assertTrue(
            (full_dest / "libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst").is_file()
        )
        # Incompatible 1.4.9 fixture MUST NOT be in flat root, MUST be in segregated 0700 subdir
        self.assertFalse(
            (full_dest / "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst").exists()
        )
        seg_dir = full_dest / frico_dev.AUDIO_MISMATCH_SUBDIR
        seg_file = seg_dir / "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst"
        self.assertEqual(stat.S_IMODE(seg_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(seg_file.stat().st_mode), 0o600)
        self.assertEqual(seg_file.read_bytes(), self.audio_mm_bytes)

        # 3. Tampered segregated mismatch fixture rolls back segregated subdirs + flat files cleanly
        self.routes["/libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.audio_mm_bytes))},
            b"X" * len(self.audio_mm_bytes),
        )
        rb_dest = self.root / "staged-unified-rollback"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=rb_dest,
                repo_root=self.fake_repo,
                include_native=True,
                include_steamframe=True,
                includes=("xr-driver", "audio", "audio-mismatch-fixtures"),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(rb_dest))

    def test_stages_steamframe_xr_service_and_turnip_with_perms_and_rollback(
        self,
    ) -> None:
        dest = self.root / "staged-xr-service-turnip"
        result = frico_dev.stage_inputs(
            dest=dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            includes=("xr-service", "turnip"),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(result["mode"], "staged")
        self.assertEqual(result["file_count"], 13)
        self.assertEqual(result["includes"], ["xr-service", "turnip"])
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertFalse((self.fake_repo / "xr" / "tools" / "__pycache__").exists())
        for fname, expected in (
            ("deckard-mesa-test.pkg.tar.zst", self.turnip_mesa_bytes),
            ("overpressure-libdisplay-info-test.pkg.tar.zst", self.turnip_disp_bytes),
            ("vulkan-swrast-test.pkg.tar.zst", self.lavapipe_bytes),
            ("blas-test.pkg.tar.zst", self.drv_extra_bytes),
            ("libbsd-test.pkg.tar.zst", self.rt_extra_bytes),
        ):
            fpath = dest / fname
            self.assertTrue(fpath.is_file())
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)
        self.assertFalse((dest / "vulkan-freedreno-fallback-test.pkg.tar.zst").exists())

        # Tampered Lavapipe archive triggers SHA-256 mismatch and clean rollback.
        self.routes["/vulkan-swrast-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.lavapipe_bytes))},
            b"Z" * len(self.lavapipe_bytes),
        )
        bad_dest = self.root / "staged-xr-service-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_steamframe=True,
                includes=("xr-service", "turnip"),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_network_delta_and_steamframe_network_with_redirect_and_rollback(
        self,
    ) -> None:
        # 1. Delta-only staging (3 files: networkmanager, krb5, redirected packages.lock)
        delta_dest = self.root / "staged-net-delta"
        delta_res = frico_dev.stage_inputs(
            dest=delta_dest,
            repo_root=self.fake_repo,
            include_network_delta=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(delta_res["mode"], "staged")
        self.assertTrue(delta_res["include_network_delta"])
        self.assertFalse(delta_res["include_xr"])
        self.assertEqual(delta_res["file_count"], 3)
        self.assertEqual(stat.S_IMODE(delta_dest.stat().st_mode), 0o700)
        for fname, expected in (
            ("networkmanager-test.pkg.tar.zst", self.net_nm_bytes),
            ("krb5-test.pkg.tar.zst", self.net_krb5_bytes),
            ("packages.lock", self.net_lock_bytes),
        ):
            fpath = delta_dest / fname
            self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)
            self.assertEqual(fpath.read_bytes(), expected)
        self.assertFalse((delta_dest / "phoenix-7.2-15-Image.gz").exists())

        # 2. Combined --steamframe --include network stages reused sibling files without duplicates
        comb_dest = self.root / "staged-sf-net"
        comb_res = frico_dev.stage_inputs(
            dest=comb_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            includes=("network",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(comb_res["file_count"], 15)
        for reused in (
            "blas-test.pkg.tar.zst",
            "libbsd-test.pkg.tar.zst",
            "config",
            "sm8250-pico4-phoenix.dtb",
        ):
            self.assertTrue((comb_dest / reused).is_file())

        # 3. Tampered packages.lock triggers SHA-256 mismatch and clean rollback
        self.routes["/packages.lock"] = (
            200,
            {"Content-Length": str(len(self.net_lock_bytes))},
            b"Q" * len(self.net_lock_bytes),
        )
        bad_dest = self.root / "staged-net-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_network_delta=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_pico4_runtime_and_delta_with_rollback(self) -> None:
        # 1. Delta-only staging (1 file: python-test.pkg.tar.zst)
        d_dest = self.root / "staged-rt-delta"
        d_res = frico_dev.stage_inputs(
            dest=d_dest,
            repo_root=self.fake_repo,
            include_pico4_runtime_delta=True,
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(d_res["file_count"], 1)
        self.assertTrue(d_res["include_pico4_runtime_delta"])
        self.assertFalse(d_res["include_xr"])
        self.assertEqual(
            (d_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes
        )

        # 2. Combined --steamframe --native --include pico4-runtime stages all 13 unique files cleanly
        c_dest = self.root / "staged-sf-nat-rt"
        c_res = frico_dev.stage_inputs(
            dest=c_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            include_native=True,
            includes=("pico4-runtime",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(c_res["file_count"], 13)
        self.assertEqual(
            (c_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes
        )
        self.assertEqual(
            (c_dest / "krb5-test.pkg.tar.zst").read_bytes(), self.net_krb5_bytes
        )
        self.assertFalse((c_dest / "vulkan-swrast-test.pkg.tar.zst").exists())

        # 3. Tampered python archive rolls back cleanly
        self.routes["/python-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.pico4_rt_bytes))},
            b"P" * len(self.pico4_rt_bytes),
        )
        bad_dest = self.root / "staged-rt-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_pico4_runtime_delta=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))

    def test_stages_gamescope_with_pico4_runtime_and_rollback(self) -> None:
        # 1. --steamframe --native --include gamescope implies pico4-runtime + adds 3 delta files (13 + 3 = 16)
        gs_dest = self.root / "staged-sf-nat-gs"
        gs_res = frico_dev.stage_inputs(
            dest=gs_dest,
            repo_root=self.fake_repo,
            include_steamframe=True,
            include_native=True,
            includes=("gamescope",),
            allowed_initial_hosts=frozenset({"127.0.0.1"}),
            allowed_redirect_hosts=frozenset({"127.0.0.1"}),
            allowed_schemes=frozenset({"http"}),
        )
        self.assertEqual(gs_res["file_count"], 16)
        self.assertEqual(stat.S_IMODE(os.lstat(gs_dest).st_mode), 0o700)
        self.assertEqual(
            (gs_dest / "python-test.pkg.tar.zst").read_bytes(), self.pico4_rt_bytes
        )
        self.assertEqual(
            (gs_dest / "overpressure-gamescope-test.pkg.tar.zst").read_bytes(),
            self.gamescope_bytes,
        )
        self.assertEqual(
            (gs_dest / "svt-av1-test.pkg.tar.zst").read_bytes(),
            self.gamescope_svt_bytes,
        )
        self.assertEqual(
            (gs_dest / "libavif-test.pkg.tar.zst").read_bytes(),
            self.gamescope_avif_bytes,
        )
        self.assertEqual(
            stat.S_IMODE(
                os.lstat(gs_dest / "overpressure-gamescope-test.pkg.tar.zst").st_mode
            ),
            0o600,
        )
        self.assertFalse((gs_dest / "vulkan-swrast-test.pkg.tar.zst").exists())

        # 2. Tampered overpressure-gamescope archive rolls back cleanly
        self.routes["/overpressure-gamescope-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.gamescope_bytes))},
            b"G" * len(self.gamescope_bytes),
        )
        bad_dest = self.root / "staged-gs-bad"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=bad_dest,
                repo_root=self.fake_repo,
                include_steamframe=True,
                includes=("gamescope",),
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(bad_dest))
