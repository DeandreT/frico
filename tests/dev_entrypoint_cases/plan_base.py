# SPDX-License-Identifier: MIT
"""BaseManifest developer entry-point cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from .fixtures import REPO_ROOT, _sha256_bytes, _write_fake_repo, frico_dev


class BaseManifestCases(unittest.TestCase):
    def test_shipped_manifest_phoenix_plus_xr_plan(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=False,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 10)
        self.assertIn("phoenix-7.2-15-Image.gz", names)
        self.assertIn("openxr-1.1.53-1-aarch64.pkg.tar.zst", names)
        self.assertTrue(all(item.url.startswith("https://") for item in plan))
        self.assertTrue(
            all(item.expected_size and item.expected_size > 0 for item in plan)
        )

    def test_shipped_manifest_with_system_subset_deduplicates_filesystem(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_system_subset=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(names.count("filesystem-2025.10.12-1-any.pkg.tar.zst"), 1)
        self.assertEqual(len(plan), 16)
        fs_item = next(
            i for i in plan if i.filename == "filesystem-2025.10.12-1-any.pkg.tar.zst"
        )
        self.assertEqual(fs_item.expected_size, 15479)
        self.assertIn("pico4-base-2026.12.4-1-any.pkg.tar.zst", names)

    def test_shipped_manifest_steamframe_integrated_plan(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 39)
        self.assertEqual(len(names), len(set(names)))
        # Community PICO 4 kernel included; Debian kernel omitted.
        self.assertIn("phoenix-7.2-15-Image.gz", names)
        self.assertNotIn("debian-trixie-arm64-linux", names)
        # Key Steam Frame systemd, vm XR, target packages + SHA256SUMS, and xr vulkan-icd-loader included.
        self.assertIn("systemd-257.7-2.2-aarch64.pkg.tar.zst", names)
        self.assertIn("systemd-libs-257.7-2.2-aarch64.pkg.tar.zst", names)
        self.assertIn("openxr-1.1.53-1-aarch64.pkg.tar.zst", names)
        self.assertIn("pico4-monado-25.1.0-41-aarch64.pkg.tar.zst", names)
        self.assertIn("SHA256SUMS", names)
        self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", names)
        vk_item = next(
            i
            for i in plan
            if i.filename == "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst"
        )
        self.assertEqual(vk_item.expected_size, 201861)
        self.assertEqual(
            vk_item.sha256,
            "87e4d267ebaa60d73ad2dc03f22b5d2bde21efaeee1265c72e16a72b6e9019ce",
        )
        # Deduplicated shared packages preserve exact pinned size.
        pico4_base = next(
            i for i in plan if i.filename == "pico4-base-2026.12.4-1-any.pkg.tar.zst"
        )
        self.assertEqual(pico4_base.expected_size, 18410)
        sums_item = next(i for i in plan if i.filename == "SHA256SUMS")
        self.assertEqual(sums_item.max_bytes, frico_dev.MAX_CHECKSUM_FILE_BYTES)
        self.assertTrue(all(item.url.startswith("https://") for item in plan))
        # Importing target catalog and xr diag must not create temp bytecode inside component trees.
        for pycache in (
            REPO_ROOT / "target" / "src" / "frico_target" / "__pycache__",
            REPO_ROOT / "xr" / "tools" / "__pycache__",
        ):
            self.assertEqual(
                list(pycache.glob("*_frico_shipped_*")) if pycache.exists() else [], []
            )

    def test_shipped_manifest_steamframe_plus_system_subset_deduplicates(self) -> None:
        plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            kernel_profile="phoenix-7.2-15",
            include_xr=True,
            include_steamframe=True,
            include_system_subset=True,
        )
        names = [item.filename for item in plan]
        self.assertEqual(len(plan), 43)
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("overpressure-base-2026.12.4-1-any.pkg.tar.zst", names)
        self.assertIn("vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst", names)
        self.assertNotIn("debian-trixie-arm64-linux", names)

    def test_shipped_manifest_native_and_combined_plans(self) -> None:
        # 1. --native alone: 4 kernel release files + 12 target pkgs + SHA256SUMS = 17 files, no Holo/QEMU deps
        native_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
        )
        native_names = [i.filename for i in native_plan]
        self.assertEqual(len(native_plan), 17)
        self.assertEqual(len(native_names), len(set(native_names)))
        self.assertIn("phoenix-7.2-15-Image.gz", native_names)
        self.assertNotIn("Image.gz", native_names)
        self.assertIn("sm8250-pico4-phoenix.dtb", native_names)
        self.assertIn("config", native_names)
        self.assertIn("version", native_names)
        self.assertIn("SHA256SUMS", native_names)
        self.assertIn("pico4-monado-25.1.0-41-aarch64.pkg.tar.zst", native_names)
        for excluded in (
            "glibc-2.42+r33+gde1fe81f4714-1-aarch64.pkg.tar.zst",
            "busybox-1.36.1-2.2-aarch64.pkg.tar.zst",
            "openxr-1.1.53-1-aarch64.pkg.tar.zst",
            "systemd-257.7-2.2-aarch64.pkg.tar.zst",
            "vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst",
            "debian-trixie-arm64-linux",
        ):
            self.assertNotIn(excluded, native_names)
        dtb_item = next(
            i for i in native_plan if i.filename == "sm8250-pico4-phoenix.dtb"
        )
        self.assertEqual(dtb_item.licenses, ("BSD-3-Clause", "GPL-2.0-only"))
        self.assertEqual(dtb_item.expected_size, 156848)
        self.assertNotIn("frico_native", sys.modules)
        native_pyc = REPO_ROOT / "native" / "src" / "frico_native" / "__pycache__"
        self.assertEqual(
            list(native_pyc.glob("*_frico_shipped_*")) if native_pyc.exists() else [],
            [],
        )

        # 2. --native + --steamframe: 39 + 3 (dtb, config, version) = 42 unique files
        both_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
        )
        both_names = [i.filename for i in both_plan]
        self.assertEqual(len(both_plan), 42)
        self.assertEqual(len(both_names), len(set(both_names)))
        self.assertIn("sm8250-pico4-phoenix.dtb", both_names)
        self.assertIn("systemd-257.7-2.2-aarch64.pkg.tar.zst", both_names)
        self.assertNotIn("debian-trixie-arm64-linux", both_names)

        # 3. --steamframe --include xr-driver: 39 + 26 extra = 65 unique files
        drv_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver",),
        )
        drv_names = [i.filename for i in drv_plan]
        self.assertEqual(len(drv_plan), 65)
        self.assertEqual(len(drv_names), len(set(drv_names)))
        self.assertIn("opencv-4.12.0-13-aarch64.pkg.tar.zst", drv_names)
        self.assertIn("blas-3.12.1-2-aarch64.pkg.tar.zst", drv_names)
        monado = next(
            i
            for i in drv_plan
            if i.filename == "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst"
        )
        self.assertEqual(monado.expected_size, 2738504)

        # 4. --steamframe --include audio: 39 + 6 matching = 45 flat files (no 1.4.9 fixtures)
        aud_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("audio",),
        )
        aud_names = [i.filename for i in aud_plan]
        self.assertEqual(len(aud_plan), 45)
        self.assertTrue(all(i.subdir is None for i in aud_plan))
        self.assertIn("pipewire-audio-1:1.6.8-1.2-aarch64.pkg.tar.zst", aud_names)
        self.assertNotIn("pipewire-audio-1:1.4.9-1-aarch64.pkg.tar.zst", aud_names)

        # 5. --steamframe --include audio --include audio-mismatch-fixtures: 45 flat + 2 segregated = 47
        mm_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("audio", "audio-mismatch-fixtures"),
        )
        self.assertEqual(len(mm_plan), 47)
        segregated = [i for i in mm_plan if i.subdir is not None]
        self.assertEqual(len(segregated), 2)
        self.assertTrue(
            all(i.subdir == frico_dev.AUDIO_MISMATCH_SUBDIR for i in segregated)
        )
        self.assertEqual(
            sorted(i.filename for i in segregated),
            [
                "libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst",
                "pipewire-audio-1:1.4.9-1-aarch64.pkg.tar.zst",
            ],
        )

        # 6. --steamframe --include xr-runtime: 39 + 26 (xr-driver) + 6 (delta) = 71 unique files
        rt_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-runtime",),
        )
        rt_names = [i.filename for i in rt_plan]
        self.assertEqual(len(rt_plan), 71)
        self.assertEqual(len(rt_names), len(set(rt_names)))
        for expected_delta in (
            "fmt-12.1.0-1-aarch64.pkg.tar.zst",
            "libbsd-0.12.2-2-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "libffi-3.5.2-1-aarch64.pkg.tar.zst",
            "libmd-1.1.0-2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected_delta, rt_names)
        basalt = next(
            i
            for i in rt_plan
            if i.filename == "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst"
        )
        self.assertEqual(basalt.expected_size, 849059)
        # Combining xr-driver + xr-runtime deduplicates cleanly to the same 71 files
        rt_dup = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver", "xr-runtime"),
        )
        self.assertEqual(len(rt_dup), 71)

        # 7. Unified folder with xr-runtime + audio + mismatch fixtures: 82 files (80 flat + 2 segregated)
        all_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-runtime", "audio", "audio-mismatch-fixtures"),
        )
        self.assertEqual(len(all_plan), 82)
        self.assertEqual(len([i for i in all_plan if i.subdir is None]), 80)
        self.assertEqual(
            len([i for i in all_plan if i.subdir == frico_dev.AUDIO_MISMATCH_SUBDIR]), 2
        )

    def test_shipped_manifest_turnip_and_xr_service_plans(self) -> None:
        # 1. --steamframe --include turnip works alone (54 unique flat files, no Lavapipe/fallback)
        turnip_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("turnip",),
        )
        turnip_names = [i.filename for i in turnip_plan]
        self.assertEqual(len(turnip_plan), 54)
        self.assertEqual(len(turnip_names), len(set(turnip_names)))
        self.assertTrue(all(i.subdir is None for i in turnip_plan))
        self.assertTrue(all(i.url.startswith("https://") for i in turnip_plan))
        for expected in (
            "deckard-mesa-linux-aarch64-26.3.0_devel+git8aa73b4b-1-aarch64.pkg.tar.zst",
            "overpressure-libdisplay-info-0.1.1-1-aarch64.pkg.tar.zst",
            "dbus-1.16.2-1-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected, turnip_names)
        for excluded in (
            "vulkan-freedreno-1:25.2.7-1-aarch64.pkg.tar.zst",
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "debian-trixie-arm64-linux",
        ):
            self.assertNotIn(excluded, turnip_names)

        # 2. --steamframe --include xr-runtime --include turnip: 77 unique files
        rt_turnip = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-runtime", "turnip"),
        )
        self.assertEqual(len(rt_turnip), 77)
        self.assertEqual(len({i.filename for i in rt_turnip}), 77)

        # 3. --steamframe --include xr-service implies xr-runtime: 80 unique files, Frame ABI pins, no pollution
        before_sys_path = list(sys.path)
        svc_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-service",),
        )
        self.assertEqual(list(sys.path), before_sys_path)
        svc_names = [i.filename for i in svc_plan]
        self.assertEqual(len(svc_plan), 80)
        self.assertEqual(len(svc_names), len(set(svc_names)))
        for expected in (
            "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
            "opencv-4.12.0-13-aarch64.pkg.tar.zst",
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
            "icu-78.1-1.1-aarch64.pkg.tar.zst",
            "spirv-tools-1:1.4.328.1-1-aarch64.pkg.tar.zst",
            "libdrm-2.4.134-1-aarch64.pkg.tar.zst",
            "systemd-libs-257.7-2.2-aarch64.pkg.tar.zst",
            "wayland-1.26.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(expected, svc_names)
        for older_rejected in (
            "libdrm-2.4.129-1-aarch64.pkg.tar.zst",
            "systemd-libs-258.2-2-aarch64.pkg.tar.zst",
            "wayland-1.24.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(older_rejected, svc_names)
        for pycache in (
            REPO_ROOT / "xr" / "tools" / "__pycache__",
            REPO_ROOT / "xr" / "driver" / "frico_xr_driver" / "__pycache__",
        ):
            self.assertEqual(
                list(pycache.glob("*_frico_shipped_*")) if pycache.exists() else [], []
            )

        # Deduplicates identically if xr-driver / xr-runtime are also specified explicitly.
        svc_dup = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-driver", "xr-runtime", "xr-service"),
        )
        self.assertEqual(len(svc_dup), 80)

        # 4. --steamframe --include xr-service --include turnip: 83 unique files
        both_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("xr-service", "turnip"),
        )
        both_names = [i.filename for i in both_plan]
        self.assertEqual(len(both_plan), 83)
        self.assertEqual(len(both_names), len(set(both_names)))
        self.assertIn(
            "deckard-mesa-linux-aarch64-26.3.0_devel+git8aa73b4b-1-aarch64.pkg.tar.zst",
            both_names,
        )
        self.assertIn(
            "overpressure-libdisplay-info-0.1.1-1-aarch64.pkg.tar.zst", both_names
        )
        self.assertIn("vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", both_names)
        known_total = sum(
            i.expected_size for i in both_plan if i.expected_size is not None
        )
        self.assertLessEqual(known_total, frico_dev.MAX_TOTAL_FETCH_BYTES)

    def test_native_and_include_mode_combination_refusals(self) -> None:
        with self.assertRaisesRegex(frico_dev.DevToolError, "phoenix-7.2-15"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, kernel_profile="default", include_native=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_xr=False, include_native=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--steamframe"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_native=True, include_system_subset=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("xr-driver",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("turnip",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("xr-service",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_native=True, includes=("turnip",)
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_native=True, includes=("audio",)
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --include audio"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                include_steamframe=True,
                includes=("audio-mismatch-fixtures",),
            )

    def test_native_xr_driver_and_audio_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"k" * 16,
                pkg_bytes=b"p" * 16,
                xr_bytes=b"x" * 16,
                sys_bytes=b"s" * 16,
            )
            # Confirm unfinished native/__init__.py is NEVER imported during valid --native load
            valid_native = frico_dev.load_staging_plan(
                repo_root=fake, include_native=True
            )
            self.assertEqual(len(valid_native), 7)

            # Native pins negative guards: modified DTB license, hash conflict with vm, symlinked pins.py
            pins_path = fake / "native" / "src" / "frico_native" / "pins.py"
            pins_orig = pins_path.read_text(encoding="utf-8")
            pins_path.write_text(
                pins_orig.replace(
                    "BSD-3-Clause (DTS) / GPL-2.0-only (linked dtsi)",
                    "BSD-3-Clause (DTS) / Unreviewed-Custom",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_native=True)

            pins_path.write_text(
                pins_orig.replace(_sha256_bytes(b"k" * 16), "a" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_native=True, include_steamframe=True
                )

            outside_pins = Path(td) / "outside_pins.py"
            outside_pins.write_text(pins_orig, encoding="utf-8")
            pins_path.unlink()
            os.symlink(outside_pins, pins_path)
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "symlinked native pins"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_native=True)
            pins_path.unlink()
            pins_path.write_text(pins_orig, encoding="utf-8")

            # xr/driver negative guards: unreviewed custom raw license, modified verified_spdx, steamvr_included, arch
            drv_path = (
                fake
                / "xr"
                / "driver"
                / "manifests"
                / "pico4_driver_monado_closure.json"
            )
            drv_orig = json.loads(drv_path.read_text(encoding="utf-8"))

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["name"] = "unreviewed-pkg"
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["verified_spdx_license"] = "MIT"
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["packages"][0]["overpressure_lock_match"] = False
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "packages.lock"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )

            drv_bad = json.loads(json.dumps(drv_orig))
            drv_bad["scope_boundaries"]["steamvr_included"] = True
            drv_path.write_text(json.dumps(drv_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "steamvr_included=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-driver",)
                )
            drv_path.write_text(json.dumps(drv_orig), encoding="utf-8")

            # xr-runtime delta negative guards: modified libbsd license, monado_service_launched=True
            rt_path = (
                fake / "xr" / "driver" / "manifests" / "pico4_monado_basalt_delta.json"
            )
            rt_orig = json.loads(rt_path.read_text(encoding="utf-8"))

            rt_bad = json.loads(json.dumps(rt_orig))
            rt_bad["packages"][1]["verified_spdx_license"] = "MIT"
            rt_path.write_text(json.dumps(rt_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-runtime",)
                )

            rt_bad = json.loads(json.dumps(rt_orig))
            rt_bad["scope_boundaries"]["monado_service_launched"] = True
            rt_path.write_text(json.dumps(rt_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "monado_service_launched=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-runtime",)
                )
            rt_path.write_text(json.dumps(rt_orig), encoding="utf-8")

            # system/audio negative guards: missing lock match, unsupported arch, missing mismatch purpose
            aud_path = fake / "system" / "audio" / "audio_abi_pins.json"
            aud_orig = json.loads(aud_path.read_text(encoding="utf-8"))

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["audio_packages"][0]["overpressure_lock_match"] = False
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "overpressure_lock_match=true"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("audio",)
                )

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["audio_packages"][0]["arch"] = "x86_64"
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("audio",)
                )

            aud_bad = json.loads(json.dumps(aud_orig))
            aud_bad["mismatch_fixture_packages"][0]["purpose"] = ""
            aud_path.write_text(json.dumps(aud_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "diagnostic purpose"):
                frico_dev.load_staging_plan(
                    repo_root=fake,
                    include_steamframe=True,
                    includes=("audio", "audio-mismatch-fixtures"),
                )

    def test_steamframe_rejects_default_kernel_and_no_xr(self) -> None:
        with self.assertRaisesRegex(frico_dev.DevToolError, "phoenix-7.2-15"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                kernel_profile="default",
                include_steamframe=True,
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                kernel_profile="phoenix-7.2-15",
                include_xr=False,
                include_steamframe=True,
            )
