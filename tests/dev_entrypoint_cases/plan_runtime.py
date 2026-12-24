# SPDX-License-Identifier: MIT
"""RuntimeManifest developer entry-point cases."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from .fixtures import REPO_ROOT, _sha256_bytes, _write_fake_repo, frico_dev


class RuntimeManifestCases(unittest.TestCase):
    def test_shipped_manifest_network_delta_and_combined_plans(self) -> None:
        # 1. Standalone --network-delta: 19 network_packages + packages.lock = 20 files, zero overlap with shared 92
        delta_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_network_delta=True,
        )
        delta_names = [i.filename for i in delta_plan]
        self.assertEqual(len(delta_plan), 20)
        self.assertEqual(len(delta_names), len(set(delta_names)))
        self.assertIn("networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst", delta_names)
        self.assertIn(
            "steamos-customizations-deckard-20260823.1-2-any.pkg.tar.zst", delta_names
        )
        self.assertIn("packages.lock", delta_names)
        self.assertNotIn("phoenix-7.2-15-Image.gz", delta_names)
        lock_item = next(i for i in delta_plan if i.filename == "packages.lock")
        self.assertTrue(lock_item.url.startswith("https://github.com/"))
        self.assertEqual(lock_item.expected_size, 74236)

        shared_92 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio"),
        )
        shared_names = {i.filename for i in shared_92}
        self.assertEqual(len(shared_92), 92)
        self.assertEqual(set(delta_names) & shared_names, set())

        # 2. Combined --steamframe --include network: 39 + 19 + 6 reused sibling files + packages.lock = 65
        sf_net = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("network",),
        )
        sf_net_names = [i.filename for i in sf_net]
        self.assertEqual(len(sf_net), 65)
        self.assertEqual(len(sf_net_names), len(set(sf_net_names)))
        for reused_expected in (
            "brotli-1.1.0-3-aarch64.pkg.tar.zst",
            "zlib-1:1.3.1-2-aarch64.pkg.tar.zst",
            "zstd-1.5.7-2-aarch64.pkg.tar.zst",
            "libffi-3.5.2-1-aarch64.pkg.tar.zst",
            "config",
            "sm8250-pico4-phoenix.dtb",
            "packages.lock",
        ):
            self.assertIn(reused_expected, sf_net_names)

        # 3. Full combined plan deduplicates all 6 reused sibling files -> 92 + 20 = 112 unique files
        all_net = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network"),
        )
        self.assertEqual(len(all_net), 112)
        self.assertEqual(len({i.filename for i in all_net}), 112)
        known_total = sum(
            i.expected_size for i in all_net if i.expected_size is not None
        )
        self.assertLessEqual(known_total, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 4. Mode refusals
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("network",))
        with self.assertRaisesRegex(frico_dev.DevToolError, "--network-delta"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_network_delta=True, include_steamframe=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--network-delta"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_network_delta=True, include_native=True
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_network_delta=True, include_xr=False
            )

    def test_network_manifest_negative_guards(self) -> None:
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
            # Baselines pass on fake repo
            self.assertEqual(
                len(
                    frico_dev.load_staging_plan(
                        repo_root=fake, include_network_delta=True
                    )
                ),
                3,
            )
            self.assertEqual(
                len(
                    frico_dev.load_staging_plan(
                        repo_root=fake, include_steamframe=True, includes=("network",)
                    )
                ),
                15,
            )

            net_path = fake / "system" / "network" / "network_pins.json"
            net_orig = json.loads(net_path.read_text(encoding="utf-8"))

            # 1. Refuses networkmanager_daemon_launched=True
            bad = json.loads(json.dumps(net_orig))
            bad["scope_boundaries"]["networkmanager_daemon_launched"] = True
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "networkmanager_daemon_launched=false"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 2. Refuses missing license_note on krb5 custom license
            bad = json.loads(json.dumps(net_orig))
            bad["network_packages"][1].pop("license_note", None)
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "missing license_note"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 3. Refuses unreviewed custom license on another package
            bad = json.loads(json.dumps(net_orig))
            bad["network_packages"][0]["licenses"] = ["custom"]
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 4. Refuses tampered reused_sources path escape
            bad = json.loads(json.dumps(net_orig))
            bad["reused_sources"]["native_kernel_pins"]["path"] = "../outside.py"
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, r"reused_sources\.native_kernel_pins\.path"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("network",)
                )

            # 5. Refuses duplicate filename between network_packages and reused_sources
            bad = json.loads(json.dumps(net_orig))
            bad["reused_sources"]["target_catalog"]["packages"].append(
                "networkmanager-test.pkg.tar.zst"
            )
            net_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Duplicate pin"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

            # 6. Refuses symlinked network_pins.json
            outside_net = Path(td) / "outside_net.json"
            outside_net.write_text(json.dumps(net_orig), encoding="utf-8")
            net_path.unlink()
            os.symlink(outside_net, net_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(repo_root=fake, include_network_delta=True)

    def test_shipped_manifest_pico4_runtime_matches_canonical_profile_and_excludes_lavapipe(
        self,
    ) -> None:
        # Query canonical frico_system_base profile-inputs read-only for exact comparison
        sb_env = os.environ.copy()
        sb_env["PYTHONPATH"] = str((REPO_ROOT / "system" / "base" / "src").resolve())
        sb_env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "profile-inputs",
                "--profile",
                "pico4-runtime",
                "--format",
                "json",
            ],
            cwd=str(REPO_ROOT),
            env=sb_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        canonical = json.loads(res.stdout)
        self.assertEqual(canonical["package_count"], 110)
        self.assertEqual(canonical["delta_package_count"], 25)
        self.assertEqual(canonical["total_compressed_bytes"], 226_551_978)
        self.assertTrue(canonical["lavapipe_excluded"])

        # 1. --steamframe --include pico4-runtime: 127 unique files, zero Lavapipe/emulation software
        sf_rt = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("pico4-runtime",),
        )
        sf_rt_by_name = {i.filename: i for i in sf_rt}
        self.assertEqual(len(sf_rt), 127)
        self.assertEqual(len(sf_rt_by_name), 127)
        for pkg in canonical["all_packages"]:
            fn = pkg["filename"]
            self.assertIn(fn, sf_rt_by_name)
            self.assertEqual(sf_rt_by_name[fn].sha256, pkg["sha256"])
            self.assertEqual(sf_rt_by_name[fn].expected_size, pkg["size_bytes"])
        for forbidden_emu in (
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
            "vulkan-freedreno-1:25.2.7-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(forbidden_emu, sf_rt_by_name)

        # 2. --steamframe --native --include pico4-runtime: 130 unique files in one selection, zero Lavapipe
        sf_nat_rt = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=("pico4-runtime",),
        )
        sf_nat_rt_names = {i.filename for i in sf_nat_rt}
        self.assertEqual(len(sf_nat_rt), 130)
        self.assertEqual(len(sf_nat_rt_names), 130)
        for required_native in (
            "sm8250-pico4-phoenix.dtb",
            "config",
            "version",
            "SHA256SUMS",
            "busybox-1.36.1-2.2-aarch64.pkg.tar.zst",
        ):
            self.assertIn(required_native, sf_nat_rt_names)
        self.assertNotIn(
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", sf_nat_rt_names
        )
        known_130 = sum(
            i.expected_size for i in sf_nat_rt if i.expected_size is not None
        )
        self.assertLessEqual(known_130, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 3. Standalone --pico4-runtime-delta matches canonical 25 delta_packages byte-for-byte with 0 overlap vs 112
        delta_plan = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_pico4_runtime_delta=True,
        )
        delta_by_name = {i.filename: i for i in delta_plan}
        self.assertEqual(len(delta_plan), 25)
        for req_delta_fn in (
            "alsa-utils-1.2.14-1-aarch64.pkg.tar.zst",
            "grep-3.12-2.2-aarch64.pkg.tar.zst",
            "iproute2-6.17.0-1-aarch64.pkg.tar.zst",
            "libbpf-1.5.1-1-aarch64.pkg.tar.zst",
            "libelf-0.194-1-aarch64.pkg.tar.zst",
            "libmnl-1.0.5-2-aarch64.pkg.tar.zst",
            "sed-4.9-3-aarch64.pkg.tar.zst",
            "v4l-utils-1.33.0-1-aarch64.pkg.tar.zst",
        ):
            self.assertIn(req_delta_fn, delta_by_name)
        self.assertEqual(
            {
                p["filename"]: (p["sha256"], p["size_bytes"])
                for p in canonical["delta_packages"]
            },
            {fn: (it.sha256, it.expected_size) for fn, it in delta_by_name.items()},
        )
        all_112 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network"),
        )
        self.assertEqual(set(delta_by_name) & {i.filename for i in all_112}, set())

        # 4. Full combined with xr-service + turnip + audio + network + pico4-runtime = 137 unique files <= cap
        all_137 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_native=True,
            include_steamframe=True,
            includes=("xr-service", "turnip", "audio", "network", "pico4-runtime"),
        )
        self.assertEqual(len(all_137), 137)
        self.assertEqual(len({i.filename for i in all_137}), 137)
        known_137 = sum(i.expected_size for i in all_137 if i.expected_size is not None)
        self.assertLessEqual(known_137, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 5. Mode refusals
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, includes=("pico4-runtime",)
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--pico4-runtime-delta"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                include_pico4_runtime_delta=True,
                include_steamframe=True,
            )
        with self.assertRaisesRegex(
            frico_dev.DevToolError,
            "Do not combine --network-delta and --pico4-runtime-delta",
        ):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT,
                include_network_delta=True,
                include_pico4_runtime_delta=True,
            )
        with self.assertRaisesRegex(frico_dev.DevToolError, "--no-xr"):
            frico_dev.load_staging_plan(
                repo_root=REPO_ROOT, include_pico4_runtime_delta=True, include_xr=False
            )

    def test_pico4_runtime_negative_guards(self) -> None:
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
            # Baselines pass on fake repo
            self.assertEqual(
                len(
                    frico_dev.load_staging_plan(
                        repo_root=fake, include_pico4_runtime_delta=True
                    )
                ),
                1,
            )
            self.assertEqual(
                len(
                    frico_dev.load_staging_plan(
                        repo_root=fake,
                        include_steamframe=True,
                        include_native=True,
                        includes=("pico4-runtime",),
                    )
                ),
                13,
            )

            delta_path = (
                fake / "system" / "base" / "manifests" / "pico4_runtime_delta.json"
            )
            delta_orig = json.loads(delta_path.read_text(encoding="utf-8"))

            # 1. Refuses lavapipe_included=True
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["lavapipe_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "lavapipe_included=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 2. Refuses emulation-only vulkan-swrast smuggled into pico4-runtime
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["filename"] = (
                "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst"
            )
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "emulation-only"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 3. Refuses generic/arbitrary LicenseRef-* token
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["licenses"] = ["LicenseRef-Arbitrary"]
            bad["packages"][0]["verified_spdx_license"] = "LicenseRef-Arbitrary"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 4. Refuses unreviewed custom pkginfo_licenses
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["pkginfo_licenses"] = ["custom"]
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 5. Refuses modified verified_spdx_license on reviewed pkginfo mapping (sqlite -> LicenseRef-Sqlite)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["name"] = "sqlite"
            bad["packages"][0]["pkginfo_licenses"] = ["LicenseRef-Sqlite"]
            bad["packages"][0]["verified_spdx_license"] = "MIT"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 5b. Refuses legacy LGPL2.1 / GPL3 on unreviewed package (no broad allowlist widening)
            for legacy_token in ("LGPL2.1", "GPL3"):
                bad = json.loads(json.dumps(delta_orig))
                bad["packages"][0]["pkginfo_licenses"] = [legacy_token]
                delta_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaisesRegex(
                    frico_dev.DevToolError, "unrecognized/non-FOSS license"
                ):
                    frico_dev.load_staging_plan(
                        repo_root=fake, include_pico4_runtime_delta=True
                    )

            # 5c. Refuses narrowed v4l-utils verified_spdx_license omitting GPL-2.0-or-later
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["name"] = "v4l-utils"
            bad["packages"][0]["pkginfo_licenses"] = ["LGPL"]
            bad["packages"][0]["verified_spdx_license"] = "LGPL-2.1-or-later"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 6. Refuses disallowed host
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["url"] = (
                "https://untrusted.example/python-test.pkg.tar.zst"
            )
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 7. Refuses foreign arch x86_64
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["arch"] = "x86_64"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            # 8. Refuses symlinked pico4_runtime_delta.json
            outside = Path(td) / "outside_rt.json"
            outside.write_text(json.dumps(delta_orig), encoding="utf-8")
            delta_path.unlink()
            os.symlink(outside, delta_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )
            delta_path.unlink()
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 9. Refuses unknown reused_manifests path escape from profile-inputs CLI
            cli_path = fake / "system" / "base" / "src" / "frico_system_base" / "cli.py"
            cli_orig = cli_path.read_text(encoding="utf-8")
            cli_path.write_text(
                cli_orig.replace(
                    "system/network/network_pins.json", "../outside/evil.json"
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unsupported reused manifest"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("pico4-runtime",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 10. Refuses SHA-256 conflict on shared systemd package
            cli_path.write_text(
                cli_orig.replace(_sha256_bytes(b"SYSTEMD-BYTES-0123"), "e" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("pico4-runtime",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 11. Refuses missing or empty pkginfo_licenses and empty licenses metadata
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0].pop("pkginfo_licenses", None)
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"pkginfo_licenses"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["pkginfo_licenses"] = []
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, r"pkginfo_licenses must not be empty"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["licenses"] = []
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, r"\.licenses must not be empty"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 12. Refuses delta pin/license mismatch or unverified delta filename from profile-inputs CLI
            cli_path.write_text(
                cli_orig.replace('"sha256": pkg["sha256"],', '"sha256": "a" * 64,'),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "pico4-runtime delta pin mismatch"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            cli_path.write_text(
                cli_orig.replace(
                    '"filename": pkg["filename"],',
                    '"filename": "rogue-delta.pkg.tar.zst",',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "is missing from"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )

            cli_path.write_text(
                cli_orig.replace(
                    '"licenses": list(pkg["licenses"]),', '"licenses": ["MIT"],'
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "pico4-runtime delta license mismatch"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_pico4_runtime_delta=True
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

    def test_shipped_manifest_gamescope_matches_layer_inputs_implies_pico4_runtime_and_excludes_lavapipe(
        self,
    ) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str((REPO_ROOT / "system" / "gamescope" / "src").resolve())
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_gamescope",
                "layer-inputs",
                "--format",
                "json",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        canonical = json.loads(res.stdout)
        self.assertEqual(canonical["layer_name"], "gamescope-xwayland")
        self.assertEqual(canonical["compatible_base_profile"], "pico4-runtime")
        self.assertEqual(canonical["package_count"], 53)
        self.assertEqual(canonical["delta_package_count"], 48)
        self.assertEqual(canonical["reused_package_count"], 5)
        self.assertEqual(canonical["delta_compressed_bytes"], 20_236_957)
        self.assertTrue(canonical["lavapipe_excluded"])
        self.assertTrue(canonical["proprietary_excluded"])
        self.assertTrue(canonical["steamvr_excluded"])

        # 1. --steamframe --include gamescope implies pico4-runtime (127 + 48 = 175 unique files), zero Lavapipe
        sf_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("gamescope",),
        )
        sf_rt_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            includes=("pico4-runtime", "gamescope"),
        )
        self.assertEqual(
            [(i.filename, i.sha256) for i in sf_gs],
            [(i.filename, i.sha256) for i in sf_rt_gs],
        )
        sf_gs_by_name = {i.filename: i for i in sf_gs}
        self.assertEqual(len(sf_gs), 175)
        self.assertEqual(len(sf_gs_by_name), 175)
        self.assertIn("lm_sensors-1:3.6.2-1.2-aarch64.pkg.tar.zst", sf_gs_by_name)
        for pkg in canonical["all_packages"]:
            fn = pkg["filename"]
            self.assertIn(fn, sf_gs_by_name)
            self.assertEqual(sf_gs_by_name[fn].sha256, pkg["sha256"])
            self.assertEqual(sf_gs_by_name[fn].expected_size, pkg["size_bytes"])
        for forbidden_emu in (
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst",
            "llvm-libs-21.1.5-1-aarch64.pkg.tar.zst",
        ):
            self.assertNotIn(forbidden_emu, sf_gs_by_name)

        # 2. --steamframe --native --include gamescope: 178 unique files, zero Lavapipe, <= cap
        sf_nat_gs = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=("gamescope",),
        )
        sf_nat_gs_names = {i.filename for i in sf_nat_gs}
        self.assertEqual(len(sf_nat_gs), 178)
        self.assertEqual(len(sf_nat_gs_names), 178)
        self.assertNotIn(
            "vulkan-swrast-1:25.2.7-1-aarch64.pkg.tar.zst", sf_nat_gs_names
        )
        known_178 = sum(
            i.expected_size for i in sf_nat_gs if i.expected_size is not None
        )
        self.assertLessEqual(known_178, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 3. Full combined all-includes (137 + 48 = 185 unique files), <= cap
        all_185 = frico_dev.load_staging_plan(
            repo_root=REPO_ROOT,
            include_steamframe=True,
            include_native=True,
            includes=(
                "xr-service",
                "turnip",
                "audio",
                "network",
                "pico4-runtime",
                "gamescope",
            ),
        )
        self.assertEqual(len(all_185), 185)
        self.assertEqual(len({i.filename for i in all_185}), 185)
        known_185 = sum(i.expected_size for i in all_185 if i.expected_size is not None)
        self.assertLessEqual(known_185, frico_dev.MAX_TOTAL_FETCH_BYTES)

        # 4. Mode refusal without --steamframe
        with self.assertRaisesRegex(frico_dev.DevToolError, "requires --steamframe"):
            frico_dev.load_staging_plan(repo_root=REPO_ROOT, includes=("gamescope",))

    def test_gamescope_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "repo"
            _write_fake_repo(
                fake,
                base_url="https://github.com/example",
                kernel_bytes=b"K" * 16,
                pkg_bytes=b"P" * 16,
                xr_bytes=b"X" * 16,
                sys_bytes=b"S" * 16,
            )
            delta_path = (
                fake
                / "system"
                / "gamescope"
                / "manifests"
                / "pico4_gamescope_delta.json"
            )
            delta_orig = json.loads(delta_path.read_text(encoding="utf-8"))
            cli_path = (
                fake
                / "system"
                / "gamescope"
                / "src"
                / "frico_system_gamescope"
                / "cli.py"
            )
            cli_orig = cli_path.read_text(encoding="utf-8")

            # Sanity: valid fake repo succeeds and implies pico4-runtime
            ok_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("gamescope",)
            )
            ok_names = {i.filename for i in ok_plan}
            self.assertIn("python-test.pkg.tar.zst", ok_names)
            self.assertIn("overpressure-gamescope-test.pkg.tar.zst", ok_names)
            self.assertIn("svt-av1-test.pkg.tar.zst", ok_names)
            self.assertIn("libavif-test.pkg.tar.zst", ok_names)

            # 1. Refuses lavapipe_included=true in scope_boundaries
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["lavapipe_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "lavapipe_included=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 2. Refuses steamvr_or_steam_client_included=true
            bad = json.loads(json.dumps(delta_orig))
            bad["scope_boundaries"]["steamvr_or_steam_client_included"] = True
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "steamvr_or_steam_client_included=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 3. Refuses smuggled emulation-only package name (vulkan-swrast)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["filename"] = "vulkan-swrast-smuggled.pkg.tar.zst"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "emulation-only artifact"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 4. Refuses unapproved overpressure_lock_match=False on non-overpressure-gamescope package
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["overpressure_lock_match"] = False
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "overpressure_lock_match=true"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 5. Refuses arbitrary LicenseRef-* wildcard
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["pkginfo_licenses"] = ["LicenseRef-Unreviewed"]
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 6. Refuses modified verified_spdx_license on reviewed pkginfo mapping (libavif)
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["verified_spdx_license"] = "MIT"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unreviewed/modified verified_spdx_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 7. Refuses standalone AOM-Patent-1.0 on an unrelated package
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][2]["pkginfo_licenses"] = ["BSD-2-Clause"]
            bad["packages"][2]["verified_spdx_license"] = "AOM-Patent-1.0"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 8. Refuses disallowed host
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["url"] = (
                "https://evil.example.invalid/overpressure-gamescope-test.pkg.tar.zst"
            )
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "outside the pinned public FOSS allowlist"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 9. Refuses foreign arch x86_64
            bad = json.loads(json.dumps(delta_orig))
            bad["packages"][0]["arch"] = "x86_64"
            delta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )

            # 10. Refuses symlinked pico4_gamescope_delta.json
            outside = Path(td) / "outside_gs.json"
            outside.write_text(json.dumps(delta_orig), encoding="utf-8")
            delta_path.unlink()
            os.symlink(outside, delta_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )
            delta_path.unlink()
            delta_path.write_text(json.dumps(delta_orig), encoding="utf-8")

            # 11. Refuses unknown reused_manifests escape from layer-inputs CLI
            cli_path.write_text(
                cli_orig.replace(
                    "steamframe/manifests/steamframe_systemd_257_foss.json",
                    "../outside/evil.json",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Unexpected gamescope reused manifest"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

            # 12. Refuses SHA-256 conflict on reused base package
            cli_path.write_text(
                cli_orig.replace(_sha256_bytes(b"SYSTEMD-BYTES-0123"), "f" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("gamescope",)
                )
            cli_path.write_text(cli_orig, encoding="utf-8")

    def test_fetch_cli_rejects_arbitrary_manifest_flag(self) -> None:
        parser = frico_dev.build_parser()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(
                ["fetch-inputs", "--dest", "/tmp/x", "--manifest", "/tmp/evil.json"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--manifest", err.getvalue())

    def test_refuses_proprietary_license_and_disallowed_host(self) -> None:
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
            mpath = fake / "vm" / "manifests" / "holo_core_aarch64_preview.json"
            data = json.loads(mpath.read_text(encoding="utf-8"))
            data["packages"][0]["license"] = ["Proprietary EULA"]
            mpath.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake)

            data["packages"][0]["license"] = ["0BSD"]
            data["packages"][0]["url"] = (
                "https://untrusted.example/filesystem-test.pkg.tar.zst"
            )
            mpath.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake)
