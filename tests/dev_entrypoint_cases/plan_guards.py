# SPDX-License-Identifier: MIT
"""ManifestGuard developer entry-point cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from .fixtures import _sha256_bytes, _write_fake_repo, frico_dev


class ManifestGuardCases(unittest.TestCase):
    def test_steamframe_negative_guards_scope_conflict_license_arch_and_symlink(
        self,
    ) -> None:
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
            sf_path = (
                fake / "steamframe" / "manifests" / "steamframe_systemd_257_foss.json"
            )
            sf_orig = json.loads(sf_path.read_text(encoding="utf-8"))

            # 1. Refuses steam_client_included=True
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["scope_boundaries"]["steam_client_included"] = True
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "steam_client_included=false"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 2. Refuses conflicting SHA-256 across vm/ and steamframe/
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][0]["sha256"] = "0" * 64
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 3. Refuses conflicting size across vm/ and steamframe/
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][0]["size"] = 999
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting size"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 4. Refuses ambiguous or compound non-FOSS license
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["license"] = ["MIT OR UnknownProprietary"]
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "non-FOSS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 5. Refuses foreign arch (x86_64)
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["arch"] = "x86_64"
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "arch"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 6. Refuses disallowed package name (pico4-slamd)
            sf_bad = json.loads(json.dumps(sf_orig))
            sf_bad["packages"][1]["filename"] = "pico4-slamd-1.0-1-aarch64.pkg.tar.zst"
            sf_path.write_text(json.dumps(sf_bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "non-FOSS/proprietary artifact name"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # Restore valid steamframe manifest and test target catalog guards
            sf_path.write_text(json.dumps(sf_orig), encoding="utf-8")
            cat_path = fake / "target" / "src" / "frico_target" / "catalog.py"
            cat_orig = cat_path.read_text(encoding="utf-8")

            # 7. Refuses bad SHA256SUMS URL tail
            cat_path.write_text(
                cat_orig.replace("/SHA256SUMS", "/WRONGFILE"), encoding="utf-8"
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "/SHA256SUMS"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 8. Refuses symlinked target catalog
            outside_cat = Path(td) / "outside_catalog.py"
            outside_cat.write_text(cat_orig, encoding="utf-8")
            cat_path.unlink()
            os.symlink(outside_cat, cat_path)
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "symlinked target catalog"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # Restore valid target catalog and test xr monado diag guards
            cat_path.unlink()
            cat_path.write_text(cat_orig, encoding="utf-8")
            xr_path = fake / "xr" / "tools" / "real_monado_openxr_diag.py"
            xr_orig = xr_path.read_text(encoding="utf-8")

            # 9. Refuses disallowed host in xr VULKAN_ICD_LOADER_DELTA_PIN
            xr_path.write_text(
                xr_orig.replace("github.com", "untrusted.example"), encoding="utf-8"
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

            # 10. Refuses symlinked xr monado diag module
            outside_xr = Path(td) / "outside_xr.py"
            outside_xr.write_text(xr_orig, encoding="utf-8")
            xr_path.unlink()
            os.symlink(outside_xr, xr_path)
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "symlinked xr monado diagnostic"
            ):
                frico_dev.load_staging_plan(repo_root=fake, include_steamframe=True)

    def test_turnip_and_xr_service_negative_guards(self) -> None:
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
            # Valid baselines on fake repo
            t_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("turnip",)
            )
            self.assertEqual(len(t_plan), 10)
            self.assertNotIn(
                "vulkan-freedreno-fallback-test.pkg.tar.zst",
                [i.filename for i in t_plan],
            )

            s_plan = frico_dev.load_staging_plan(
                repo_root=fake, include_steamframe=True, includes=("xr-service",)
            )
            self.assertEqual(len(s_plan), 11)
            self.assertIn(
                "vulkan-swrast-test.pkg.tar.zst", [i.filename for i in s_plan]
            )

            b_plan = frico_dev.load_staging_plan(
                repo_root=fake,
                include_steamframe=True,
                includes=("xr-service", "turnip"),
            )
            self.assertEqual(len(b_plan), 13)

            # Turnip manifest negative guards
            turnip_path = (
                fake / "graphics" / "manifests" / "steamframe_arm64_turnip.json"
            )
            turnip_orig = json.loads(turnip_path.read_text(encoding="utf-8"))

            # 1. Refuses kgsl_used=True
            bad = json.loads(json.dumps(turnip_orig))
            bad["scope_boundaries"]["kgsl_used"] = True
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "kgsl_used=false"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 2. Refuses proprietary_or_eula_artifacts=True
            bad = json.loads(json.dumps(turnip_orig))
            bad["scope_boundaries"]["proprietary_or_eula_artifacts"] = True
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "proprietary_or_eula_artifacts=false"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 3. Refuses package without packages.lock match or approved overpressure-libdisplay-info pin
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["overpressure_lock_match"] = False
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "packages.lock"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 4. Refuses unreviewed custom pkginfo_license on another package
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][1]["pkginfo_license"] = ["custom"]
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 5. Refuses forbidden pkginfo_license token
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["pkginfo_license"] = ["Proprietary"]
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "non-FOSS pkginfo_license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 6. Refuses conflicting SHA256SUMS pin with target catalog
            bad = json.loads(json.dumps(turnip_orig))
            bad["primary_sources"]["overpressure_release_2026_12_6_sha256sums"][
                "sha256"
            ] = "b" * 64
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "Conflicting SHA256SUMS"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 7. Refuses SHA-256 conflict on shared vulkan-icd-loader
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][2]["sha256"] = "c" * 64
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 8. Refuses foreign arch
            bad = json.loads(json.dumps(turnip_orig))
            bad["packages"][0]["arch"] = "x86_64"
            turnip_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )

            # 9. Refuses symlinked Turnip manifest
            outside_turnip = Path(td) / "outside_turnip.json"
            outside_turnip.write_text(json.dumps(turnip_orig), encoding="utf-8")
            turnip_path.unlink()
            os.symlink(outside_turnip, turnip_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("turnip",)
                )
            turnip_path.unlink()
            turnip_path.write_text(json.dumps(turnip_orig), encoding="utf-8")

            # xr-service negative guards
            lava_path = (
                fake / "graphics" / "manifests" / "holo_core_arm64_lavapipe.json"
            )
            lava_orig = json.loads(lava_path.read_text(encoding="utf-8"))
            svc_path = fake / "xr" / "tools" / "real_monado_service_diag.py"
            svc_orig = svc_path.read_text(encoding="utf-8")

            # 10. Refuses unreviewed custom license on a new Lavapipe package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["license"] = ["custom"]
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "unrecognized/non-FOSS license"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )

            # 11. Refuses disallowed host in resolved package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["url"] = (
                "https://untrusted.example/vulkan-swrast-test.pkg.tar.zst"
            )
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )

            # 12. Refuses foreign arch in resolved package
            bad_lava = json.loads(json.dumps(lava_orig))
            bad_lava["packages"][0]["arch"] = "x86_64"
            lava_path.write_text(json.dumps(bad_lava), encoding="utf-8")
            with self.assertRaisesRegex(frico_dev.DevToolError, r"\.arch"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )

            # 13. Refuses symlinked holo_core_arm64_lavapipe.json
            outside_lava = Path(td) / "outside_lava.json"
            outside_lava.write_text(json.dumps(lava_orig), encoding="utf-8")
            lava_path.unlink()
            os.symlink(outside_lava, lava_path)
            with self.assertRaisesRegex(frico_dev.DevToolError, "symlinked manifest"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )
            lava_path.unlink()
            lava_path.write_text(json.dumps(lava_orig), encoding="utf-8")

            # 14. Refuses SHA-256 conflict on shared vulkan-icd-loader
            svc_path.write_text(
                svc_orig.replace(_sha256_bytes(b"VULKAN-LOADER-0123"), "d" * 64),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(frico_dev.DevToolError, "Conflicting SHA-256"):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )

            # 15. Refuses symlinked real_monado_service_diag.py
            outside_svc = Path(td) / "outside_svc.py"
            outside_svc.write_text(svc_orig, encoding="utf-8")
            svc_path.unlink()
            os.symlink(outside_svc, svc_path)
            with self.assertRaisesRegex(
                frico_dev.DevToolError, "symlinked xr service diagnostic"
            ):
                frico_dev.load_staging_plan(
                    repo_root=fake, include_steamframe=True, includes=("xr-service",)
                )
