# SPDX-License-Identifier: MIT
"""Regression tests for independent SHA-256 pin and manifest enforcement."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from frico_system.assembler import (
    AssemblyConfig,
    AssemblyError,
    LockfileSpec,
    PackageSpec,
    plan_assembly,
)
from frico_system.integrity import (
    IntegrityError,
    load_pinned_lockfile,
    verify_file_sha256,
    verify_overlay_manifest,
)
from tests.fixtures import build_arch_pkg


class TestIntegrityPins(unittest.TestCase):
    def test_verify_file_sha256_accepts_exact_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-int-") as td:
            f = Path(td) / "sample.bin"
            f.write_bytes(b"frico-verified-bytes")
            good = hashlib.sha256(b"frico-verified-bytes").hexdigest()
            actual, size = verify_file_sha256(f, good)
            self.assertEqual(actual, good)
            self.assertEqual(size, 20)

            bad = "0" * 64
            with self.assertRaises(IntegrityError):
                verify_file_sha256(f, bad)

    def test_verify_file_rejects_symlink_by_default(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-int-") as td:
            real = Path(td) / "real.bin"
            real.write_bytes(b"abc")
            link = Path(td) / "link.bin"
            link.symlink_to(real)
            sha = hashlib.sha256(b"abc").hexdigest()
            with self.assertRaises(IntegrityError):
                verify_file_sha256(link, sha)

    def test_pinned_lockfile_verification_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-int-") as td:
            root = Path(td)
            pkg_path, pkg_sha = build_arch_pkg(
                root / "demo-1.0-1-aarch64.pkg.tar.zst", pkgname="demo"
            )
            lock = root / "SHA256SUMS"
            lock_bytes = f"{pkg_sha}  {pkg_path.name}\n".encode()
            lock.write_bytes(lock_bytes)
            lock_sha = hashlib.sha256(lock_bytes).hexdigest()

            parsed = load_pinned_lockfile(lock, lock_sha)
            self.assertEqual(parsed[pkg_path.name], pkg_sha)

            # Tampering lockfile fails pin check before parsing
            lock.write_bytes(lock_bytes + b"# extra\n")
            with self.assertRaises(IntegrityError):
                load_pinned_lockfile(lock, lock_sha)

    def test_missing_pin_and_disagreeing_pins_rejected_in_plan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-int-") as td:
            root = Path(td)
            pkg_path, pkg_sha = build_arch_pkg(
                root / "demo-1.0-1-aarch64.pkg.tar.zst", pkgname="demo"
            )

            # Missing both inline pin and lockfile pin -> rejected
            cfg_no_pin = AssemblyConfig(packages=[PackageSpec(path=pkg_path)])
            with self.assertRaises(IntegrityError):
                plan_assembly(cfg_no_pin)

            # Lockfile pin disagrees with inline pin -> rejected
            lock = root / "packages.lock"
            lock_bytes = f"{'a' * 64}  {pkg_path.name}\n".encode()
            lock.write_bytes(lock_bytes)
            lock_sha = hashlib.sha256(lock_bytes).hexdigest()
            cfg_conflict = AssemblyConfig(
                lockfiles=[
                    LockfileSpec(path=lock, sha256=lock_sha, name="packages.lock")
                ],
                packages=[PackageSpec(path=pkg_path, sha256=pkg_sha)],
            )
            with self.assertRaises(IntegrityError):
                plan_assembly(cfg_conflict)

            # Valid lockfile-only pin resolves cleanly
            lock_good = root / "packages.good.lock"
            lock_good_bytes = f"{pkg_sha}  {pkg_path.name}\n".encode()
            lock_good.write_bytes(lock_good_bytes)
            lock_good_sha = hashlib.sha256(lock_good_bytes).hexdigest()
            cfg_ok = AssemblyConfig(
                lockfiles=[
                    LockfileSpec(path=lock_good, sha256=lock_good_sha, name="good")
                ],
                packages=[PackageSpec(path=pkg_path)],
            )
            plan = plan_assembly(cfg_ok)
            self.assertTrue(plan["all_inputs_ready"])
            self.assertEqual(plan["packages"][0]["pin_source"], "lockfile:good")

    def test_overlay_manifest_verification_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-int-") as td:
            ov = Path(td) / "overlay"
            (ov / "templates").mkdir(parents=True)
            tfile = ov / "templates" / "sample.conf.template"
            payload = b"# MIT template\n"
            tfile.write_bytes(payload)
            manifest = {
                "schema_version": 2,
                "skeleton_kind": "non_active_template_skeleton",
                "staged_files": [
                    {
                        "relative_path": "templates/sample.conf.template",
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                ],
            }
            mbytes = json.dumps(manifest).encode("utf-8")
            (ov / "manifest.json").write_bytes(mbytes)
            msha = hashlib.sha256(mbytes).hexdigest()

            res = verify_overlay_manifest(ov, expected_manifest_sha256=msha)
            self.assertEqual(res["verified_files"], ["templates/sample.conf.template"])

            # Tamper staged file -> fails verification
            tfile.write_bytes(b"# tampered\n")
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov, expected_manifest_sha256=msha)

            # Escape path in manifest -> rejected
            bad_manifest = {
                "staged_files": [
                    {
                        "relative_path": "../escape.txt",
                        "size_bytes": 1,
                        "sha256": "0" * 64,
                    }
                ]
            }
            (ov / "manifest.json").write_bytes(json.dumps(bad_manifest).encode("utf-8"))
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov)

    def test_verified_overlay_fails_closed_on_unlisted_bad_paths_empty_and_duplicates(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ov-") as td:
            root = Path(td)

            def make_clean_overlay(name: str) -> Path:
                ov = root / name
                (ov / "templates" / "pacman").mkdir(parents=True)
                p = ov / "templates" / "pacman" / "sample.template"
                payload = b"# MIT template\n"
                p.write_bytes(payload)
                m = {
                    "schema_version": 2,
                    "staged_files": [
                        {
                            "relative_path": "templates/pacman/sample.template",
                            "size_bytes": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        }
                    ],
                }
                (ov / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
                return ov

            # Clean overlay passes (allows own manifest.json and implied dirs)
            clean = make_clean_overlay("clean")
            res = verify_overlay_manifest(clean)
            self.assertEqual(
                res["verified_files"], ["templates/pacman/sample.template"]
            )
            self.assertEqual(res["implied_dirs"], ["templates", "templates/pacman"])

            # 1. Unlisted file under new subtree (exact reported repro: usr/bin/unlisted-file)
            ov_unlisted_sub = make_clean_overlay("unlisted-sub")
            (ov_unlisted_sub / "usr" / "bin").mkdir(parents=True)
            (ov_unlisted_sub / "usr" / "bin" / "unlisted-file").write_text(
                "sneaky\n", encoding="utf-8"
            )
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_unlisted_sub)

            # 2. Unlisted file inside an implied directory
            ov_unlisted_in = make_clean_overlay("unlisted-in")
            (ov_unlisted_in / "templates" / "extra.txt").write_text(
                "extra\n", encoding="utf-8"
            )
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_unlisted_in)

            # 3. Unlisted symlink inside verified overlay
            ov_sym = make_clean_overlay("unlisted-sym")
            (ov_sym / "templates" / "link").symlink_to("pacman/sample.template")
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_sym)

            # 4. Unlisted empty directory
            ov_dir = make_clean_overlay("unlisted-dir")
            (ov_dir / "empty-extra").mkdir()
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_dir)

            # 5. Empty staged_files list
            ov_empty = make_clean_overlay("empty-list")
            (ov_empty / "manifest.json").write_text(
                json.dumps({"staged_files": []}), encoding="utf-8"
            )
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_empty)

            # 6. Duplicate staged_files entry
            ov_dup = make_clean_overlay("dup")
            raw_m = json.loads((ov_dup / "manifest.json").read_text(encoding="utf-8"))
            raw_m["staged_files"].append(dict(raw_m["staged_files"][0]))
            (ov_dup / "manifest.json").write_text(json.dumps(raw_m), encoding="utf-8")
            with self.assertRaises(IntegrityError):
                verify_overlay_manifest(ov_dup)

            # 7. Bad paths including '.', './...', 'a//b', '/abs', 'manifest.json'
            for bad_rel in (
                ".",
                "./templates/pacman/sample.template",
                "templates//sample.template",
                "/etc/passwd",
                "templates/",
                "manifest.json",
            ):
                ov_bad = make_clean_overlay(f"bad-{abs(hash(bad_rel))}")
                bm = {
                    "staged_files": [
                        {"relative_path": bad_rel, "size_bytes": 1, "sha256": "a" * 64}
                    ]
                }
                (ov_bad / "manifest.json").write_text(json.dumps(bm), encoding="utf-8")
                with self.assertRaises(
                    IntegrityError, msg=f"Should reject bad path {bad_rel!r}"
                ):
                    verify_overlay_manifest(ov_bad)

    def test_plan_assembly_validates_all_input_types_and_missing_sources(self) -> None:
        from frico_system.assembler import DirectoryLayerSpec, InjectFileSpec

        with tempfile.TemporaryDirectory(prefix="frico-plan-") as td:
            root = Path(td)

            # Absence of any source raises AssemblyError
            with self.assertRaises(AssemblyError):
                plan_assembly(AssemblyConfig())

            # Exact reported repro: nonexistent base_dir + missing inject_file -> all_inputs_ready=False
            cfg_missing = AssemblyConfig(
                base_dir=DirectoryLayerSpec(
                    path=root / "does-not-exist", layer_kind="base_dir"
                ),
                inject_files=[
                    InjectFileSpec(
                        src=root / "missing.bin", dest="/usr/local/bin/missing"
                    )
                ],
            )
            plan = plan_assembly(cfg_missing)
            self.assertFalse(plan["all_inputs_ready"])
            self.assertFalse(plan["base_dir"]["present"])
            self.assertFalse(plan["base_dir"]["valid"])
            self.assertFalse(plan["inject_files"][0]["present"])
            self.assertFalse(plan["inject_files"][0]["valid"])
            self.assertEqual(
                plan["trust_and_license_scope"]["proprietary_exclusion_guarantee"],
                "none_for_operator_trusted_inputs",
            )

            # Injected file with mismatched SHA-256 pin -> all_inputs_ready=False
            real_f = root / "real.bin"
            real_f.write_bytes(b"actual-bytes")
            cfg_bad_hash = AssemblyConfig(
                inject_files=[
                    InjectFileSpec(
                        src=real_f, dest="/usr/local/bin/real", sha256="f" * 64
                    )
                ]
            )
            plan_bad_hash = plan_assembly(cfg_bad_hash)
            self.assertFalse(plan_bad_hash["all_inputs_ready"])
            self.assertFalse(plan_bad_hash["inject_files"][0]["pin_verified"])
            self.assertFalse(plan_bad_hash["inject_files"][0]["valid"])

            # Verified overlay with unlisted file -> plan marks all_inputs_ready=False
            ov = root / "ov-bad"
            (ov / "templates").mkdir(parents=True)
            t = ov / "templates" / "a.template"
            t.write_bytes(b"ok\n")
            (ov / "manifest.json").write_text(
                json.dumps(
                    {
                        "staged_files": [
                            {
                                "relative_path": "templates/a.template",
                                "size_bytes": 3,
                                "sha256": hashlib.sha256(b"ok\n").hexdigest(),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (ov / "unlisted.txt").write_text("bad\n", encoding="utf-8")
            cfg_ov_bad = AssemblyConfig(
                overlays=[
                    DirectoryLayerSpec(
                        path=ov, layer_kind="overlay", verify_manifest=True
                    )
                ]
            )
            plan_ov_bad = plan_assembly(cfg_ov_bad)
            self.assertFalse(plan_ov_bad["all_inputs_ready"])
            self.assertFalse(plan_ov_bad["overlays"][0]["valid"])
            self.assertFalse(plan_ov_bad["overlays"][0]["manifest_verified"])

            # Missing lockfile -> plan marks all_inputs_ready=False cleanly
            cfg_missing_lock = AssemblyConfig(
                lockfiles=[
                    LockfileSpec(
                        path=root / "missing.lock", sha256="a" * 64, name="missing.lock"
                    )
                ],
                packages=[
                    PackageSpec(path=root / "demo.pkg.tar.zst", lockfile="missing.lock")
                ],
            )
            plan_lock = plan_assembly(cfg_missing_lock)
            self.assertFalse(plan_lock["all_inputs_ready"])
            self.assertFalse(plan_lock["lockfiles"][0]["present"])
            self.assertFalse(plan_lock["packages"][0]["pin_verified"])


if __name__ == "__main__":
    unittest.main()
