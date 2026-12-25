# SPDX-License-Identifier: MIT
"""End-to-end rootless ext4 assembly and read-only e2fsck/debugfs verification tests."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from frico_system.assembler import (
    AssemblyConfig,
    AssemblyError,
    DirectoryLayerSpec,
    InjectFileSpec,
    PackageSpec,
    SymlinkSpec,
    assemble_ext4,
)
from frico_system.cli import main as cli_main
from frico_system.ext4 import discover_e2fs_tools, verify_ext4_image
from tests.fixtures import build_arch_pkg, make_minimal_elf64


class TestExt4Assembly(unittest.TestCase):
    def test_full_rootless_ext4_assembly_verify_determinism_and_no_overwrite(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ext4-") as td:
            root = Path(td)
            long_target = "../" + "segment/" * 10 + "target.bin"
            elf_bytes = make_minimal_elf64(
                e_machine=183, extra=b"FRICO-AARCH64-PAYLOAD"
            )

            pkg_fs, sha_fs = build_arch_pkg(
                root / "filesystem-1-any.pkg.tar.zst",
                pkgname="filesystem",
                arch="any",
                licenses=["0BSD"],
                entries=[
                    {"name": "bin", "kind": "symlink", "target": "usr/bin"},
                    {"name": "sbin", "kind": "symlink", "target": "usr/bin"},
                    {"name": "lib", "kind": "symlink", "target": "usr/lib"},
                    {"name": "lib64", "kind": "symlink", "target": "usr/lib"},
                    {"name": "usr/sbin", "kind": "symlink", "target": "bin"},
                    {"name": "usr/lib64", "kind": "symlink", "target": "lib"},
                    {"name": "var/run", "kind": "symlink", "target": "../run"},
                    {"name": "var/lock", "kind": "symlink", "target": "../run/lock"},
                    {"name": "tmp", "kind": "dir", "mode": 0o1777},
                    {
                        "name": "srv/ftp",
                        "kind": "dir",
                        "mode": 0o555,
                        "uid": 0,
                        "gid": 11,
                    },
                    {
                        "name": "etc/shadow",
                        "kind": "file",
                        "data": b"root:*:0:0:::\n",
                        "mode": 0o600,
                    },
                    {
                        "name": "etc/secret",
                        "kind": "file",
                        "data": b"readonly-root\n",
                        "mode": 0o400,
                    },
                ],
            )
            pkg_pico, sha_pico = build_arch_pkg(
                root / "pico4-test-1-aarch64.pkg.tar.zst",
                pkgname="pico4-test",
                arch="aarch64",
                licenses=["Unlicense"],
                entries=[
                    {
                        "name": "usr/bin/pico4-tool",
                        "kind": "file",
                        "data": elf_bytes,
                        "mode": 0o755,
                    },
                    {
                        "name": "bin/pico4-alias",
                        "kind": "hardlink",
                        "target": "usr/bin/pico4-tool",
                        "mode": 0o644,
                    },
                    {
                        "name": "usr/share/pico4/long-link",
                        "kind": "symlink",
                        "target": long_target,
                    },
                    {
                        "name": "usr/share/pico4/with spaces.txt",
                        "kind": "file",
                        "data": b"pico4-ok\n",
                        "mode": 0o644,
                    },
                    {
                        "name": "usr/share/pico4/empty.dat",
                        "kind": "file",
                        "data": b"",
                        "mode": 0o644,
                    },
                ],
            )

            # Prepared local base tree + Frico verified overlay + injected binary
            base_dir = root / "local-base"
            (base_dir / "etc").mkdir(parents=True)
            (base_dir / "etc" / "hostname").write_bytes(b"pico4-base\n")
            (base_dir / "lib" / "custom").mkdir(parents=True)
            (base_dir / "lib" / "custom" / "data.txt").write_bytes(b"from-local-base\n")

            ov_dir = root / "frico-overlay"
            (ov_dir / "templates").mkdir(parents=True)
            ov_payload = b"# Frico MIT template\n"
            (ov_dir / "templates" / "pico4.conf.template").write_bytes(ov_payload)
            ov_manifest = {
                "schema_version": 2,
                "staged_files": [
                    {
                        "relative_path": "templates/pico4.conf.template",
                        "size_bytes": len(ov_payload),
                        "sha256": hashlib.sha256(ov_payload).hexdigest(),
                    }
                ],
            }
            (ov_dir / "manifest.json").write_text(
                json.dumps(ov_manifest), encoding="utf-8"
            )

            inject_bin = root / "frico-xr-probe-aarch64"
            inject_bytes = make_minimal_elf64(e_machine=183, extra=b"XR-PROBE-BIN")
            inject_bin.write_bytes(inject_bytes)
            inject_sha = hashlib.sha256(inject_bytes).hexdigest()

            cfg = AssemblyConfig(
                name="unit-pico4-augmented",
                completeness="augmented_local_base",
                volume_label="frico-unit-ext4",
                require_aarch64_elf=True,
                base_dir=DirectoryLayerSpec(path=base_dir, layer_kind="base_dir"),
                packages=[
                    PackageSpec(path=pkg_fs, sha256=sha_fs),
                    PackageSpec(path=pkg_pico, sha256=sha_pico),
                ],
                overlays=[
                    DirectoryLayerSpec(
                        path=ov_dir,
                        layer_kind="overlay",
                        target_prefix="usr/share/frico/overlay",
                        verify_manifest=True,
                    )
                ],
                inject_files=[
                    InjectFileSpec(
                        src=inject_bin,
                        dest="/usr/local/bin/frico-xr-probe",
                        mode=0o755,
                        sha256=inject_sha,
                    )
                ],
                symlinks=[
                    SymlinkSpec(
                        path="/usr/bin/frico-probe-link",
                        target="/usr/local/bin/frico-xr-probe",
                    )
                ],
            )

            out1 = root / "out1.ext4"
            man1 = assemble_ext4(
                cfg, out1, work_dir=root / "work1", verify=True, check_all_bytes=True
            )

            # Check private file mode 0600 on output ext4 and manifest
            self.assertEqual(stat.S_IMODE(out1.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(Path(man1["manifest_path"]).stat().st_mode), 0o600
            )
            self.assertTrue(man1["verification"]["verified"])
            self.assertTrue(man1["verification"]["e2fsck_clean"])
            self.assertTrue(man1["verification"]["usr_merge_verified"])
            self.assertTrue(man1["verification"]["image_sha256_verified"])
            self.assertEqual(man1["verification"]["checked_hardlinks"], 1)
            self.assertEqual(man1["elf_summary"]["counts_by_arch"], {"aarch64": 2})

            # Confirm base dir lib/custom/data.txt was usr-merged to /usr/lib/custom/data.txt owned by 0:0
            entries_by_path = {e["path"]: e for e in man1["entries"]}
            self.assertIn("/usr/lib/custom/data.txt", entries_by_path)
            self.assertEqual(entries_by_path["/usr/lib/custom/data.txt"]["uid"], 0)
            self.assertEqual(entries_by_path["/usr/lib/custom/data.txt"]["gid"], 0)
            self.assertIn(
                "/usr/share/frico/overlay/templates/pico4.conf.template",
                entries_by_path,
            )
            self.assertIn("/usr/local/bin/frico-xr-probe", entries_by_path)
            self.assertIn("/usr/share/frico/assembly-info.json", entries_by_path)

            # Determinism: second assembly produces byte-identical ext4 image!
            out2 = root / "out2.ext4"
            man2 = assemble_ext4(
                cfg, out2, work_dir=root / "work2", verify=True, check_all_bytes=True
            )
            self.assertEqual(man1["image"]["tree_sha256"], man2["image"]["tree_sha256"])
            self.assertEqual(
                man1["image"]["image_sha256"], man2["image"]["image_sha256"]
            )

            # No-overwrite guard: existing output file must be refused
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, out1, work_dir=root / "work3")

            # No-overwrite guard: dangling symlink at output path must be refused
            dangling = root / "dangling.ext4"
            dangling.symlink_to(root / "nonexistent-target")
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, dangling, work_dir=root / "work4")

            # No-overwrite guard: /dev/null refused
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, Path("/dev/null"), work_dir=root / "work5")

            # Tamper detection: corrupting file bytes inside ext4 image makes verify FAIL
            raw_bytes = bytearray(out2.read_bytes())
            idx = raw_bytes.find(b"FRICO-AARCH64-PAYLOAD")
            self.assertGreater(idx, 0)
            raw_bytes[idx] ^= 0xFF
            tampered = root / "tampered.ext4"
            tampered.write_bytes(bytes(raw_bytes))
            ver_bad = verify_ext4_image(tampered, manifest=man2, check_all_bytes=True)
            self.assertFalse(ver_bad["verified"])
            self.assertTrue(
                any(
                    "content mismatch" in e or "SHA-256 mismatch" in e
                    for e in ver_bad["errors"]
                )
            )

    def test_fallback_dir_debugfs_backend(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-fb-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "mini-1-aarch64.pkg.tar.zst",
                pkgname="mini",
                entries=[
                    {"name": "tmp", "kind": "dir", "mode": 0o1777},
                    {
                        "name": "etc/secret",
                        "kind": "file",
                        "data": b"top-secret\n",
                        "mode": 0o400,
                    },
                    {
                        "name": "usr/bin/app",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/bin/app2",
                        "kind": "hardlink",
                        "target": "usr/bin/app",
                    },
                ],
            )
            cfg = AssemblyConfig(
                name="fallback-test",
                backend="dir-debugfs",
                packages=[PackageSpec(path=pkg, sha256=sha)],
            )
            out = root / "fb.ext4"
            man = assemble_ext4(
                cfg, out, work_dir=root / "work", verify=True, check_all_bytes=True
            )
            self.assertEqual(man["image"]["backend"], "dir-debugfs")
            self.assertTrue(man["verification"]["verified"])
            self.assertTrue(man["verification"]["e2fsck_clean"])
            self.assertTrue(man["verification"]["usr_merge_verified"])

    def test_require_aarch64_elf_rejects_foreign_elf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-elf-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "badelf-1-any.pkg.tar.zst",
                pkgname="badelf",
                arch="any",
                entries=[
                    {
                        "name": "usr/bin/x86tool",
                        "kind": "file",
                        "data": make_minimal_elf64(e_machine=62),
                        "mode": 0o755,
                    }
                ],
            )
            cfg = AssemblyConfig(
                require_aarch64_elf=True,
                packages=[PackageSpec(path=pkg, sha256=sha)],
            )
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, root / "out.ext4", work_dir=root / "w")

    def test_cli_contract_plan_assemble_verify(self) -> None:
        import contextlib

        with tempfile.TemporaryDirectory(prefix="frico-cli-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "cli-1-aarch64.pkg.tar.zst",
                pkgname="cli-demo",
                entries=[
                    {
                        "name": "usr/bin/demo",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                ],
            )
            out_img = root / "cli.ext4"
            out_man = root / "cli.manifest.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_c = cli_main(["contract", "--format", "json"])
            self.assertEqual(rc_c, 0)
            c_json = json.loads(buf.getvalue())
            self.assertEqual(c_json["overpressure_packages"]["tag"], "2026.12.6")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_p = cli_main(
                    ["plan", "--pkg-pin", f"{pkg}={sha}", "--format", "json"]
                )
            self.assertEqual(rc_p, 0)
            self.assertTrue(json.loads(buf.getvalue())["all_inputs_ready"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_a = cli_main(
                    [
                        "assemble",
                        "--pkg-pin",
                        f"{pkg}={sha}",
                        "--output",
                        str(out_img),
                        "--manifest-out",
                        str(out_man),
                        "--work-dir",
                        str(root / "work"),
                        "--require-aarch64-elf",
                        "--check-all-bytes",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_a, 0)
            self.assertTrue(out_img.is_file())
            self.assertTrue(out_man.is_file())
            a_json = json.loads(buf.getvalue())
            self.assertTrue(a_json["verification"]["verified"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_v = cli_main(
                    [
                        "verify",
                        str(out_img),
                        "--manifest",
                        str(out_man),
                        "--check-all-bytes",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_v, 0)
            v_json = json.loads(buf.getvalue())
            self.assertTrue(v_json["verified"])
            self.assertTrue(v_json["e2fsck_clean"])

    def test_discover_prefers_system_e2fsprogs_over_android(self) -> None:
        tools = discover_e2fs_tools()
        self.assertFalse(tools.is_android_fork)
        self.assertTrue(str(tools.mke2fs).startswith(("/usr/", "/sbin/", "/bin/")))

    def test_load_checked_in_pico4_foss_subset_recipe(self) -> None:
        from frico_system.assembler import load_recipe

        recipe_path = (
            Path(__file__).resolve().parent.parent
            / "recipes"
            / "pico4-foss-subset.recipe.json"
        )
        cfg = load_recipe(recipe_path)
        self.assertEqual(cfg.completeness, "partial_subset")
        self.assertEqual(cfg.license_policy, "foss-only")
        self.assertEqual(cfg.layout, "usr-merge")
        self.assertTrue(cfg.require_aarch64_elf)
        self.assertEqual(len(cfg.packages), 7)
        for pkg in cfg.packages:
            self.assertIsNotNone(pkg.sha256)
            self.assertEqual(len(pkg.sha256 or ""), 64)

    def test_rejects_image_exceeding_max_image_mib(self) -> None:
        from frico_system.vfs import ResourceLimits

        with tempfile.TemporaryDirectory(prefix="frico-lim-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "lim-1-any.pkg.tar.zst",
                pkgname="lim",
                arch="any",
                entries=[{"name": "usr/share/ok", "kind": "file", "data": b"ok"}],
            )
            cfg = AssemblyConfig(
                size_mib=64,
                limits=ResourceLimits(max_image_mib=32),
                packages=[PackageSpec(path=pkg, sha256=sha)],
            )
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, root / "too-big.ext4", work_dir=root / "w")

    def test_verified_overlay_unlisted_file_fails_closed_while_unverified_is_separate_choice(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-ov-asm-") as td:
            root = Path(td)
            ov = root / "staged-ov"
            (ov / "templates").mkdir(parents=True)
            tfile = ov / "templates" / "a.template"
            payload = b"# MIT template\n"
            tfile.write_bytes(payload)
            (ov / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "staged_files": [
                            {
                                "relative_path": "templates/a.template",
                                "size_bytes": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest(),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Add unlisted file under usr/bin/unlisted-file
            (ov / "usr" / "bin").mkdir(parents=True)
            (ov / "usr" / "bin" / "unlisted-file").write_text(
                "unlisted\n", encoding="utf-8"
            )

            # Verified overlay MUST fail closed and write no output image
            out_fail = root / "fail.ext4"
            cfg_ver = AssemblyConfig(
                overlays=[
                    DirectoryLayerSpec(
                        path=ov, layer_kind="overlay", verify_manifest=True
                    )
                ]
            )
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg_ver, out_fail, work_dir=root / "w1")
            self.assertFalse(out_fail.exists())

            # Unverified plain directory remains an explicit separate choice
            out_unver = root / "unver.ext4"
            cfg_unver = AssemblyConfig(
                overlays=[
                    DirectoryLayerSpec(
                        path=ov, layer_kind="overlay", verify_manifest=False
                    )
                ]
            )
            man = assemble_ext4(
                cfg_unver,
                out_unver,
                work_dir=root / "w2",
                verify=True,
                check_all_bytes=True,
            )
            self.assertFalse(man["layers_applied"][0]["overlay_manifest_verified"])
            self.assertEqual(
                man["layers_applied"][0]["trust_scope"], "operator_trusted_unverified"
            )
            self.assertEqual(
                man["trust_and_license_scope"]["proprietary_exclusion_guarantee"],
                "none_for_operator_trusted_inputs",
            )

    def test_private_0700_overlay_dirs_do_not_break_system_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-perm-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "fs-1-any.pkg.tar.zst",
                pkgname="filesystem",
                arch="any",
                licenses=["0BSD"],
                entries=[
                    {"name": "usr", "kind": "dir", "mode": 0o755},
                    {"name": "usr/bin", "kind": "dir", "mode": 0o755},
                    {"name": "usr/share", "kind": "dir", "mode": 0o755},
                    {"name": "tmp", "kind": "dir", "mode": 0o1777},
                ],
            )
            ov = root / "private-ov"
            (ov / "usr" / "bin").mkdir(parents=True)
            (ov / "usr" / "share" / "private-app").mkdir(parents=True)
            (ov / "root").mkdir(parents=True)
            (ov / "home" / "steamos").mkdir(parents=True)
            (ov / "var" / "lib" / "private-svc").mkdir(parents=True)
            (ov / "usr" / "bin" / "helper").write_bytes(b"#!/bin/sh\n")
            (ov / "usr" / "share" / "private-app" / "cfg.txt").write_bytes(b"secret\n")
            (ov / "root" / "notes.txt").write_bytes(b"root-only\n")
            (ov / "home" / "steamos" / "profile").write_bytes(b"home-private\n")
            (ov / "var" / "lib" / "private-svc" / "state").write_bytes(b"svc-private\n")
            os.chmod(ov / "usr" / "bin" / "helper", 0o755)
            # Restrictive private host directory modes (0700) on BOTH shared & private subdirs
            for d in (
                ov,
                ov / "usr",
                ov / "usr" / "bin",
                ov / "usr" / "share",
                ov / "usr" / "share" / "private-app",
                ov / "root",
                ov / "home",
                ov / "home" / "steamos",
                ov / "var",
                ov / "var" / "lib",
                ov / "var" / "lib" / "private-svc",
            ):
                os.chmod(d, 0o700)

            # Also include a 0700-staged verified Frico template overlay
            ver_ov = root / "ver-ov"
            (ver_ov / "templates" / "pacman").mkdir(parents=True)
            tbytes = b"# MIT template\n"
            (ver_ov / "templates" / "pacman" / "frico.conf.template").write_bytes(
                tbytes
            )
            (ver_ov / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "staged_files": [
                            {
                                "relative_path": "templates/pacman/frico.conf.template",
                                "size_bytes": len(tbytes),
                                "sha256": hashlib.sha256(tbytes).hexdigest(),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(ver_ov, 0o700)
            os.chmod(ver_ov / "templates", 0o700)
            os.chmod(ver_ov / "templates" / "pacman", 0o700)

            cfg = AssemblyConfig(
                packages=[PackageSpec(path=pkg, sha256=sha)],
                overlays=[
                    DirectoryLayerSpec(
                        path=ov, layer_kind="overlay", verify_manifest=False
                    ),
                    DirectoryLayerSpec(
                        path=ver_ov,
                        layer_kind="overlay",
                        target_prefix="usr/share/frico/templates-ov",
                        verify_manifest=True,
                    ),
                ],
            )
            out = root / "perm.ext4"
            man = assemble_ext4(
                cfg, out, work_dir=root / "w", verify=True, check_all_bytes=True
            )
            by_path = {e["path"]: e for e in man["entries"]}

            # Known shared traversal directories remain 0755 (and /tmp 1777)
            self.assertEqual(by_path["/usr"]["mode"], "0755")
            self.assertEqual(by_path["/usr/bin"]["mode"], "0755")
            self.assertEqual(by_path["/usr/share"]["mode"], "0755")
            self.assertEqual(by_path["/home"]["mode"], "0755")
            self.assertEqual(by_path["/var"]["mode"], "0755")
            self.assertEqual(by_path["/var/lib"]["mode"], "0755")
            self.assertEqual(by_path["/tmp"]["mode"], "1777")

            # Operator's explicit private 0700 subdirs in unverified overlay MUST stay 0700
            self.assertEqual(by_path["/root"]["mode"], "0700")
            self.assertEqual(by_path["/home/steamos"]["mode"], "0700")
            self.assertEqual(by_path["/var/lib/private-svc"]["mode"], "0700")
            self.assertEqual(by_path["/usr/share/private-app"]["mode"], "0700")

            # Verified public Frico template overlay dirs normalize 0700 -> 0755
            self.assertEqual(
                by_path["/usr/share/frico/templates-ov/templates"]["mode"], "0755"
            )
            self.assertEqual(
                by_path["/usr/share/frico/templates-ov/templates/pacman"]["mode"],
                "0755",
            )
            self.assertTrue(man["verification"]["verified"])

    def test_verify_rejects_empty_or_malformed_manifests_and_check_all_bytes_gaps(
        self,
    ) -> None:
        import contextlib

        from frico_system.ext4 import Ext4Error

        with tempfile.TemporaryDirectory(prefix="frico-ver-strict-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "demo-1-aarch64.pkg.tar.zst",
                pkgname="demo",
                entries=[
                    {
                        "name": "usr/bin/app",
                        "kind": "file",
                        "data": make_minimal_elf64(extra=b"0123456789ABCDEF"),
                        "mode": 0o755,
                    }
                ],
            )
            out = root / "img.ext4"
            man = assemble_ext4(
                AssemblyConfig(packages=[PackageSpec(path=pkg, sha256=sha)]),
                out,
                work_dir=root / "w",
                verify=True,
                check_all_bytes=True,
            )

            # 1. Bare filesystem-only verify remains available and succeeds
            bare = verify_ext4_image(out, manifest=None, check_all_bytes=False)
            self.assertTrue(bare["verified"])
            self.assertFalse(bare["manifest_supplied"])
            self.assertIsNone(bare["image_sha256_verified"])

            # 2. Exact reported repro: manifest={} with check_all_bytes=True MUST fail closed
            with self.assertRaises(Ext4Error):
                verify_ext4_image(out, manifest={}, check_all_bytes=True)
            with self.assertRaises(Ext4Error):
                verify_ext4_image(out, manifest={}, check_all_bytes=False)

            # 3. check_all_bytes=True without a manifest MUST fail closed
            with self.assertRaises(Ext4Error):
                verify_ext4_image(out, manifest=None, check_all_bytes=True)

            # 4. Malformed / unsupported / incoherent manifest variants rejected
            bad_manifests = [
                [],
                "not-an-object",
                {"generator": "other", "schema_version": 1},
                {**man, "schema_version": 2},
                {**man, "schema_version": True},
                {**man, "image": {**man["image"], "image_sha256": ""}},
                {**man, "entries": [], "entry_count": 0},
                {**man, "entry_count": man["entry_count"] + 1},
            ]
            for bm in bad_manifests:
                with self.assertRaises(Ext4Error):
                    verify_ext4_image(out, manifest=bm, check_all_bytes=True)

            # 5. check_all_bytes=True fails if any regular file exceeds max_single_file_read
            ver_cap = verify_ext4_image(
                out, manifest=man, check_all_bytes=True, max_single_file_read=16
            )
            self.assertFalse(ver_cap["verified"])
            self.assertTrue(any("max_single_file_read" in e for e in ver_cap["errors"]))

            # 6. CLI handles malformed JSON manifests, null, --check-all-bytes without manifest, and missing plan inputs cleanly
            null_mf = root / "null.json"
            null_mf.write_text("null\n", encoding="utf-8")
            empty_mf = root / "empty.json"
            empty_mf.write_text("{}\n", encoding="utf-8")
            bad_json = root / "broken.json"
            bad_json.write_text("{not json", encoding="utf-8")

            for cli_argv in (
                ["verify", str(out), "--check-all-bytes", "--format", "json"],
                ["verify", str(out), "--manifest", str(null_mf), "--format", "json"],
                [
                    "verify",
                    str(out),
                    "--manifest",
                    str(empty_mf),
                    "--check-all-bytes",
                    "--format",
                    "json",
                ],
                ["verify", str(out), "--manifest", str(bad_json), "--format", "json"],
                [
                    "plan",
                    "--base-dir",
                    str(root / "no-such-base"),
                    "--inject-file",
                    f"{root / 'no-such-file'}:/usr/bin/x",
                    "--format",
                    "json",
                ],
            ):
                err_buf = io.StringIO()
                out_buf = io.StringIO()
                with (
                    contextlib.redirect_stdout(out_buf),
                    contextlib.redirect_stderr(err_buf),
                ):
                    rc = cli_main(cli_argv)
                self.assertNotEqual(rc, 0, f"Expected nonzero exit for {cli_argv}")

            # Bare CLI verify exits 0
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_bare = cli_main(["verify", str(out), "--format", "json"])
            self.assertEqual(rc_bare, 0)
            self.assertTrue(json.loads(out_buf.getvalue())["verified"])

    def test_identical_output_and_manifest_paths_rejected_before_any_write(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-same-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "demo-1-any.pkg.tar.zst",
                pkgname="demo",
                arch="any",
                entries=[{"name": "usr/share/ok", "kind": "file", "data": b"ok"}],
            )
            cfg = AssemblyConfig(packages=[PackageSpec(path=pkg, sha256=sha)])
            same = root / "collide.ext4"
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, same, manifest_path=same, work_dir=root / "w1")
            self.assertFalse(same.exists())

            # Alias path (root/sub/../collide.ext4) also rejected before any write
            (root / "sub").mkdir()
            alias = root / "sub" / ".." / "collide.ext4"
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, same, manifest_path=alias, work_dir=root / "w2")
            self.assertFalse(same.exists())

    def test_symlinked_ancestry_rejected_for_output_manifest_and_work_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-syma-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "demo-1-any.pkg.tar.zst",
                pkgname="demo",
                arch="any",
                entries=[{"name": "usr/share/ok", "kind": "file", "data": b"ok"}],
            )
            cfg = AssemblyConfig(packages=[PackageSpec(path=pkg, sha256=sha)])

            real_other = root / "other-dir"
            real_other.mkdir()
            sym_parent = root / "a"
            sym_parent.symlink_to(real_other)

            real_out_dir = root / "real-out"
            real_out_dir.mkdir()

            # 1. Symlinked output parent (exact repro: a/image.ext4 and a/manifest.json)
            with self.assertRaises(AssemblyError):
                assemble_ext4(
                    cfg,
                    sym_parent / "image.ext4",
                    manifest_path=sym_parent / "manifest.json",
                    work_dir=root / "w1",
                )
            self.assertEqual(list(real_other.iterdir()), [])
            self.assertFalse((root / "w1").exists())

            # 2. Real output parent + symlinked manifest parent
            with self.assertRaises(AssemblyError):
                assemble_ext4(
                    cfg,
                    real_out_dir / "image.ext4",
                    manifest_path=sym_parent / "manifest.json",
                    work_dir=root / "w2",
                )
            self.assertEqual(list(real_out_dir.iterdir()), [])
            self.assertEqual(list(real_other.iterdir()), [])
            self.assertFalse((root / "w2").exists())

            # 3. Symlinked work_dir ancestry (a/work)
            with self.assertRaises(AssemblyError):
                assemble_ext4(
                    cfg,
                    real_out_dir / "image.ext4",
                    work_dir=sym_parent / "work",
                )
            self.assertEqual(list(real_out_dir.iterdir()), [])
            self.assertEqual(list(real_other.iterdir()), [])

    def test_post_build_verify_and_publish_exceptions_roll_back_only_created_image(
        self,
    ) -> None:
        from unittest import mock

        from frico_system.ext4 import Ext4Error

        with tempfile.TemporaryDirectory(prefix="frico-rb-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "demo-1-any.pkg.tar.zst",
                pkgname="demo",
                arch="any",
                entries=[{"name": "usr/share/ok", "kind": "file", "data": b"ok"}],
            )
            cfg = AssemblyConfig(packages=[PackageSpec(path=pkg, sha256=sha)])

            # 1. Exact repro: verify_ext4_image raises Ext4Error -> failed.ext4 rolled back!
            failed_img = root / "failed.ext4"
            with (
                mock.patch(
                    "frico_system.assembler.verify_ext4_image",
                    side_effect=Ext4Error("verification tool failed"),
                ),
                self.assertRaises(AssemblyError),
            ):
                assemble_ext4(cfg, failed_img, work_dir=root / "w1", verify=True)
            self.assertFalse(failed_img.exists())
            self.assertFalse(Path(str(failed_img) + ".manifest.json").exists())

            # 2. Manifest publication failure rolls back newly created image
            failed_pub = root / "failed-pub.ext4"
            with (
                mock.patch(
                    "frico_system.assembler._write_json_no_overwrite",
                    side_effect=OSError("simulated manifest write failure"),
                ),
                self.assertRaises(OSError),
            ):
                assemble_ext4(cfg, failed_pub, work_dir=root / "w2", verify=True)
            self.assertFalse(failed_pub.exists())
            self.assertFalse(Path(str(failed_pub) + ".manifest.json").exists())

            # 3. Preexisting output file is NEVER deleted on failure
            preexisting = root / "existing.ext4"
            preexisting.write_bytes(b"preexisting-owner-data")
            with self.assertRaises(AssemblyError):
                assemble_ext4(cfg, preexisting, work_dir=root / "w3", verify=True)
            self.assertTrue(preexisting.exists())
            self.assertEqual(preexisting.read_bytes(), b"preexisting-owner-data")


if __name__ == "__main__":
    unittest.main()
