# SPDX-License-Identifier: MIT
"""Regression tests for VFS safety, usr-merge normalization, bounds, and license policy."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from frico_system.vfs import ResourceLimits, VfsError, VirtualRootFS
from tests.fixtures import build_arch_pkg, make_minimal_elf64


class TestVfsAndUsrMerge(unittest.TestCase):
    def test_usr_merge_redirection_and_relative_symlink_adjustment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)
            pkg, sha = build_arch_pkg(
                root / "legacy-1.0-1-aarch64.pkg.tar.zst",
                pkgname="legacy",
                entries=[
                    {"name": "bin", "kind": "dir", "mode": 0o755},
                    {
                        "name": "bin/tool",
                        "kind": "file",
                        "data": make_minimal_elf64(),
                        "mode": 0o755,
                    },
                    {
                        "name": "sbin/helper",
                        "kind": "hardlink",
                        "target": "bin/tool",
                        "mode": 0o644,
                    },
                    {
                        "name": "lib64/libdemo.so",
                        "kind": "file",
                        "data": b"so",
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/sbin/daemon",
                        "kind": "file",
                        "data": b"d",
                        "mode": 0o755,
                    },
                    {
                        "name": "usr/lib64/libx.so",
                        "kind": "file",
                        "data": b"x",
                        "mode": 0o755,
                    },
                    {
                        "name": "var/run/marker",
                        "kind": "file",
                        "data": b"r",
                        "mode": 0o644,
                    },
                    # Relative symlink from lib/foo -> ../etc/cfg must adjust to ../../etc/cfg at usr/lib/foo
                    {"name": "lib/foo.conf", "kind": "symlink", "target": "../etc/cfg"},
                    # Relative symlink from bin/bar -> ../lib/libdemo.so remains ../lib/libdemo.so at usr/bin/bar
                    {
                        "name": "bin/bar",
                        "kind": "symlink",
                        "target": "../lib/libdemo.so",
                    },
                ],
            )

            vfs = VirtualRootFS(root / "blobs", layout="usr-merge")
            vfs.add_arch_package(pkg, sha)
            vfs.finalize()

            self.assertEqual(vfs.entries["bin"].kind, "symlink")
            self.assertEqual(vfs.entries["bin"].linkname, "usr/bin")
            self.assertEqual(vfs.entries["sbin"].linkname, "usr/bin")
            self.assertEqual(vfs.entries["lib"].linkname, "usr/lib")
            self.assertEqual(vfs.entries["lib64"].linkname, "usr/lib")
            self.assertEqual(vfs.entries["usr/sbin"].linkname, "bin")
            self.assertEqual(vfs.entries["usr/lib64"].linkname, "lib")
            self.assertEqual(vfs.entries["var/run"].linkname, "../run")

            self.assertIn("usr/bin/tool", vfs.entries)
            self.assertIn("usr/bin/helper", vfs.entries)
            self.assertEqual(vfs.entries["usr/bin/helper"].kind, "hardlink")
            self.assertEqual(vfs.entries["usr/bin/helper"].linkname, "usr/bin/tool")
            # Hardlink mode synchronized with target's 0755 instead of 0644!
            self.assertEqual(vfs.entries["usr/bin/helper"].mode, 0o755)
            self.assertIn("usr/lib/libdemo.so", vfs.entries)
            self.assertIn("usr/bin/daemon", vfs.entries)
            self.assertIn("usr/lib/libx.so", vfs.entries)
            self.assertIn("run/marker", vfs.entries)

            self.assertEqual(vfs.entries["usr/lib/foo.conf"].linkname, "../../etc/cfg")
            self.assertEqual(vfs.entries["usr/bin/bar"].linkname, "../lib/libdemo.so")
            self.assertTrue(len(vfs.usr_merge_redirects) >= 7)
            self.assertEqual(len(vfs.usr_merge_symlink_adjustments), 1)

    def test_earlier_package_dir_permissions_preserved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)
            p1, s1 = build_arch_pkg(
                root / "filesystem-1-any.pkg.tar.zst",
                pkgname="filesystem",
                arch="any",
                licenses=["0BSD"],
                entries=[
                    {"name": "tmp", "kind": "dir", "mode": 0o1777},
                    {
                        "name": "srv/ftp",
                        "kind": "dir",
                        "mode": 0o555,
                        "uid": 0,
                        "gid": 11,
                    },
                ],
            )
            p2, s2 = build_arch_pkg(
                root / "app-1-any.pkg.tar.zst",
                pkgname="app",
                arch="any",
                licenses=["MIT"],
                entries=[
                    {"name": "tmp", "kind": "dir", "mode": 0o755},
                    {
                        "name": "srv/ftp",
                        "kind": "dir",
                        "mode": 0o755,
                        "uid": 0,
                        "gid": 0,
                    },
                ],
            )
            vfs = VirtualRootFS(root / "blobs")
            vfs.add_arch_package(p1, s1)
            vfs.add_arch_package(p2, s2)
            vfs.finalize()

            self.assertEqual(vfs.entries["tmp"].mode, 0o1777)
            self.assertEqual(vfs.entries["srv/ftp"].mode, 0o555)
            self.assertEqual(vfs.entries["srv/ftp"].gid, 11)

    def test_rejects_path_traversal_symlink_escape_devices_and_suid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)

            # 1. Path traversal '..'
            p_trav, s_trav = build_arch_pkg(
                root / "trav-1-any.pkg.tar.gz",
                pkgname="trav",
                arch="any",
                entries=[{"name": "../etc/evil", "kind": "file", "data": b"x"}],
            )
            vfs1 = VirtualRootFS(root / "b1")
            with self.assertRaises(VfsError):
                vfs1.add_arch_package(p_trav, s_trav)

            # 2. Escaping relative symlink
            p_sym, s_sym = build_arch_pkg(
                root / "sym-1-any.pkg.tar.gz",
                pkgname="sym",
                arch="any",
                entries=[
                    {
                        "name": "usr/bin/bad",
                        "kind": "symlink",
                        "target": "../../../etc/passwd",
                    }
                ],
            )
            vfs2 = VirtualRootFS(root / "b2")
            with self.assertRaises(VfsError):
                vfs2.add_arch_package(p_sym, s_sym)

            # 3. Character device node
            p_dev, s_dev = build_arch_pkg(
                root / "dev-1-any.pkg.tar.gz",
                pkgname="dev",
                arch="any",
                entries=[{"name": "dev/null", "kind": "chr"}],
            )
            vfs3 = VirtualRootFS(root / "b3")
            with self.assertRaises(VfsError):
                vfs3.add_arch_package(p_dev, s_dev)

            # 4. FIFO
            p_fifo, s_fifo = build_arch_pkg(
                root / "fifo-1-any.pkg.tar.gz",
                pkgname="fifo",
                arch="any",
                entries=[{"name": "run/pipe", "kind": "fifo"}],
            )
            vfs4 = VirtualRootFS(root / "b4")
            with self.assertRaises(VfsError):
                vfs4.add_arch_package(p_fifo, s_fifo)

            # 5. Setuid binary rejected by default
            p_suid, s_suid = build_arch_pkg(
                root / "suid-1-aarch64.pkg.tar.gz",
                pkgname="suid",
                entries=[
                    {
                        "name": "usr/bin/sudo",
                        "kind": "file",
                        "data": b"x",
                        "mode": 0o4755,
                    }
                ],
            )
            vfs5 = VirtualRootFS(root / "b5", allow_suid=False)
            with self.assertRaises(VfsError):
                vfs5.add_arch_package(p_suid, s_suid)

            # 6. Regular file placed directly at usr-merge alias 'bin'
            p_col, s_col = build_arch_pkg(
                root / "col-1-any.pkg.tar.gz",
                pkgname="col",
                arch="any",
                entries=[{"name": "bin", "kind": "file", "data": b"not-a-dir"}],
            )
            vfs6 = VirtualRootFS(root / "b6", layout="usr-merge")
            with self.assertRaises(VfsError):
                vfs6.add_arch_package(p_col, s_col)

    def test_decompression_bomb_is_aborted_at_uncompressed_limit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)
            # 2 MiB of zeros compresses to a few hundred bytes in zstd/xz
            p_bomb, s_bomb = build_arch_pkg(
                root / "bomb-1-any.pkg.tar.zst",
                pkgname="bomb",
                arch="any",
                entries=[
                    {
                        "name": "usr/share/big",
                        "kind": "file",
                        "data": b"\x00" * (2 * 1024 * 1024),
                    }
                ],
            )
            self.assertLess(p_bomb.stat().st_size, 4096)

            vfs = VirtualRootFS(
                root / "blobs",
                limits=ResourceLimits(max_uncompressed_bytes=128 * 1024),
            )
            with self.assertRaises(VfsError):
                vfs.add_arch_package(p_bomb, s_bomb)

    def test_license_policy_arch_check_and_install_script_non_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)
            canary = root / "should-never-exist"

            # Proprietary Valve package name rejected even if license claims MIT
            p_valve, s_valve = build_arch_pkg(
                root / "deckard-steam-rel-1-aarch64.pkg.tar.zst",
                pkgname="deckard-steam-rel",
                licenses=["MIT"],
                entries=[{"name": "usr/share/x", "kind": "file", "data": b"x"}],
            )
            vfs1 = VirtualRootFS(root / "b1")
            with self.assertRaises(VfsError):
                vfs1.add_arch_package(p_valve, s_valve)

            # Custom/proprietary license rejected under foss-only
            p_prop, s_prop = build_arch_pkg(
                root / "vendor-1-aarch64.pkg.tar.zst",
                pkgname="vendor-tool",
                licenses=["custom:proprietary"],
                entries=[{"name": "usr/share/x", "kind": "file", "data": b"x"}],
            )
            vfs2 = VirtualRootFS(root / "b2", license_policy="foss-only")
            with self.assertRaises(VfsError):
                vfs2.add_arch_package(p_prop, s_prop)

            # Foreign x86_64 package rejected
            p_x86, s_x86 = build_arch_pkg(
                root / "tool-1-x86_64.pkg.tar.zst",
                pkgname="tool",
                arch="x86_64",
                licenses=["MIT"],
                entries=[{"name": "usr/bin/tool", "kind": "file", "data": b"x"}],
            )
            vfs3 = VirtualRootFS(root / "b3")
            with self.assertRaises(VfsError):
                vfs3.add_arch_package(p_x86, s_x86)

            # Package with .INSTALL and ALPM hook: never executed, .PKGINFO/.INSTALL excluded from rootfs
            p_inst, s_inst = build_arch_pkg(
                root / "with-hook-1-any.pkg.tar.zst",
                pkgname="with-hook",
                arch="any",
                licenses=["GPL-2.0-or-later AND MIT"],
                install_script=f"post_install() {{ touch {canary}; }}\n",
                entries=[
                    {
                        "name": "usr/share/libalpm/hooks/99-test.hook",
                        "kind": "file",
                        "data": b"[Trigger]\nOperation = Install\n",
                    },
                    {"name": "usr/share/doc-marker", "kind": "file", "data": b"ok"},
                ],
            )
            vfs4 = VirtualRootFS(root / "b4")
            rec = vfs4.add_arch_package(p_inst, s_inst)
            vfs4.finalize()
            self.assertFalse(canary.exists())
            self.assertTrue(rec.has_install_script)
            self.assertEqual(vfs4.skipped_install_scripts, [p_inst.name])
            self.assertEqual(
                vfs4.unexecuted_alpm_hooks, ["/usr/share/libalpm/hooks/99-test.hook"]
            )
            self.assertNotIn(".PKGINFO", vfs4.entries)
            self.assertNotIn(".INSTALL", vfs4.entries)

    def test_preserve_layout_does_not_synthesize_usr_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-vfs-") as td:
            root = Path(td)
            p, s = build_arch_pkg(
                root / "plain-1-any.pkg.tar.xz",
                pkgname="plain",
                arch="any",
                entries=[
                    {
                        "name": "bin/sh",
                        "kind": "file",
                        "data": b"#!/bin/sh\n",
                        "mode": 0o755,
                    }
                ],
            )
            vfs = VirtualRootFS(
                root / "blobs", layout="preserve", ensure_runtime_dirs=False
            )
            vfs.add_arch_package(p, s)
            vfs.finalize()
            self.assertEqual(vfs.entries["bin/sh"].kind, "file")
            self.assertEqual(vfs.entries["bin"].kind, "dir")
            self.assertNotIn("sbin", vfs.entries)


if __name__ == "__main__":
    unittest.main()
