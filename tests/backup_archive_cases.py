# SPDX-License-Identifier: MIT
"""Synthetic backup behavior regression cases."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.backup_fixtures import (
    _FakeAdbHarness,
    _make_pico4_with_files,
    _run_cli,
)
from tests.test_compat_and_cli import _sample_probe_report

from frico import backup as frico_backup
from frico.adb import SafetyStopError
from frico.backup import (
    _REMOTE_INVENTORY_SCRIPT,
    ALLOWED_SHARED_FOLDERS,
    MANIFEST_FILENAME,
    PAYLOAD_DIRNAME,
    create_backup,
    export_backup,
    plan_backup,
    verify_backup,
)
from frico.compat import assess_probe_report


class BackupArchiveTests(unittest.TestCase):
    def test_unsafe_names_symlinks_specials_unreadable_and_empty_selection(
        self,
    ) -> None:
        with _FakeAdbHarness() as h:
            # 1. Unsafe remote filenames (traversal, control chars, backslash, disallowed root)
            unsafe_paths = [
                ("/storage/emulated/0/DCIM/../../etc/passwd", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/bad\nname.png", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/bad\x1bname.png", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/sub\\file.png", "UNSAFE_FILENAME"),
                (
                    "/storage/emulated/0/Android/data/com.app/save.bin",
                    "DISALLOWED_STORAGE_PATH",
                ),
                ("/etc/passwd", "DISALLOWED_STORAGE_PATH"),
            ]
            for bad_remote, expected_code in unsafe_paths:
                with self.subTest(bad_remote=bad_remote):
                    dev = _make_pico4_with_files(
                        "PA8110UNSAFE",
                        files={},
                        extra_records=[["F", 4, 1700000001, bad_remote]],
                    )
                    h.write_state({"devices": [dev]})
                    rc, out, _ = _run_cli(
                        [
                            "backup",
                            "plan",
                            "--usb",
                            "--adb-bin",
                            str(h.adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                    self.assertEqual(rc, 2)
                    self.assertEqual(json.loads(out)["stop_code"], expected_code)
                    self.assertNotIn(bad_remote, out)

            # 2. Remote symlink and special file inside allowlisted folder
            for kind, path_val in (
                ("L", "/storage/emulated/0/DCIM/link.png"),
                ("S", "/storage/emulated/0/DCIM/fifo.pipe"),
                ("R", "SYMLINK"),
            ):
                with self.subTest(kind=kind):
                    dev = _make_pico4_with_files(
                        "PA8110SYM",
                        files={},
                        extra_records=[[kind, 0, 0, path_val]],
                    )
                    h.write_state({"devices": [dev]})
                    rc, out, _ = _run_cli(
                        [
                            "backup",
                            "plan",
                            "--usb",
                            "--adb-bin",
                            str(h.adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                    self.assertEqual(rc, 2)
                    self.assertEqual(
                        json.loads(out)["stop_code"], "UNSAFE_SYMLINK_OR_SPECIAL_FILE"
                    )

            # 3. Unreadable entry in remote inventory: plan reports honestly, create stops closed
            dev_unr = _make_pico4_with_files(
                "PA8110UNR",
                files={"DCIM/ok.png": b"OK"},
                extra_records=[["E", 0, 0, "UNREADABLE"]],
            )
            h.write_state({"devices": [dev_unr]})
            rc_p, out_p, _ = _run_cli(
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_p, 0)
            pj = json.loads(out_p)
            self.assertEqual(pj["unreadable_count"], 1)
            self.assertFalse(pj["ready_for_backup"])

            dest_unr = h.root / "dest-unr"
            rc_c, out_c, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_unr),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_c, 2)
            self.assertEqual(json.loads(out_c)["stop_code"], "SOURCE_UNREADABLE")
            self.assertFalse(dest_unr.exists())

            # 4. Empty selection (both remote ADB and offline export): plan honest, create refuses
            dev_empty = _make_pico4_with_files(
                "PA8110EMPTY",
                files={},
                extra_records=[["X", 0, 0, "EXCLUDED"]],
            )
            h.write_state({"devices": [dev_empty]})
            rc_ep, out_ep, _ = _run_cli(
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_ep, 0)
            ep_json = json.loads(out_ep)
            self.assertEqual(ep_json["selection_status"], "empty")
            self.assertFalse(ep_json["ready_for_backup"])
            self.assertEqual(ep_json["file_count"], 0)
            self.assertEqual(ep_json["excluded_top_level_count"], 1)

            dest_empty = h.root / "dest-empty"
            rc_ec, out_ec, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_empty),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_ec, 2)
            self.assertEqual(json.loads(out_ec)["stop_code"], "EMPTY_BACKUP_SELECTION")
            self.assertFalse(dest_empty.exists())

            # Offline export with symlink, FIFO, and unreadable file
            off_sym = h.root / "off-sym"
            (off_sym / "DCIM").mkdir(parents=True)
            os.symlink("/etc/hosts", off_sym / "DCIM" / "evil.lnk")
            with self.assertRaises(SafetyStopError) as ctx_s:
                plan_backup(from_export=off_sym)
            self.assertEqual(ctx_s.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            off_fifo = h.root / "off-fifo"
            (off_fifo / "DCIM").mkdir(parents=True)
            os.mkfifo(off_fifo / "DCIM" / "pipe")
            with self.assertRaises(SafetyStopError) as ctx_f:
                plan_backup(from_export=off_fifo)
            self.assertEqual(ctx_f.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            if os.geteuid() != 0:
                off_unr = h.root / "off-unr"
                (off_unr / "Documents").mkdir(parents=True)
                locked_file = off_unr / "Documents" / "secret.txt"
                locked_file.write_bytes(b"NO-READ")
                os.chmod(locked_file, 0o000)
                try:
                    p_unr = plan_backup(from_export=off_unr)
                    self.assertEqual(p_unr["unreadable_count"], 1)
                    self.assertFalse(p_unr["ready_for_backup"])
                    with self.assertRaises(SafetyStopError) as ctx_u:
                        create_backup(from_export=off_unr, dest=h.root / "dest-off-unr")
                    self.assertEqual(ctx_u.exception.code, "SOURCE_UNREADABLE")
                finally:
                    os.chmod(locked_file, 0o600)

    def test_nonlocal_unsafe_paths_overwrite_overlap_and_no_force_flag(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="frico-path-safety-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src = root / "export-src"
            (src / "DCIM").mkdir(parents=True)
            (src / "DCIM" / "a.png").write_bytes(b"PNGDATA")

            # 1. Refuses destination inside repo
            with self.assertRaises(SafetyStopError) as ctx_repo:
                create_backup(from_export=src, dest=repo_root / "should-never-exist")
            self.assertEqual(ctx_repo.exception.code, "PATH_INSIDE_PROJECT_REPO")

            # 2. Refuses broad system dirs and /tmp directly as parent
            for bad_dest in (
                Path("/"),
                Path("/etc/frico-backup"),
                Path("/tmp/frico-direct-unsafe"),
            ):
                with (
                    self.subTest(bad_dest=bad_dest),
                    self.assertRaises(SafetyStopError),
                ):
                    create_backup(from_export=src, dest=bad_dest)

            # 3. Refuses group/world-writable parent directory
            world_parent = root / "world-parent"
            world_parent.mkdir()
            os.chmod(world_parent, 0o777)
            try:
                with self.assertRaises(SafetyStopError) as ctx_wp:
                    create_backup(from_export=src, dest=world_parent / "b1")
                self.assertEqual(ctx_wp.exception.code, "UNSAFE_PARENT_PERMISSIONS")
            finally:
                os.chmod(world_parent, 0o700)

            # 4. Refuses symlink parent / ancestor
            real_parent = root / "real-parent"
            real_parent.mkdir(mode=0o700)
            sym_parent = root / "sym-parent"
            os.symlink(real_parent, sym_parent)
            with self.assertRaises(SafetyStopError) as ctx_sp:
                create_backup(from_export=src, dest=sym_parent / "b1")
            self.assertEqual(ctx_sp.exception.code, "SYMLINK_PATH_REFUSED")

            # 5. Refuses existing destination (dir, file, or dangling symlink) — no overwrite
            existing_dir = root / "existing-dir"
            existing_dir.mkdir(mode=0o700)
            with self.assertRaises(SafetyStopError) as ctx_ed:
                create_backup(from_export=src, dest=existing_dir)
            self.assertEqual(ctx_ed.exception.code, "DESTINATION_ALREADY_EXISTS")

            dangling = root / "dangling-dest"
            os.symlink(root / "nonexistent-target", dangling)
            with self.assertRaises(SafetyStopError) as ctx_dl:
                create_backup(from_export=src, dest=dangling)
            self.assertEqual(ctx_dl.exception.code, "DESTINATION_ALREADY_EXISTS")

            # 6. Refuses traversal '..' and overlapping source/dest paths
            with self.assertRaises(SafetyStopError) as ctx_trav:
                create_backup(from_export=src, dest=str(root / "sub" / ".." / "escape"))
            self.assertEqual(ctx_trav.exception.code, "UNSAFE_PATH")

            for overlap_dest in (src, src / "inside"):
                with self.subTest(overlap_dest=overlap_dest):
                    with self.assertRaises(SafetyStopError) as ctx_ov:
                        create_backup(from_export=src, dest=overlap_dest)
                    self.assertEqual(ctx_ov.exception.code, "OVERLAPPING_PATHS")

            # 7. Export also refuses overlapping backup/export paths
            valid_backup = root / "valid-backup"
            create_backup(from_export=src, dest=valid_backup)
            for bad_exp in (valid_backup, valid_backup / "sub"):
                with self.assertRaises(SafetyStopError) as ctx_eo:
                    export_backup(valid_backup, dest=bad_exp)
                self.assertEqual(ctx_eo.exception.code, "OVERLAPPING_PATHS")

            # 8. No `--force` switch exists anywhere on CLI
            for argv in (
                [
                    "backup",
                    "create",
                    "--from-export",
                    str(src),
                    "--dest",
                    str(existing_dir),
                    "--force",
                    "--format",
                    "json",
                ],
                [
                    "backup",
                    "export",
                    str(valid_backup),
                    "--dest",
                    str(existing_dir),
                    "--force",
                    "--format",
                    "json",
                ],
            ):
                rc, out, _ = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["stop_code"], "INVALID_CLI_OPTIONS")
                self.assertNotIn(str(existing_dir), out)

    def test_tamper_detection_and_permission_enforcement_on_verify_and_export(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-tamper-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src = root / "src"
            (src / "DCIM").mkdir(parents=True)
            (src / "Documents").mkdir(parents=True)
            (src / "DCIM" / "a.png").write_bytes(b"AAAABBBBCCCCDDDD")
            (src / "Documents" / "b.txt").write_bytes(b"hello world\n")

            def _fresh_backup(name: str) -> Path:
                dest = root / name
                create_backup(from_export=src, dest=dest)
                return dest

            # 1. Bit-flip content tamper (same size, wrong SHA-256)
            b_hash = _fresh_backup("b-hash")
            f_a = b_hash / PAYLOAD_DIRNAME / "DCIM" / "a.png"
            f_a.write_bytes(b"AAAABBBBCCCCDDDX")
            os.chmod(f_a, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_hash)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["hash_mismatch_count"], 1)
            # Export must refuse tampered backup BEFORE creating dest
            exp_fail = root / "exp-should-not-create"
            with self.assertRaises(SafetyStopError) as ctx_e:
                export_backup(b_hash, dest=exp_fail)
            self.assertEqual(ctx_e.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertFalse(exp_fail.exists())

            # 2. Missing file tamper
            b_miss = _fresh_backup("b-miss")
            (b_miss / PAYLOAD_DIRNAME / "Documents" / "b.txt").unlink()
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_miss)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["missing_count"], 1)

            # 3. Extra unexpected file in payload & extra empty dir & extra root file
            b_extra = _fresh_backup("b-extra")
            extra_f = b_extra / PAYLOAD_DIRNAME / "DCIM" / "injected.bin"
            extra_f.write_bytes(b"evil")
            os.chmod(extra_f, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_extra)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unexpected_count"], 1)

            b_edir = _fresh_backup("b-edir")
            (b_edir / PAYLOAD_DIRNAME / "DCIM" / "extra_dir").mkdir(mode=0o700)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_edir)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unexpected_count"], 1)

            b_top = _fresh_backup("b-top")
            top_extra = b_top / "stray.txt"
            top_extra.write_bytes(b"stray")
            os.chmod(top_extra, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_top)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unexpected_count"], 1)

            # 4. Symlink planted in payload, replacing payload file (even with matching bytes), or replacing manifest
            b_sym = _fresh_backup("b-sym")
            os.symlink("/etc/hosts", b_sym / PAYLOAD_DIRNAME / "DCIM" / "link.png")
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_sym)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            unsafe_entries = ctx.exception.details["unsafe_entry_count"]
            assert isinstance(unsafe_entries, int)
            self.assertGreaterEqual(unsafe_entries, 1)

            b_sym_rep = _fresh_backup("b-sym-rep")
            mirror = root / "mirror-same-bytes.png"
            mirror.write_bytes(b"AAAABBBBCCCCDDDD")
            os.chmod(mirror, 0o600)
            target_f = b_sym_rep / PAYLOAD_DIRNAME / "DCIM" / "a.png"
            target_f.unlink()
            os.symlink(mirror, target_f)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_sym_rep)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)
            self.assertEqual(ctx.exception.details["missing_count"], 1)

            b_sym_man = _fresh_backup("b-sym-man")
            other_man = root / "outside-manifest.json"
            other_man.write_bytes((b_sym_man / MANIFEST_FILENAME).read_bytes())
            (b_sym_man / MANIFEST_FILENAME).unlink()
            os.symlink(other_man, b_sym_man / MANIFEST_FILENAME)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_sym_man)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")

            # 5. Hardlink alias (nlink > 1) and FIFO special file detected
            b_hl = _fresh_backup("b-hl")
            os.link(
                b_hl / PAYLOAD_DIRNAME / "DCIM" / "a.png", root / "outside-hardlink"
            )
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_hl)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            b_fifo = _fresh_backup("b-fifo")
            os.mkfifo(b_fifo / PAYLOAD_DIRNAME / "DCIM" / "pipe")
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_fifo)
            self.assertEqual(ctx.exception.code, "BACKUP_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            # 6. Forged empty manifest rejected
            b_empty_man = _fresh_backup("b-empty-man")
            m_data = json.loads(
                (b_empty_man / MANIFEST_FILENAME).read_text(encoding="utf-8")
            )
            m_data["files"] = []
            m_data["file_count"] = 0
            m_data["total_bytes"] = 0
            (b_empty_man / MANIFEST_FILENAME).write_text(
                json.dumps(m_data), encoding="utf-8"
            )
            os.chmod(b_empty_man / MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_empty_man)
            self.assertEqual(ctx.exception.code, "BACKUP_MANIFEST_EMPTY")

            # 7. Non-private permissions (0755 root, 0644 manifest, or 0644 payload file) rejected
            b_p1 = _fresh_backup("b-p1")
            os.chmod(b_p1, 0o755)
            try:
                with self.assertRaises(SafetyStopError) as ctx:
                    verify_backup(b_p1)
                self.assertEqual(ctx.exception.code, "BACKUP_PERMISSIONS_NOT_PRIVATE")
            finally:
                os.chmod(b_p1, 0o700)

            b_p2 = _fresh_backup("b-p2")
            os.chmod(b_p2 / MANIFEST_FILENAME, 0o644)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_p2)
            self.assertEqual(ctx.exception.code, "BACKUP_PERMISSIONS_NOT_PRIVATE")

            b_p3 = _fresh_backup("b-p3")
            os.chmod(b_p3 / PAYLOAD_DIRNAME / "DCIM" / "a.png", 0o644)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_backup(b_p3)
            self.assertEqual(ctx.exception.code, "BACKUP_PERMISSIONS_NOT_PRIVATE")

    def test_remote_inventory_script_real_sh_execution_on_synthetic_tree(self) -> None:
        """Execute _REMOTE_INVENTORY_SCRIPT under real /bin/sh with a Toybox-strict `find` wrapper.

        AOSP Android 10 (android-10.0.0_r47) and 11/12 Toybox `find.c` defines
        `NEWTOY(find, "?^HL[-HL]", ...)` and rejects `-P` with `bad arg '-P'`.
        """
        real_find = shutil.which("find")
        self.assertIsNotNone(
            real_find, "host `find` executable required for synthetic sh test"
        )
        assert real_find is not None

        self.assertNotIn("find -P", _REMOTE_INVENTORY_SCRIPT)
        self.assertNotIn(" -P ", _REMOTE_INVENTORY_SCRIPT)

        with tempfile.TemporaryDirectory(prefix="frico-sh-inv-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # Synthetic POSIX/Toybox `find` wrapper rejecting `-P` (and `-L`/`-H` audit) like Android 10-12.
            fake_bin = root / "toybox-bin"
            fake_bin.mkdir(mode=0o700)
            find_wrapper = fake_bin / "find"
            find_wrapper.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "args = sys.argv[1:]\n"
                "for arg in args:\n"
                "    if arg == '--' or not arg.startswith('-'):\n"
                "        break\n"
                "    if arg == '-P' or (len(arg) > 1 and 'P' in arg[1:]):\n"
                "        sys.stderr.write(\"find: bad arg '-P'\\n\")\n"
                "        raise SystemExit(1)\n"
                f"os.execv({real_find!r}, [{real_find!r}, *args])\n",
                encoding="utf-8",
            )
            find_wrapper.chmod(0o700)

            sh_env = dict(os.environ)
            sh_env["PATH"] = f"{fake_bin}{os.pathsep}{sh_env.get('PATH', '')}"

            # Prove the Toybox wrapper itself rejects `-P` before exercising our inventory script.
            probe_p = subprocess.run(
                ["/bin/sh", "-c", f'find -P "{root}" -maxdepth 0'],
                env=sh_env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(probe_p.returncode, 1)
            self.assertIn("bad arg '-P'", probe_p.stderr)

            fake_storage = root / "emulated0"
            (fake_storage / "DCIM" / "nested").mkdir(parents=True)
            (fake_storage / "download").mkdir(parents=True)
            (fake_storage / "Android" / "data" / "com.vr").mkdir(parents=True)

            outside_dir = root / "outside-secret-dir"
            outside_dir.mkdir(mode=0o700)
            (outside_dir / "escape.txt").write_bytes(b"MUST_NEVER_BE_TRAVERSED")

            marker = root / "PWNED_SHOULD_NOT_EXIST"
            tricky_name = "shot $(touch PWNED_SHOULD_NOT_EXIST); 'a' \"b\".png"
            (fake_storage / "DCIM" / tricky_name).write_bytes(b"SAFE-BYTES")
            (fake_storage / "DCIM" / "nested" / "inner.png").write_bytes(b"INNER")
            (fake_storage / "download" / "note.txt").write_bytes(b"DL")
            (fake_storage / "Android" / "data" / "com.vr" / "save.bin").write_bytes(
                b"EXCLUDED"
            )

            adapted_script = _REMOTE_INVENTORY_SCRIPT.replace(
                "root=/storage/emulated/0;",
                f"root={fake_storage};",
                1,
            )

            def _run_sh_inventory() -> subprocess.CompletedProcess[bytes]:
                return subprocess.run(
                    ["/bin/sh", "-c", adapted_script],
                    cwd=str(root),
                    env=sh_env,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )

            proc = _run_sh_inventory()
            self.assertEqual(
                proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace")
            )
            self.assertFalse(
                marker.exists(), "Shell metacharacters in filename must NEVER execute"
            )
            self.assertTrue(proc.stdout.endswith(b"END\x000\x000\x00OK\x00"))

            # Remap synthetic prefix back to /storage/emulated/0 to test exact parser behavior.
            remapped = proc.stdout.replace(
                str(fake_storage).encode("utf-8"),
                b"/storage/emulated/0",
            )
            entries, excluded_count, unreadable_count = (
                frico_backup._parse_remote_inventory(remapped)
            )
            self.assertEqual(excluded_count, 1)
            self.assertEqual(unreadable_count, 0)
            relpaths = [e.relpath for e in entries]
            self.assertEqual(
                relpaths,
                sorted(
                    [
                        f"DCIM/{tricky_name}",
                        "DCIM/nested/inner.png",
                        "download/note.txt",
                    ]
                ),
            )

            # 1. Symlink to a regular file inside allowlisted dir emits L -> UNSAFE_SYMLINK_OR_SPECIAL_FILE.
            sym_path = fake_storage / "DCIM" / "sym.png"
            os.symlink("/etc/hosts", sym_path)
            proc_s = _run_sh_inventory()
            sym_path.unlink()
            self.assertEqual(proc_s.returncode, 0)
            self.assertIn(b"L\x000\x000\x00", proc_s.stdout)
            with self.assertRaises(SafetyStopError) as ctx_sym:
                frico_backup._parse_remote_inventory(
                    proc_s.stdout.replace(
                        str(fake_storage).encode("utf-8"), b"/storage/emulated/0"
                    )
                )
            self.assertEqual(ctx_sym.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            # 2. Symlink to an outside directory inside allowlisted dir is NOT traversed (default find skips links) and emits L.
            dir_sym = fake_storage / "DCIM" / "linked_outside"
            os.symlink(outside_dir, dir_sym)
            proc_ds = _run_sh_inventory()
            dir_sym.unlink()
            self.assertEqual(proc_ds.returncode, 0)
            self.assertNotIn(b"escape.txt", proc_ds.stdout)
            self.assertIn(b"L\x000\x000\x00", proc_ds.stdout)
            with self.assertRaises(SafetyStopError) as ctx_dsym:
                frico_backup._parse_remote_inventory(
                    proc_ds.stdout.replace(
                        str(fake_storage).encode("utf-8"), b"/storage/emulated/0"
                    )
                )
            self.assertEqual(ctx_dsym.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            # 3. Top-level allowlisted folder as symlink emits L without descending.
            top_sym = fake_storage / "Pictures"
            os.symlink(outside_dir, top_sym)
            proc_ts = _run_sh_inventory()
            top_sym.unlink()
            self.assertEqual(proc_ts.returncode, 0)
            self.assertNotIn(b"escape.txt", proc_ts.stdout)
            with self.assertRaises(SafetyStopError) as ctx_tsym:
                frico_backup._parse_remote_inventory(
                    proc_ts.stdout.replace(
                        str(fake_storage).encode("utf-8"), b"/storage/emulated/0"
                    )
                )
            self.assertEqual(ctx_tsym.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            # 4. Non-regular special file (FIFO) inside allowlisted dir emits S -> UNSAFE_SYMLINK_OR_SPECIAL_FILE.
            fifo_path = fake_storage / "DCIM" / "fifo.pipe"
            os.mkfifo(fifo_path)
            proc_f = _run_sh_inventory()
            fifo_path.unlink()
            self.assertEqual(proc_f.returncode, 0)
            self.assertIn(b"S\x000\x000\x00", proc_f.stdout)
            with self.assertRaises(SafetyStopError) as ctx_fifo:
                frico_backup._parse_remote_inventory(
                    proc_f.stdout.replace(
                        str(fake_storage).encode("utf-8"), b"/storage/emulated/0"
                    )
                )
            self.assertEqual(ctx_fifo.exception.code, "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            # 5. Unreadable file inside allowlisted dir emits E -> unreadable_count == 1.
            if os.geteuid() != 0:
                unr_file = fake_storage / "download" / "locked.bin"
                unr_file.write_bytes(b"X")
                os.chmod(unr_file, 0o000)
                try:
                    proc_u = _run_sh_inventory()
                    self.assertEqual(proc_u.returncode, 0)
                    _, _, unr = frico_backup._parse_remote_inventory(
                        proc_u.stdout.replace(
                            str(fake_storage).encode("utf-8"), b"/storage/emulated/0"
                        )
                    )
                    self.assertEqual(unr, 1)
                finally:
                    os.chmod(unr_file, 0o600)

    def test_python_m_frico_subprocess_cli_and_option_privacy(self) -> None:
        """Exercise real `python3 -m frico backup ...` subprocess invocation with fake ADB."""
        repo_root = Path(__file__).resolve().parent.parent
        with _FakeAdbHarness() as h:
            payload = {"DCIM/SUBPROC_SECRET_99.png": b"SUBPROC-PAYLOAD-BYTES"}
            dev = _make_pico4_with_files("PA8110SUBPROC99", files=payload)
            h.write_state({"devices": [dev]})

            env = dict(os.environ)
            env["PYTHONPATH"] = str(repo_root / "src")
            bkp_dest = h.root / "subproc-backup"
            exp_dest = h.root / "subproc-export"

            for cmd_args in (
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--dest",
                    str(bkp_dest),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ],
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(bkp_dest),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ],
                ["backup", "verify", str(bkp_dest), "--format", "json"],
                [
                    "backup",
                    "export",
                    str(bkp_dest),
                    "--dest",
                    str(exp_dest),
                    "--format",
                    "json",
                ],
            ):
                if cmd_args[1] == "create":
                    h.write_state({"devices": [dev]})
                proc = subprocess.run(
                    [sys.executable, "-m", "frico", *cmd_args],
                    cwd=str(repo_root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                combined = proc.stdout + proc.stderr
                for secret in (
                    "PA8110SUBPROC99",
                    "SUBPROC_SECRET_99.png",
                    str(bkp_dest),
                    str(exp_dest),
                ):
                    self.assertNotIn(secret, combined)

            self.assertEqual(
                (exp_dest / "DCIM" / "SUBPROC_SECRET_99.png").read_bytes(),
                b"SUBPROC-PAYLOAD-BYTES",
            )

            # CLI option error privacy: raw serials and raw paths never echoed on usage error.
            for argv, secret in (
                (
                    ["backup", "plan", "--serial", "-SECRETCLI99", "--format", "json"],
                    "SECRETCLI99",
                ),
                (["backup", "create", "--usb", "--format", "json"], "unused-check"),
                (
                    [
                        "backup",
                        "create",
                        "--usb",
                        "--dest",
                        str(bkp_dest),
                        "--bogus",
                        "--format",
                        "json",
                    ],
                    str(bkp_dest),
                ),
            ):
                rc, out, err = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertNotIn(secret, out + err)
                self.assertEqual(json.loads(out)["status"], "SAFETY_STOP")

    def test_assessment_keeps_install_blocked_even_with_verified_shared_backup(
        self,
    ) -> None:
        # 1. Without verified backup: pre_install_backup_and_recovery is BLOCKED.
        report = _sample_probe_report(
            flash_locked="0",
            vbmeta_state="unlocked",
            vboot_state="orange",
            kernel_release="6.12.0-sm8250+",
        )
        assessed_no_backup = assess_probe_report(report)
        by_id = {g["gate_id"]: g for g in assessed_no_backup["gates"]}
        gate = by_id["pre_install_backup_and_recovery"]
        self.assertEqual(gate["status"], "BLOCKED")
        self.assertFalse(gate["evidence"]["shared_file_backup_verified"])
        self.assertFalse(gate["evidence"]["verifying_files_implies_install_readiness"])
        self.assertFalse(gate["evidence"]["device_installation_allowed"])
        self.assertFalse(assessed_no_backup["native_boot_ready"])
        self.assertEqual(
            assessed_no_backup["overall_status"], "BLOCKED_ON_PREREQUISITES"
        )

        # 2. Even WITH a real offline-verified backup via CLI, installation MUST remain blocked!
        with tempfile.TemporaryDirectory(prefix="frico-assess-backup-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src = root / "src"
            (src / "DCIM").mkdir(parents=True)
            (src / "DCIM" / "shot.png").write_bytes(b"IMAGE")
            backup_dir = root / "backup"
            create_backup(from_export=src, dest=backup_dir)

            rc_v, out_v, _ = _run_cli(
                ["backup", "verify", str(backup_dir), "--format", "json"]
            )
            self.assertEqual(rc_v, 0)
            verify_json_path = root / "verify.json"
            verify_json_path.write_text(out_v, encoding="utf-8")
            probe_json_path = root / "probe.json"
            probe_json_path.write_text(json.dumps(report), encoding="utf-8")

            rc_a, out_a, err_a = _run_cli(
                [
                    "assess",
                    str(probe_json_path),
                    "--backup-verify-json",
                    str(verify_json_path),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_a, 0, err_a)
            assessed_with_backup = json.loads(out_a)
            gate2 = {g["gate_id"]: g for g in assessed_with_backup["gates"]}[
                "pre_install_backup_and_recovery"
            ]
            self.assertEqual(gate2["status"], "BLOCKED")
            self.assertTrue(gate2["evidence"]["shared_file_backup_verified"])
            self.assertFalse(gate2["evidence"]["full_os_backup_available"])
            self.assertFalse(gate2["evidence"]["app_saves_and_settings_backed_up"])
            self.assertFalse(gate2["evidence"]["stock_os_recovery_path_verified"])
            self.assertFalse(
                gate2["evidence"]["verifying_files_implies_install_readiness"]
            )
            self.assertFalse(gate2["evidence"]["device_installation_allowed"])
            self.assertFalse(assessed_with_backup["native_boot_ready"])
            self.assertEqual(
                assessed_with_backup["overall_status"], "BLOCKED_ON_PREREQUISITES"
            )

            # Forged non-boolean `verified: "true"` must never be accepted.
            forged = json.loads(out_v)
            forged["verified"] = "true"
            assessed_forged = assess_probe_report(report, backup_verification=forged)
            gate_f = {g["gate_id"]: g for g in assessed_forged["gates"]}[
                "pre_install_backup_and_recovery"
            ]
            self.assertFalse(gate_f["evidence"]["shared_file_backup_verified"])
            self.assertEqual(gate_f["status"], "BLOCKED")

        # Matrix also documents the backup/recovery boundary explicitly.
        rc_m, out_m, _ = _run_cli(["matrix", "--format", "json"])
        self.assertEqual(rc_m, 0)
        entries = json.loads(out_m)["entries"]
        backup_rows = [
            e for e in entries if e["subsystem"] == "Owner Data Backup & Stock Recovery"
        ]
        self.assertEqual(len(backup_rows), 1)
        self.assertEqual(backup_rows[0]["readiness"], "HARD_BLOCKER")
        for folder in ALLOWED_SHARED_FOLDERS:
            self.assertIn(folder, backup_rows[0]["pico4_confirmed_fact"])
