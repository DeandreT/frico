# SPDX-License-Identifier: MIT
"""Synthetic backup behavior regression cases."""

import errno
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.backup_fixtures import (
    _run_cli,
    _write_synthetic_snapshot,
)

from frico import backup as frico_backup
from frico.adb import SafetyStopError
from frico.backup import (
    MANIFEST_FILENAME,
    PAYLOAD_DIRNAME,
    SNAPSHOT_MANIFEST_FILENAME,
    create_backup,
    export_backup,
    export_shared_snapshot,
    verify_backup,
    verify_shared_snapshot,
)


class SharedSnapshotFailureTests(unittest.TestCase):
    def test_snapshot_tamper_fifo_manifest_symlinks_hardlinks_permissions_and_dest_guards(
        self,
    ) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="frico-snap-sec-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            base_files = {
                ".nomedia": b"",
                "Android/data/com.app/save.bin": b"SAVE-CONTENT-ABCD",
            }

            def _fresh_snap(name: str) -> Path:
                s = root / name
                _write_synthetic_snapshot(s, base_files)
                return s

            # 1. FIFO manifest must fail closed immediately without blocking!
            s_fifo_man = _fresh_snap("snap-fifo-manifest")
            (s_fifo_man / SNAPSHOT_MANIFEST_FILENAME).unlink()
            os.mkfifo(s_fifo_man / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_fifo_man)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            # 2. Symlink manifest, hardlinked manifest, and directory manifest
            s_sym_man = _fresh_snap("snap-sym-manifest")
            ext_man = root / "ext-snap-manifest.json"
            ext_man.write_bytes((s_sym_man / SNAPSHOT_MANIFEST_FILENAME).read_bytes())
            os.chmod(ext_man, 0o600)
            (s_sym_man / SNAPSHOT_MANIFEST_FILENAME).unlink()
            os.symlink(ext_man, s_sym_man / SNAPSHOT_MANIFEST_FILENAME)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_sym_man)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")

            s_hl_man = _fresh_snap("snap-hl-manifest")
            os.link(
                s_hl_man / SNAPSHOT_MANIFEST_FILENAME,
                root / "hardlink-snap-manifest.json",
            )
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_hl_man)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")

            s_dir_man = _fresh_snap("snap-dir-manifest")
            (s_dir_man / SNAPSHOT_MANIFEST_FILENAME).unlink()
            (s_dir_man / SNAPSHOT_MANIFEST_FILENAME).mkdir(mode=0o700)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_dir_man)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")

            # 3. Hash mismatch, size mismatch, missing file, extra payload file, extra top-level file, missing/symlink files/
            s_hash = _fresh_snap("snap-hash")
            f_save = (
                s_hash / PAYLOAD_DIRNAME / "Android" / "data" / "com.app" / "save.bin"
            )
            f_save.write_bytes(b"SAVE-CONTENT-ABCX")
            os.chmod(f_save, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_hash)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["hash_mismatch_count"], 1)
            # Export refuses tampered snapshot BEFORE touching destination
            no_dest = root / "must-not-exist"
            with self.assertRaises(SafetyStopError) as ctx_e:
                export_shared_snapshot(s_hash, dest=no_dest)
            self.assertEqual(ctx_e.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertFalse(no_dest.exists())

            s_size = _fresh_snap("snap-size")
            f_sz = (
                s_size / PAYLOAD_DIRNAME / "Android" / "data" / "com.app" / "save.bin"
            )
            f_sz.write_bytes(b"SHORT")
            os.chmod(f_sz, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_size)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["size_mismatch_count"], 1)

            s_miss = _fresh_snap("snap-miss")
            (s_miss / PAYLOAD_DIRNAME / ".nomedia").unlink()
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_miss)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["missing_count"], 1)

            s_extra = _fresh_snap("snap-extra")
            ex = s_extra / PAYLOAD_DIRNAME / "stray.bin"
            ex.write_bytes(b"EXTRA")
            os.chmod(ex, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_extra)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unexpected_count"], 1)

            s_top = _fresh_snap("snap-top-extra")
            top_ex = s_top / "notes.txt"
            top_ex.write_bytes(b"STRAY-TOP")
            os.chmod(top_ex, 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_top)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unexpected_count"], 1)

            s_no_files = _fresh_snap("snap-no-files")
            shutil.rmtree(s_no_files / PAYLOAD_DIRNAME)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_no_files)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["missing_count"], len(base_files))

            s_sym_files = _fresh_snap("snap-sym-files")
            alt_files = root / "alt-files-dir"
            shutil.move(str(s_sym_files / PAYLOAD_DIRNAME), str(alt_files))
            os.symlink(alt_files, s_sym_files / PAYLOAD_DIRNAME)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_sym_files)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            # 4. Payload symlink, hardlink, and FIFO
            s_psym = _fresh_snap("snap-payload-sym")
            os.symlink("/etc/hosts", s_psym / PAYLOAD_DIRNAME / "evil.lnk")
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_psym)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            s_phl = _fresh_snap("snap-payload-hl")
            os.link(
                s_phl / PAYLOAD_DIRNAME / "Android" / "data" / "com.app" / "save.bin",
                root / "outside-snap-hl",
            )
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_phl)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            s_pfifo = _fresh_snap("snap-payload-fifo")
            os.mkfifo(s_pfifo / PAYLOAD_DIRNAME / "pipe.fifo", 0o600)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(s_pfifo)
            self.assertEqual(ctx.exception.code, "SNAPSHOT_TAMPER_DETECTED")
            self.assertEqual(ctx.exception.details["unsafe_entry_count"], 1)

            # 5. Non-private permissions on root, manifest, files/, nested dir, or payload file
            for perm_name, target_fn, bad_mode in (
                ("perm-root", lambda s: s, 0o755),
                ("perm-manifest", lambda s: s / SNAPSHOT_MANIFEST_FILENAME, 0o644),
                ("perm-files-dir", lambda s: s / PAYLOAD_DIRNAME, 0o755),
                ("perm-nested-dir", lambda s: s / PAYLOAD_DIRNAME / "Android", 0o755),
                (
                    "perm-payload-file",
                    lambda s: s / PAYLOAD_DIRNAME / ".nomedia",
                    0o644,
                ),
            ):
                with self.subTest(perm_case=perm_name):
                    sp = _fresh_snap(perm_name)
                    target = target_fn(sp)
                    os.chmod(target, bad_mode)
                    try:
                        with self.assertRaises(SafetyStopError) as ctx:
                            verify_shared_snapshot(sp)
                        self.assertEqual(
                            ctx.exception.code, "SNAPSHOT_PERMISSIONS_NOT_PRIVATE"
                        )
                        permission_issues = ctx.exception.details[
                            "permission_issue_count"
                        ]
                        assert isinstance(permission_issues, int)
                        self.assertGreaterEqual(permission_issues, 1)
                    finally:
                        os.chmod(target, 0o700 if target.is_dir() else 0o600)

            # 6. Export destination safety: existing, overlapping (both directions), symlink snapshot root,
            # inside repo, symlink parent, world-writable parent, CLI error privacy
            s_ok = _fresh_snap("snap-valid-for-dest-checks")
            sym_snap = root / "sym-snapshot-root"
            os.symlink(s_ok, sym_snap)
            with self.assertRaises(SafetyStopError) as ctx:
                verify_shared_snapshot(sym_snap)
            self.assertEqual(ctx.exception.code, "SYMLINK_PATH_REFUSED")

            nested_parent = root / "outer-container"
            nested_parent.mkdir(mode=0o700)
            nested_snap = nested_parent / "inner-snap"
            _write_synthetic_snapshot(nested_snap, base_files)
            with self.assertRaises(SafetyStopError) as ctx:
                export_shared_snapshot(nested_snap, dest=nested_parent)
            self.assertEqual(ctx.exception.code, "OVERLAPPING_PATHS")

            # CLI error privacy: tampering error never leaks raw secret snapshot path in text or JSON
            s_secret_err = _fresh_snap("SECRET_ERR_SNAP_999")
            (s_secret_err / PAYLOAD_DIRNAME / ".nomedia").unlink()
            for fmt in ("json", "text"):
                rc_err, out_err, stderr_err = _run_cli(
                    ["backup", "verify-snapshot", str(s_secret_err), "--format", fmt]
                )
                self.assertEqual(rc_err, 2)
                self.assertNotIn("SECRET_ERR_SNAP_999", out_err + stderr_err)
                self.assertNotIn(str(s_secret_err), out_err + stderr_err)
                if fmt == "json":
                    err_obj = json.loads(out_err)
                    self.assertEqual(err_obj["stop_code"], "SNAPSHOT_TAMPER_DETECTED")
                    self.assertEqual(err_obj["details"]["missing_count"], 1)

            existing = root / "already-exists"
            existing.mkdir(mode=0o700)
            with self.assertRaises(SafetyStopError) as ctx:
                export_shared_snapshot(s_ok, dest=existing)
            self.assertEqual(ctx.exception.code, "DESTINATION_ALREADY_EXISTS")

            dangling = root / "dangling-dest"
            os.symlink(root / "does-not-exist", dangling)
            with self.assertRaises(SafetyStopError) as ctx:
                export_shared_snapshot(s_ok, dest=dangling)
            self.assertEqual(ctx.exception.code, "DESTINATION_ALREADY_EXISTS")

            for bad_overlap in (s_ok, s_ok / "sub-export"):
                with self.assertRaises(SafetyStopError) as ctx:
                    export_shared_snapshot(s_ok, dest=bad_overlap)
                self.assertEqual(ctx.exception.code, "OVERLAPPING_PATHS")

            with self.assertRaises(SafetyStopError) as ctx:
                export_shared_snapshot(s_ok, dest=repo_root / "should-never-exist-snap")
            self.assertEqual(ctx.exception.code, "PATH_INSIDE_PROJECT_REPO")

            sym_parent = root / "sym-parent-snap"
            os.symlink(existing, sym_parent)
            with self.assertRaises(SafetyStopError) as ctx:
                export_shared_snapshot(s_ok, dest=sym_parent / "out")
            self.assertEqual(ctx.exception.code, "SYMLINK_PATH_REFUSED")

            ww_parent = root / "ww-parent-snap"
            ww_parent.mkdir()
            os.chmod(ww_parent, 0o777)
            try:
                with self.assertRaises(SafetyStopError) as ctx:
                    export_shared_snapshot(s_ok, dest=ww_parent / "out")
                self.assertEqual(ctx.exception.code, "UNSAFE_PARENT_PERMISSIONS")
            finally:
                os.chmod(ww_parent, 0o700)

            # CLI option error privacy on export-snapshot (missing --dest, unknown --force)
            for argv, secret in (
                (
                    ["backup", "export-snapshot", str(s_ok), "--format", "json"],
                    str(s_ok),
                ),
                (
                    [
                        "backup",
                        "export-snapshot",
                        str(s_ok),
                        "--dest",
                        str(existing),
                        "--force",
                        "--format",
                        "json",
                    ],
                    str(existing),
                ),
            ):
                rc, out, err = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertNotIn(secret, out + err)
                self.assertEqual(json.loads(out)["status"], "SAFETY_STOP")

            # 7. Rollback removes partial export destination on readback verification failure
            rb_dest = root / "rollback-dest"
            real_fsync = os.fsync

            def corrupt_before_readback(fd: int) -> None:
                if os.fstat(fd).st_ino == rb_dest.stat().st_ino:
                    file = next(
                        path
                        for path in rb_dest.rglob("*")
                        if path.is_file() and path.stat().st_size
                    )
                    contents = file.read_bytes()
                    file.write_bytes(bytes([contents[0] ^ 1]) + contents[1:])
                real_fsync(fd)

            with (
                mock.patch.object(os, "fsync", side_effect=corrupt_before_readback),
                self.assertRaises(SafetyStopError) as ctx_rb,
            ):
                export_shared_snapshot(s_ok, dest=rb_dest)
            self.assertEqual(ctx_rb.exception.code, "EXPORT_VERIFICATION_FAILED")
            self.assertEqual(ctx_rb.exception.details["hash_mismatch_count"], 1)
            self.assertFalse(os.path.lexists(rb_dest))
            # Source snapshot still intact after failed export rollback
            self.assertTrue(verify_shared_snapshot(s_ok)["local_integrity_verified"])

    def test_snapshot_common_names_and_relative_cli_paths_succeed_without_false_leak_stop(
        self,
    ) -> None:
        """Regression for finding (1): ordinary names colliding with fixed report keys and relative paths work."""
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="frico-snap-common-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            snap_dir = root / "snapshot"
            export_dir = root / "export"

            payload = {
                "a": b"ONE-LETTER-FILE",
                "files": b"TOP-LEVEL-NAMED-FILES",
                "0": b"ZERO-NAMED-FILE",
                "true": b"BOOL-NAMED-FILE",
                "storage/emulated/0": b"NESTED-STORAGE-FILE",
                "UNIQUE_PRIV_FILE_888.dat": b"PRIVATE-BYTES",
            }
            _write_synthetic_snapshot(
                snap_dir,
                payload,
                extra_top_meta={
                    "target_identity": {"serial": "UNIQUE_OPAQUE_SECRET_888"}
                },
                per_file_meta={"a": {"category": "UNIQUE_OPAQUE_CAT_888"}},
            )

            # Direct API with absolute paths
            v_abs = verify_shared_snapshot(snap_dir)
            self.assertTrue(v_abs["local_integrity_verified"])
            self.assertEqual(v_abs["file_count"], len(payload))

            # Real subprocess CLI with relative paths `snapshot` and `--dest export`
            env = dict(os.environ)
            env["PYTHONPATH"] = str(repo_root / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for cmd_args in (
                ["backup", "verify-snapshot", "snapshot", "--format", "json"],
                ["backup", "verify-snapshot", "snapshot", "--format", "text"],
                [
                    "backup",
                    "export-snapshot",
                    "snapshot",
                    "--dest",
                    "export",
                    "--format",
                    "json",
                ],
            ):
                proc = subprocess.run(
                    [sys.executable, "-m", "frico", *cmd_args],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                combined = proc.stdout + proc.stderr
                for secret in (
                    str(root),
                    "UNIQUE_PRIV_FILE_888.dat",
                    "UNIQUE_OPAQUE_SECRET_888",
                    "UNIQUE_OPAQUE_CAT_888",
                ):
                    self.assertNotIn(secret, combined)

            for rel, content in payload.items():
                self.assertEqual((export_dir / rel).read_bytes(), content)
                self.assertEqual(
                    stat.S_IMODE(os.lstat(export_dir / rel).st_mode), 0o600
                )

    def test_export_late_report_failure_cleans_up_dest_and_preserves_original(
        self,
    ) -> None:
        """Regression for finding (2): late report/privacy error cleans up fresh dest in both v1 and snapshot export."""
        with tempfile.TemporaryDirectory(prefix="frico-late-cleanup-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # 1. Standard v1 export_backup late _assert_no_private_leak failure
            v1_src = root / "v1-src"
            (v1_src / "DCIM").mkdir(parents=True)
            (v1_src / "DCIM" / "pic.jpg").write_bytes(b"V1-JPG-BYTES")
            v1_bkp = root / "v1-bkp"
            create_backup(from_export=v1_src, dest=v1_bkp)
            v1_exp = root / "v1-exp"

            with mock.patch.object(
                frico_backup,
                "_assert_no_private_leak",
                side_effect=SafetyStopError(
                    code="REDACTION_INVARIANT_VIOLATION",
                    reason="Simulated late leak failure.",
                    remediation="Abort cleanly.",
                ),
            ):
                rc, out, _err = _run_cli(
                    [
                        "backup",
                        "export",
                        str(v1_bkp),
                        "--dest",
                        str(v1_exp),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(
                json.loads(out)["stop_code"], "REDACTION_INVARIANT_VIOLATION"
            )
            self.assertFalse(
                os.path.lexists(v1_exp),
                "v1 export must remove dest on late report failure",
            )
            # Retry into the same destination succeeds cleanly and original backup is intact
            retry_v1 = export_backup(v1_bkp, dest=v1_exp)
            self.assertTrue(retry_v1["readback_verified"])
            self.assertTrue(verify_backup(v1_bkp)["verified"])

            # 2. Snapshot export_shared_snapshot late report-builder failure
            snap_dir = root / "snap-orig"
            _write_synthetic_snapshot(snap_dir, {"a.txt": b"SNAP-ORIG-BYTES"})
            snap_exp = root / "snap-exp"

            with mock.patch.object(
                frico_backup,
                "_build_snapshot_report",
                side_effect=SafetyStopError(
                    code="SIMULATED_LATE_REPORT_ERROR",
                    reason="Simulated late snapshot report failure.",
                    remediation="Abort cleanly.",
                ),
            ):
                rc_s, out_s, _err_s = _run_cli(
                    [
                        "backup",
                        "export-snapshot",
                        str(snap_dir),
                        "--dest",
                        str(snap_exp),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_s, 2)
            self.assertEqual(
                json.loads(out_s)["stop_code"], "SIMULATED_LATE_REPORT_ERROR"
            )
            self.assertFalse(
                os.path.lexists(snap_exp),
                "snapshot export must remove dest on late report failure",
            )
            # Retry into the same destination succeeds cleanly and original snapshot is intact
            retry_snap = export_shared_snapshot(snap_dir, dest=snap_exp)
            self.assertTrue(retry_snap["readback_verified"])
            self.assertTrue(
                verify_shared_snapshot(snap_dir)["local_integrity_verified"]
            )
            self.assertEqual(
                (snap_dir / PAYLOAD_DIRNAME / "a.txt").read_bytes(), b"SNAP-ORIG-BYTES"
            )

    def test_oversized_json_int_deep_nesting_and_midstream_read_oserror_fail_closed(
        self,
    ) -> None:
        """Regression for finding (3): 5000-digit ints, deep JSON nesting, and mid-stream read OSError."""
        with tempfile.TemporaryDirectory(prefix="frico-json-eio-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # Build valid v1 backup and snapshot bases
            v1_src = root / "v1-src"
            (v1_src / "DCIM").mkdir(parents=True)
            (v1_src / "DCIM" / "img.bin").write_bytes(b"V1-DATA")
            v1_big = root / "v1-big-int"
            create_backup(from_export=v1_src, dest=v1_big)
            v1_nest = root / "v1-deep-nest"
            create_backup(from_export=v1_src, dest=v1_nest)

            snap_big = root / "snap-big-int"
            _write_synthetic_snapshot(snap_big, {"a.bin": b"SNAP-DATA"})
            snap_nest = root / "snap-deep-nest"
            _write_synthetic_snapshot(snap_nest, {"a.bin": b"SNAP-DATA"})
            snap_ok = root / "snap-eio"
            _write_synthetic_snapshot(snap_ok, {"a.bin": b"SNAP-DATA"})

            # 1. 5000-digit integer in JSON (triggers ValueError in Python 3.11+ int_max_str_digits)
            big_json = '{"schema_version":"x","huge":' + ("9" * 5000) + "}"
            (v1_big / MANIFEST_FILENAME).write_text(big_json, encoding="utf-8")
            os.chmod(v1_big / MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_vb:
                verify_backup(v1_big)
            self.assertEqual(ctx_vb.exception.code, "BACKUP_MANIFEST_INVALID")

            (snap_big / SNAPSHOT_MANIFEST_FILENAME).write_text(
                big_json, encoding="utf-8"
            )
            os.chmod(snap_big / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_sb:
                verify_shared_snapshot(snap_big)
            self.assertEqual(ctx_sb.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # 2. Deeply nested JSON (triggers RecursionError)
            deep_json = ("[" * 2500) + ("]" * 2500)
            (v1_nest / MANIFEST_FILENAME).write_text(deep_json, encoding="utf-8")
            os.chmod(v1_nest / MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_vn:
                verify_backup(v1_nest)
            self.assertEqual(ctx_vn.exception.code, "BACKUP_MANIFEST_INVALID")

            (snap_nest / SNAPSHOT_MANIFEST_FILENAME).write_text(
                deep_json, encoding="utf-8"
            )
            os.chmod(snap_nest / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_sn:
                verify_shared_snapshot(snap_nest)
            self.assertEqual(ctx_sn.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # Mid-stream I/O in the descriptor-owned export manifest reader remains fail-closed.
            manifest_eio = root / "manifest-eio"
            with (
                mock.patch.object(
                    frico_backup.os,
                    "read",
                    side_effect=OSError(
                        errno.EIO, "simulated EIO on /secret/device/path"
                    ),
                ),
                self.assertRaises(SafetyStopError) as ctx_me,
            ):
                export_shared_snapshot(snap_ok, dest=manifest_eio)
            self.assertEqual(ctx_me.exception.code, "SNAPSHOT_MANIFEST_UNREADABLE")
            self.assertNotIn("/secret/device/path", ctx_me.exception.reason)
            self.assertFalse(manifest_eio.exists())

            # 4. Mid-stream read OSError during export copy -> safe generic error + clean rollback
            exp_eio = root / "exp-eio"
            real_read = os.read
            source_files = {
                (info.st_dev, info.st_ino)
                for path in (snap_ok / "files").rglob("*")
                if path.is_file()
                for info in (path.stat(),)
            }

            def _fail_on_export_copy_read(fd: int, n: int) -> bytes:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) in source_files:
                    raise OSError(errno.EIO, "simulated EIO on /secret/copy/path")
                return real_read(fd, n)

            with (
                mock.patch.object(
                    frico_backup.os, "read", side_effect=_fail_on_export_copy_read
                ),
                self.assertRaises(SafetyStopError) as ctx_ce,
            ):
                export_shared_snapshot(snap_ok, dest=exp_eio)
            self.assertEqual(ctx_ce.exception.code, "SOURCE_READ_FAILED")
            self.assertNotIn("/secret/copy/path", ctx_ce.exception.reason)
            self.assertFalse(os.path.lexists(exp_eio))
            self.assertTrue(verify_shared_snapshot(snap_ok)["local_integrity_verified"])
