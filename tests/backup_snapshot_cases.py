# SPDX-License-Identifier: MIT
"""Synthetic backup behavior regression cases."""

from collections.abc import Callable
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

from tests.backup_fixtures import (
    _run_cli,
    _write_synthetic_snapshot,
)
from tests.test_compat_and_cli import _sample_probe_report

from frico import _backup_adb
from frico.adb import SafetyStopError
from frico.backup import (
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    SNAPSHOT_REPORT_SCHEMA_VERSION,
    create_backup,
    export_shared_snapshot,
    validate_allowlisted_relpath,
    verify_backup,
    verify_shared_snapshot,
)
from frico.compat import assess_probe_report


class SharedSnapshotTests(unittest.TestCase):
    def test_verify_and_export_valid_snapshot_hidden_toplevel_android_data_obb_and_privacy(
        self,
    ) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory(prefix="frico-snap-ok-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            snap_dir = root / "private-owner-snapshot-SECRETDIR"
            export_dir = root / "private-export-DESTSECRET"
            export_dir_cli = root / "private-export-CLIDEST"

            payload = {
                ".nomedia": b"",
                "top_notes_SECRET_FILE.txt": b"TOP-LEVEL-NOTE\n",
                ".hidden_dir/.secret_cfg.json": b'{"k":"v"}\n',
                "Android/data/com.example.vrgame/files/save_slot_1.dat": b"SAVE-DATA-1234",
                "Android/obb/com.example.vrgame/main.1.obb": b"OBB-PAYLOAD-987654321",
                "CustomPrivateFolder/sub/diary_99.txt": b"PRIVATE-DIARY-BYTES",
            }
            per_file_meta = {
                rel: {
                    "category": "PrivateOpaqueCategory",
                    "transfer_source": f"opaque_adb_pull_{idx}",
                }
                for idx, rel in enumerate(sorted(payload))
            }
            extra_top = {
                "created_utc": "2026-12-23T00:00:00Z",
                "category_summary": {
                    "PrivateOpaqueCategory": {"file_count": len(payload)}
                },
                "exclusions": ["/storage/emulated/0/OpaqueExcludedSecret"],
                "target_identity": {
                    "serial": "OPAQUE_SERIAL_7777",
                    "model": "OPAQUE_MODEL_XYZ",
                },
            }
            _write_synthetic_snapshot(
                snap_dir,
                payload,
                per_file_meta=per_file_meta,
                extra_top_meta=extra_top,
            )

            expected_bytes = sum(len(v) for v in payload.values())
            forbidden_leaks = (
                str(snap_dir),
                str(export_dir),
                str(export_dir_cli),
                "SECRETDIR",
                "DESTSECRET",
                "CLIDEST",
                ".nomedia",
                "top_notes_SECRET_FILE.txt",
                ".hidden_dir",
                ".secret_cfg.json",
                "com.example.vrgame",
                "save_slot_1.dat",
                "main.1.obb",
                "CustomPrivateFolder",
                "diary_99.txt",
                "PrivateOpaqueCategory",
                "opaque_adb_pull_",
                "2026-12-23T00:00:00Z",
                "OpaqueExcludedSecret",
                "OPAQUE_SERIAL_7777",
                "OPAQUE_MODEL_XYZ",
            )

            # 1. API + CLI (JSON & text) verify-snapshot
            v_report = verify_shared_snapshot(snap_dir)
            self.assertEqual(v_report["schema_version"], SNAPSHOT_REPORT_SCHEMA_VERSION)
            self.assertEqual(
                v_report["manifest_schema_version"], SNAPSHOT_MANIFEST_SCHEMA_VERSION
            )
            self.assertEqual(v_report["operation"], "verify-snapshot")
            self.assertTrue(v_report["local_integrity_verified"])
            self.assertTrue(v_report["local_integrity"]["verified"])
            self.assertEqual(v_report["file_count"], len(payload))
            self.assertEqual(v_report["total_bytes"], expected_bytes)
            self.assertEqual(
                v_report["recorded_source_digests"]["matched_count"], len(payload)
            )
            self.assertEqual(
                v_report["recorded_source_digests"][
                    "changed_on_device_after_pull_count"
                ],
                0,
            )
            self.assertEqual(
                v_report["recorded_source_digests"]["transient_size_changed_count"], 0
            )
            self.assertTrue(
                v_report["recorded_source_digests"]["all_source_digests_matched"]
            )
            self.assertFalse(
                v_report["recorded_source_digests"]["rechecked_against_device"]
            )
            self.assertFalse(v_report["is_frico_allowlist_backup"])
            self.assertFalse(v_report["implies_install_readiness"])
            self.assertFalse(
                v_report["coverage"]["eligible_for_frico_assess_backup_gate"]
            )
            self.assertNotIn("folder_summary", v_report)
            self.assertNotIn("target_identity", v_report)
            self.assertEqual(v_report["warnings"], [])

            for fmt in ("json", "text"):
                rc, out, err = _run_cli(
                    ["backup", "verify-snapshot", str(snap_dir), "--format", fmt]
                )
                self.assertEqual(rc, 0, err)
                combined = out + err
                for secret in forbidden_leaks:
                    self.assertNotIn(secret, combined)
                if fmt == "json":
                    self.assertEqual(json.loads(out), v_report)
                else:
                    self.assertIn("Local integrity", out)
                    self.assertIn("Recorded source digests", out)
                    self.assertIn("implies_install_readiness=False", out)

            # 2. Export-snapshot (API + CLI text/json + real subprocess) with full preservation
            e_report = export_shared_snapshot(snap_dir, dest=export_dir)
            self.assertEqual(e_report["schema_version"], SNAPSHOT_REPORT_SCHEMA_VERSION)
            self.assertEqual(e_report["operation"], "export-snapshot")
            self.assertTrue(e_report["local_integrity_verified"])
            self.assertTrue(e_report["readback_verified"])
            self.assertEqual(e_report["exported_files"], len(payload))
            self.assertEqual(e_report["exported_bytes"], expected_bytes)
            self.assertFalse(e_report["device_write_attempted"])
            self.assertFalse(e_report["implies_install_readiness"])
            self.assertNotIn("folder_summary", e_report)
            self.assertFalse((export_dir / SNAPSHOT_MANIFEST_FILENAME).exists())
            self.assertEqual(stat.S_IMODE(os.lstat(export_dir).st_mode), 0o700)

            for rel, content in payload.items():
                exported_file = export_dir / rel
                self.assertEqual(exported_file.read_bytes(), content)
                self.assertEqual(stat.S_IMODE(os.lstat(exported_file).st_mode), 0o600)
                parent = exported_file.parent
                while parent != export_dir:
                    self.assertEqual(stat.S_IMODE(os.lstat(parent).st_mode), 0o700)
                    parent = parent.parent

            # Source snapshot remains completely unmodified and still verifies cleanly
            self.assertEqual(verify_shared_snapshot(snap_dir), v_report)

            # Real subprocess CLI for both verify-snapshot and export-snapshot
            env = dict(os.environ)
            env["PYTHONPATH"] = str(repo_root / "src")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for cmd_args in (
                ["backup", "verify-snapshot", str(snap_dir), "--format", "json"],
                [
                    "backup",
                    "export-snapshot",
                    str(snap_dir),
                    "--dest",
                    str(export_dir_cli),
                    "--format",
                    "text",
                ],
            ):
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
                for secret in forbidden_leaks:
                    self.assertNotIn(secret, proc.stdout + proc.stderr)
            self.assertEqual(
                (
                    export_dir_cli
                    / "Android"
                    / "obb"
                    / "com.example.vrgame"
                    / "main.1.obb"
                ).read_bytes(),
                payload["Android/obb/com.example.vrgame/main.1.obb"],
            )

    def test_snapshot_source_digest_changed_and_transient_size_warnings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-snap-warn-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            # Case A: post-pull matched, yet transient_size_changed=True must still warn
            snap_transient = root / "snap-transient"
            _write_synthetic_snapshot(
                snap_transient,
                {"DCIM/vid.mp4": b"VIDEO-BYTES", ".nomedia": b""},
                per_file_meta={
                    "DCIM/vid.mp4": {
                        "source_digest_status": "matched",
                        "source_sha256_verified": True,
                        "transient_size_changed": True,
                    },
                    ".nomedia": {
                        "source_digest_status": "matched",
                        "source_sha256_verified": True,
                        "transient_size_changed": False,
                    },
                },
            )
            vt = verify_shared_snapshot(snap_transient)
            self.assertTrue(vt["local_integrity_verified"])
            self.assertEqual(vt["recorded_source_digests"]["matched_count"], 2)
            self.assertEqual(
                vt["recorded_source_digests"]["changed_on_device_after_pull_count"], 0
            )
            self.assertEqual(
                vt["recorded_source_digests"]["transient_size_changed_count"], 1
            )
            self.assertTrue(vt["recorded_source_digests"]["all_source_digests_matched"])
            self.assertEqual(len(vt["warnings"]), 1)
            self.assertIn("transient_size_changed=true", vt["warnings"][0])
            self.assertNotIn("vid.mp4", vt["warnings"][0])

            # Case B: changed_on_device_after_pull + transient_size_changed -> local verify & export succeed with both warnings
            snap_changed = root / "snap-changed"
            _write_synthetic_snapshot(
                snap_changed,
                {
                    "Android/data/com.app/live.db": b"DB-SNAPSHOT-BYTES",
                    "notes.txt": b"STATIC-NOTE",
                },
                per_file_meta={
                    "Android/data/com.app/live.db": {
                        "source_digest_status": "changed_on_device_after_pull",
                        "source_sha256_verified": False,
                        "transient_size_changed": True,
                    },
                },
            )
            vc = verify_shared_snapshot(snap_changed)
            self.assertTrue(vc["local_integrity_verified"])
            self.assertEqual(vc["recorded_source_digests"]["matched_count"], 1)
            self.assertEqual(
                vc["recorded_source_digests"]["changed_on_device_after_pull_count"], 1
            )
            self.assertEqual(
                vc["recorded_source_digests"]["transient_size_changed_count"], 1
            )
            self.assertFalse(
                vc["recorded_source_digests"]["all_source_digests_matched"]
            )
            self.assertEqual(len(vc["warnings"]), 2)
            self.assertIn("changed_on_device_after_pull", vc["warnings"][0])
            self.assertIn("transient_size_changed=true", vc["warnings"][1])

            exp_changed = root / "exp-changed"
            rc, out, err = _run_cli(
                [
                    "backup",
                    "export-snapshot",
                    str(snap_changed),
                    "--dest",
                    str(exp_changed),
                    "--format",
                    "text",
                ]
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("changed_on_device_after_pull=1", out)
            self.assertIn("transient_size_changed=1", out)
            self.assertIn("Warnings", out)
            self.assertNotIn("live.db", out + err)
            self.assertEqual(
                (exp_changed / "Android" / "data" / "com.app" / "live.db").read_bytes(),
                b"DB-SNAPSHOT-BYTES",
            )

    def test_snapshot_zero_adb_v1_allowlist_unchanged_and_assess_rejects_snapshot_report(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-snap-iso-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            snap_dir = root / "snap"
            exp_dir = root / "exp"
            _write_synthetic_snapshot(
                snap_dir,
                {
                    ".nomedia": b"",
                    "Android/data/com.vr/save.bin": b"SAVE",
                },
            )

            # The read-only paired engine is the only subprocess; export retains descriptor custody.
            real_popen = subprocess.Popen

            def paired_engine_only(
                arguments: tuple[str, ...],
                *,
                executable: str,
                stdin: int,
                stdout: int,
                stderr: int,
                env: dict[str, str],
                pass_fds: tuple[int, ...],
            ) -> subprocess.Popen[bytes]:
                self.assertEqual(
                    arguments, ("frico-rs", "--format", "json", "device", "python-v1")
                )
                self.assertIn(len(pass_fds), (1, 3))
                self.assertEqual(executable, f"/proc/self/fd/{pass_fds[0]}")
                self.assertEqual(env, {"LC_ALL": "C"})
                for fd in pass_fds[1:]:
                    self.assertTrue(stat.S_ISDIR(os.fstat(fd).st_mode))
                return real_popen(
                    arguments,
                    executable=executable,
                    stdin=stdin,
                    stdout=stdout,
                    stderr=stderr,
                    env=env,
                    pass_fds=pass_fds,
                )

            with (
                mock.patch.object(
                    _backup_adb,
                    "ReadOnlyAdbClient",
                    side_effect=AssertionError("ADB must never be used"),
                ),
                mock.patch.object(
                    subprocess,
                    "run",
                    side_effect=AssertionError("subprocess.run forbidden"),
                ),
                mock.patch.object(
                    subprocess, "Popen", side_effect=paired_engine_only
                ) as paired_engine,
            ):
                v_rep = verify_shared_snapshot(snap_dir)
                e_rep = export_shared_snapshot(snap_dir, dest=exp_dir)
            self.assertEqual(
                [len(call.kwargs["pass_fds"]) for call in paired_engine.call_args_list],
                [1, 1, 3, 1, 3],
            )
            self.assertTrue(v_rep["local_integrity_verified"])
            self.assertTrue(e_rep["readback_verified"])

            # 2. v1 allowlist validator is NOT widened
            for non_allowlisted in (
                ".nomedia",
                "top.txt",
                "Android/data/com.vr/save.bin",
                "Android/obb/com.vr/main.obb",
                "CustomDir/file.txt",
            ):
                with (
                    self.subTest(relpath=non_allowlisted),
                    self.assertRaises(SafetyStopError),
                ):
                    validate_allowlisted_relpath(non_allowlisted)

            # 3. Standard `backup verify` refuses snapshot dir; `verify-snapshot` refuses standard v1 backup dir
            with self.assertRaises(SafetyStopError) as ctx_v1:
                verify_backup(snap_dir)
            self.assertEqual(ctx_v1.exception.code, "BACKUP_MANIFEST_MISSING")

            src_v1 = root / "v1-src"
            (src_v1 / "DCIM").mkdir(parents=True)
            (src_v1 / "DCIM" / "a.png").write_bytes(b"IMG")
            bkp_v1 = root / "v1-bkp"
            create_backup(from_export=src_v1, dest=bkp_v1)
            with self.assertRaises(SafetyStopError) as ctx_sn:
                verify_shared_snapshot(bkp_v1)
            self.assertEqual(ctx_sn.exception.code, "SNAPSHOT_MANIFEST_MISSING")

            # 4. `frico assess --backup-verify-json` NEVER treats a snapshot verify report as verified standard backup
            probe_report = _sample_probe_report(
                flash_locked="0",
                vbmeta_state="unlocked",
                vboot_state="orange",
                kernel_release="6.12.0-sm8250+",
            )
            assessed = assess_probe_report(probe_report, backup_verification=v_rep)
            gate = {g["gate_id"]: g for g in assessed["gates"]}[
                "pre_install_backup_and_recovery"
            ]
            self.assertEqual(gate["status"], "UNKNOWN")
            self.assertFalse(gate["evidence"]["shared_file_backup_verified"])
            self.assertFalse(assessed["native_boot_ready"])

            probe_file = root / "probe.json"
            probe_file.write_text(json.dumps(probe_report), encoding="utf-8")
            snap_rep_file = root / "snap-verify.json"
            snap_rep_file.write_text(json.dumps(v_rep), encoding="utf-8")
            rc_a, out_a, err_a = _run_cli(
                [
                    "assess",
                    str(probe_file),
                    "--backup-verify-json",
                    str(snap_rep_file),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_a, 0, err_a)
            cli_gate = {g["gate_id"]: g for g in json.loads(out_a)["gates"]}[
                "pre_install_backup_and_recovery"
            ]
            self.assertEqual(cli_gate["status"], "UNKNOWN")
            self.assertFalse(cli_gate["evidence"]["shared_file_backup_verified"])

    def test_snapshot_manifest_and_path_validation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-snap-inv-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            def _make_manifest_case(
                name: str, mutate: Callable[[dict[str, Any], Path], object]
            ) -> Path:
                sdir = root / name
                manifest = _write_synthetic_snapshot(sdir, {"a.txt": b"HELLO"})
                mutate(manifest, sdir)
                mpath = sdir / SNAPSHOT_MANIFEST_FILENAME
                if mpath.exists() and not mpath.is_symlink():
                    mpath.write_text(json.dumps(manifest), encoding="utf-8")
                    os.chmod(mpath, 0o600)
                return sdir

            # Schema, boundary flags, empty files, totals, and digest status checks
            bad_cases: list[
                tuple[str, Callable[[dict[str, Any], Path], object], str]
            ] = [
                (
                    "bad-schema",
                    lambda m, _d: m.__setitem__(
                        "schema_version", "frico.backup.manifest.v1"
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-payload-root",
                    lambda m, _d: m.__setitem__("payload_root", "data"),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-source-root",
                    lambda m, _d: m.__setitem__("source_root", "/data/data"),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-full-os",
                    lambda m, _d: m.__setitem__(
                        "full_os_or_internal_data_backup", True
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-allowlist-flag",
                    lambda m, _d: m.__setitem__("is_frico_allowlist_backup", True),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-install-flag",
                    lambda m, _d: m.__setitem__("implies_install_readiness", True),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-bool-flag-int",
                    lambda m, _d: m.__setitem__("implies_install_readiness", 0),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "empty-files",
                    lambda m, _d: (
                        m.__setitem__("files", []),
                        m.__setitem__("file_count", 0),
                        m.__setitem__("total_bytes", 0),
                    ),
                    "SNAPSHOT_MANIFEST_EMPTY",
                ),
                (
                    "bad-count",
                    lambda m, _d: m.__setitem__("file_count", 2),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-count-bool",
                    lambda m, _d: m.__setitem__("file_count", True),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-total-bytes",
                    lambda m, _d: m.__setitem__("total_bytes", 999),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-size-neg",
                    lambda m, _d: m["files"][0].__setitem__("size", -1),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-size-bool",
                    lambda m, _d: m["files"][0].__setitem__("size", True),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-sha-upper",
                    lambda m, _d: m["files"][0].__setitem__("sha256", "A" * 64),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-sha-short",
                    lambda m, _d: m["files"][0].__setitem__("sha256", "abcd"),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-status-unknown",
                    lambda m, _d: m["files"][0].__setitem__(
                        "source_digest_status", "skipped"
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-status-matched-false",
                    lambda m, _d: m["files"][0].__setitem__(
                        "source_sha256_verified", False
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-status-changed-true",
                    lambda m, _d: m["files"][0].__setitem__(
                        "source_digest_status", "changed_on_device_after_pull"
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-transient-str",
                    lambda m, _d: m["files"][0].__setitem__(
                        "transient_size_changed", "true"
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-transient-int",
                    lambda m, _d: m["files"][0].__setitem__(
                        "transient_size_changed", 1
                    ),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
                (
                    "bad-missing-field",
                    lambda m, _d: m["files"][0].pop("source_digest_status"),
                    "SNAPSHOT_MANIFEST_INVALID",
                ),
            ]
            for name, mutator, expected_code in bad_cases:
                with self.subTest(case=name):
                    sdir = _make_manifest_case(name, mutator)
                    with self.assertRaises(SafetyStopError) as ctx:
                        verify_shared_snapshot(sdir)
                    self.assertEqual(ctx.exception.code, expected_code)

            # Unsafe relpaths: traversal, absolute, trailing slash, backslash, empty segment, control/bidi, depth, segment len
            for idx, bad_rel in enumerate(
                (
                    "",
                    "../escape.txt",
                    "a/../b.txt",
                    "a/./b.txt",
                    ".",
                    "..",
                    "/etc/passwd",
                    "dir/",
                    "a\\b.txt",
                    "a//b.txt",
                    "bad\nname.txt",
                    "bad\x00name.txt",
                    "bidi\u202ename.txt",
                    "/".join(f"d{i}" for i in range(33)),
                    "x" * 256,
                )
            ):
                with self.subTest(bad_rel=bad_rel):
                    sdir = _make_manifest_case(
                        f"bad-rel-{idx}",
                        lambda m, _d, r=bad_rel: m["files"][0].__setitem__(
                            "relpath", r
                        ),
                    )
                    with self.assertRaises(SafetyStopError) as ctx:
                        verify_shared_snapshot(sdir)
                    self.assertEqual(ctx.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # Duplicate relpath & prefix collision (both orders)
            def _dup_case(m: dict[str, Any], _d: Path) -> None:
                rec = dict(m["files"][0])
                m["files"] = [rec, dict(rec)]
                m["file_count"] = 2
                m["total_bytes"] = rec["size"] * 2

            with self.assertRaises(SafetyStopError) as ctx_dup:
                verify_shared_snapshot(_make_manifest_case("dup-rel", _dup_case))
            self.assertEqual(ctx_dup.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            for order_name, pair in (
                ("prefix-file-first", ("foo", "foo/bar.txt")),
                ("prefix-nested-first", ("foo/bar.txt", "foo")),
            ):

                def _prefix_case(
                    m: dict[str, Any], _d: Path, p: tuple[str, str] = pair
                ) -> None:
                    base = dict(m["files"][0])
                    r1 = dict(base, relpath=p[0])
                    r2 = dict(base, relpath=p[1])
                    m["files"] = [r1, r2]
                    m["file_count"] = 2
                    m["total_bytes"] = base["size"] * 2

                with self.assertRaises(SafetyStopError) as ctx_pfx:
                    verify_shared_snapshot(
                        _make_manifest_case(order_name, _prefix_case)
                    )
                self.assertEqual(ctx_pfx.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # Corrupt JSON / empty manifest file
            s_corrupt = root / "corrupt-json"
            _write_synthetic_snapshot(s_corrupt, {"a.txt": b"A"})
            (s_corrupt / SNAPSHOT_MANIFEST_FILENAME).write_text(
                "{not-json", encoding="utf-8"
            )
            os.chmod(s_corrupt / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_cj:
                verify_shared_snapshot(s_corrupt)
            self.assertEqual(ctx_cj.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            s_empty_file = root / "empty-manifest-bytes"
            _write_synthetic_snapshot(s_empty_file, {"a.txt": b"A"})
            (s_empty_file / SNAPSHOT_MANIFEST_FILENAME).write_bytes(b"")
            os.chmod(s_empty_file / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_ef:
                verify_shared_snapshot(s_empty_file)
            self.assertEqual(ctx_ef.exception.code, "SNAPSHOT_MANIFEST_INVALID")
