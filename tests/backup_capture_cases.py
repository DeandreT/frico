# SPDX-License-Identifier: MIT
"""Synthetic backup behavior regression cases."""

import errno
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from tests.backup_fixtures import (
    _FakeAdbHarness,
    _make_pico4_with_files,
    _run_cli,
    _sha256,
)

from frico import backup as frico_backup
from frico.adb import SafetyStopError
from frico.backup import (
    _REMOTE_INVENTORY_SCRIPT,
    BACKUP_MANIFEST_SCHEMA_VERSION,
    BACKUP_REPORT_SCHEMA_VERSION,
    MANIFEST_FILENAME,
    PAYLOAD_DIRNAME,
    create_backup,
)


class BackupCaptureTests(unittest.TestCase):
    def test_positive_usb_cli_plan_create_verify_export_privacy_and_permissions(
        self,
    ) -> None:
        secret_serial = "PA8110SECRET99"
        synthetic_files = {
            "DCIM/SUPER_PRIVATE_SHOT_777.png": b"\x89PNG\r\n\x1a\n" + os.urandom(200),
            "Pictures/Screenshots/shot $(id); 'a' \"b\".png": b"METACHAR-SAFE-"
            + os.urandom(96),
            "Movies/rec.mp4": b"MP4DATA-" + os.urandom(300),
            "Recordings/clip.wav": b"RIFF" + os.urandom(64),
            "Documents/empty.txt": b"",
            "Download/doc.pdf": b"%PDF-1.7" + os.urandom(80),
            "download/pico_doc.txt": b"PICO-DOC-LOWERCASE-DOWNLOAD\n",
            "Music/sample.mp3": b"ID3" + os.urandom(48),
        }

        with _FakeAdbHarness() as h:
            dev = _make_pico4_with_files(
                secret_serial,
                files=synthetic_files,
                extra_records=[["X", 0, 0, "EXCLUDED"], ["X", 0, 0, "EXCLUDED"]],
            )
            h.write_state({"devices": [dev]})
            os.environ["ANDROID_SERIAL"] = "AMBIENT_LEAK_SERIAL"

            backup_dest = h.root / "private-backup-01"
            export_dest = h.root / "private-export-01"

            # 1. Dry-run plan via CLI (--usb + --dest read-only preflight, JSON and text).
            rc_plan, out_plan, err_plan = _run_cli(
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--dest",
                    str(backup_dest),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_plan, 0, err_plan)
            self.assertFalse(backup_dest.exists(), "plan must never create destination")
            plan_json = json.loads(out_plan)
            self.assertEqual(plan_json["schema_version"], BACKUP_REPORT_SCHEMA_VERSION)
            self.assertTrue(plan_json["dry_run"])
            self.assertTrue(plan_json["ready_for_backup"])
            self.assertEqual(plan_json["file_count"], len(synthetic_files))
            self.assertEqual(
                plan_json["total_bytes"], sum(len(b) for b in synthetic_files.values())
            )
            self.assertEqual(plan_json["excluded_top_level_count"], 2)
            self.assertEqual(plan_json["unreadable_count"], 0)
            self.assertFalse(plan_json["coverage"]["full_os_backup"])
            self.assertFalse(plan_json["coverage"]["app_save_backup"])
            self.assertFalse(plan_json["coverage"]["supports_stock_os_rollback"])
            self.assertFalse(
                plan_json["coverage"]["fixed_pico_media_layout_guaranteed"]
            )
            self.assertFalse(plan_json["implies_install_readiness"])
            self.assertTrue(plan_json["destination_preflight"]["disk_space_sufficient"])

            # Text output for plan also succeeds and preserves privacy.
            rc_ptxt, out_ptxt, err_ptxt = _run_cli(
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "text",
                ]
            )
            self.assertEqual(rc_ptxt, 0, err_ptxt)
            self.assertIn("partial_owner_shared_files_only", out_ptxt)
            self.assertIn("implies_install_readiness=False", out_ptxt)

            # 2. Create verified backup via CLI (--serial path).
            h.write_state({"devices": [dev]})
            rc_create, out_create, err_create = _run_cli(
                [
                    "backup",
                    "create",
                    "--serial",
                    secret_serial,
                    "--dest",
                    str(backup_dest),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_create, 0, err_create)
            create_json = json.loads(out_create)
            self.assertTrue(create_json["verified"])
            self.assertTrue(create_json["readback_verified"])
            self.assertEqual(create_json["file_count"], len(synthetic_files))
            self.assertFalse(create_json["implies_install_readiness"])
            self.assertEqual(create_json["destination_permissions"], "0700")
            self.assertEqual(create_json["manifest_permissions"], "0600")

            # Verify ADB call discipline: never interpolated filenames into `adb shell`,
            # never invoked `adb backup`, `adb push`, `adb root`, or `/dev/block`.
            adb_log = h.read_log()
            shell_cmds = [c for c in adb_log if "shell" in c]
            pull_cmds = [c for c in adb_log if "pull" in c]
            self.assertEqual(len(pull_cmds), len(synthetic_files))
            for cmd in adb_log:
                joined = " ".join(cmd)
                self.assertNotIn("backup", cmd)
                self.assertNotIn("push", cmd)
                self.assertNotIn("root", cmd)
                self.assertNotIn("/dev/block", joined)
                self.assertNotIn("Android/data", joined)
            inv_shell_cmds = [
                c
                for c in shell_cmds
                if len(c) == 5 and c[2] == "shell" and c[3] == "-T"
            ]
            self.assertEqual(
                len(inv_shell_cmds),
                2,
                "expected pre- and post-pull `adb shell -T` inventory calls",
            )
            for scmd in inv_shell_cmds:
                self.assertEqual(
                    scmd, ["-s", secret_serial, "shell", "-T", _REMOTE_INVENTORY_SCRIPT]
                )
                self.assertNotIn("find -P", scmd[4])
                self.assertNotIn(" -P ", scmd[4])
                self.assertNotIn("SUPER_PRIVATE_SHOT_777.png", scmd[4])
                self.assertNotIn("$(id)", scmd[4])

            # Check strict private permissions on root, manifest, subdirs, and payload files.
            self.assertEqual(stat.S_IMODE(os.lstat(backup_dest).st_mode), 0o700)
            manifest_path = backup_dest / MANIFEST_FILENAME
            self.assertEqual(stat.S_IMODE(os.lstat(manifest_path).st_mode), 0o600)
            self.assertFalse((backup_dest / ".frico-staging").exists())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], BACKUP_MANIFEST_SCHEMA_VERSION)
            self.assertEqual(manifest["file_count"], len(synthetic_files))
            manifest_text = manifest_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_serial, manifest_text)
            self.assertNotIn(str(backup_dest), manifest_text)
            manifest_by_rel = {e["relpath"]: e for e in manifest["files"]}
            for rel, expected_bytes in synthetic_files.items():
                self.assertIn(rel, manifest_by_rel)
                self.assertEqual(manifest_by_rel[rel]["size"], len(expected_bytes))
                self.assertEqual(
                    manifest_by_rel[rel]["sha256"], _sha256(expected_bytes)
                )
                f_path = backup_dest / PAYLOAD_DIRNAME / rel
                self.assertEqual(stat.S_IMODE(os.lstat(f_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.lstat(f_path.parent).st_mode), 0o700)

            # 3. Offline verify via CLI.
            rc_ver, out_ver, err_ver = _run_cli(
                ["backup", "verify", str(backup_dest), "--format", "json"]
            )
            self.assertEqual(rc_ver, 0, err_ver)
            ver_json = json.loads(out_ver)
            self.assertTrue(ver_json["verified"])
            self.assertFalse(ver_json["implies_install_readiness"])
            self.assertEqual(ver_json["file_count"], len(synthetic_files))

            # 4. Offline verified export to a different fresh private host directory.
            rc_exp, out_exp, err_exp = _run_cli(
                [
                    "backup",
                    "export",
                    str(backup_dest),
                    "--dest",
                    str(export_dest),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_exp, 0, err_exp)
            exp_json = json.loads(out_exp)
            self.assertTrue(exp_json["verified"])
            self.assertTrue(exp_json["readback_verified"])
            self.assertFalse(exp_json["device_write_attempted"])
            self.assertFalse(exp_json["implies_install_readiness"])
            self.assertEqual(exp_json["exported_files"], len(synthetic_files))

            # Compare EVERY exported file byte-for-byte and verify private modes.
            self.assertEqual(stat.S_IMODE(os.lstat(export_dest).st_mode), 0o700)
            for rel, expected_bytes in synthetic_files.items():
                exported_file = export_dest / rel
                self.assertTrue(exported_file.is_file())
                self.assertFalse(exported_file.is_symlink())
                self.assertEqual(stat.S_IMODE(os.lstat(exported_file).st_mode), 0o600)
                self.assertEqual(
                    stat.S_IMODE(os.lstat(exported_file.parent).st_mode), 0o700
                )
                self.assertEqual(exported_file.read_bytes(), expected_bytes)

            # 5. Privacy assertions across ALL CLI outputs (JSON & text, stdout & stderr).
            all_outputs = f"{out_plan}\n{err_plan}\n{out_ptxt}\n{err_ptxt}\n{out_create}\n{err_create}\n{out_ver}\n{err_ver}\n{out_exp}\n{err_exp}"
            for secret in (
                secret_serial,
                "AMBIENT_LEAK_SERIAL",
                "usb:1-9",
                str(backup_dest),
                str(export_dest),
                str(h.adb_bin),
                "SUPER_PRIVATE_SHOT_777.png",
                "pico_doc.txt",
            ):
                self.assertNotIn(secret, all_outputs)

    def test_offline_export_folder_plan_create_verify_export_and_exclusions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-offline-export-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            mtp_export = root / "mtp-export-root"
            mtp_export.mkdir(mode=0o700)

            allowed_payload = {
                "DCIM/photo1.jpg": b"\xff\xd8\xff\xe0" + os.urandom(90),
                "Pictures/Screenshots/frame1.png": b"\x89PNG" + os.urandom(70),
                "download/release-note.txt": b"downloaded-file\n",
                "Documents/nested/report.txt": b"owner-document\n",
            }
            for rel, data in allowed_payload.items():
                p = mtp_export / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)

            # Sensitive / non-allowlisted folders MUST be excluded (never copied, never named in logs).
            for excluded_rel in (
                "Android/data/com.vr.game/files/save.bin",
                "Android/obb/com.vr.game/main.obb",
                "calibration/factory_imu.bin",
                "PRIVATE_NON_ALLOWLIST_DIR/secret.key",
            ):
                ep = mtp_export / excluded_rel
                ep.parent.mkdir(parents=True, exist_ok=True)
                ep.write_bytes(b"MUST_NOT_BE_BACKED_UP")

            backup_dest = root / "offline-backup"
            restore_dest = root / "offline-restore"

            rc_plan, out_plan, _ = _run_cli(
                [
                    "backup",
                    "plan",
                    "--from-export",
                    str(mtp_export),
                    "--dest",
                    str(backup_dest),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_plan, 0)
            plan_data = json.loads(out_plan)
            self.assertEqual(plan_data["file_count"], len(allowed_payload))
            self.assertEqual(plan_data["excluded_top_level_count"], 3)
            self.assertNotIn("PRIVATE_NON_ALLOWLIST_DIR", out_plan)
            self.assertNotIn(
                "calibration", out_plan.lower().split("excluded_categories")[0]
            )
            self.assertNotIn(str(mtp_export), out_plan)

            rc_create, out_create, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--from-export",
                    str(mtp_export),
                    "--dest",
                    str(backup_dest),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_create, 0)
            self.assertTrue(json.loads(out_create)["readback_verified"])
            self.assertFalse((backup_dest / PAYLOAD_DIRNAME / "Android").exists())
            self.assertFalse((backup_dest / PAYLOAD_DIRNAME / "calibration").exists())
            self.assertFalse(
                (backup_dest / PAYLOAD_DIRNAME / "PRIVATE_NON_ALLOWLIST_DIR").exists()
            )

            rc_exp, out_exp, _ = _run_cli(
                [
                    "backup",
                    "export",
                    str(backup_dest),
                    "--dest",
                    str(restore_dest),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_exp, 0)
            self.assertTrue(json.loads(out_exp)["readback_verified"])
            for rel, expected in allowed_payload.items():
                self.assertEqual((restore_dest / rel).read_bytes(), expected)

            # `--adb-bin` cannot be combined with `--from-export`.
            rc_mix, out_mix, _ = _run_cli(
                [
                    "backup",
                    "plan",
                    "--from-export",
                    str(mtp_export),
                    "--adb-bin",
                    "/bin/true",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc_mix, 2)
            self.assertEqual(
                json.loads(out_mix)["stop_code"], "CONFLICTING_TARGET_SELECTORS"
            )

    def test_identity_and_usb_refusals_stop_before_any_storage_query(self) -> None:
        with _FakeAdbHarness() as h:
            # 1. Unauthorized headset
            unauth = _make_pico4_with_files("PA8110UNAUTH01")
            unauth["state"] = "unauthorized"
            h.write_state({"devices": [unauth]})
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
            self.assertEqual(json.loads(out)["stop_code"], "UNSAFE_TARGET_STATE")
            self.assertFalse(any("shell" in c or "pull" in c for c in h.read_log()))

            # 2. Recovery / offline / bootloader states
            for bad_state in ("offline", "recovery", "bootloader", "sideload"):
                with self.subTest(state=bad_state):
                    d = _make_pico4_with_files("PA8110STATE01")
                    d["state"] = bad_state
                    h.write_state({"devices": [d]})
                    rc_s, out_s, _ = _run_cli(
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
                    self.assertEqual(rc_s, 2)
                    self.assertEqual(
                        json.loads(out_s)["stop_code"], "UNSAFE_TARGET_STATE"
                    )
                    self.assertFalse(
                        any("shell" in c or "pull" in c for c in h.read_log())
                    )

            # 3. Non-USB selectors (TCP/IP, emulator, mDNS)
            for bad_sel in (
                "192.168.1.44:5555",
                "emulator-5554",
                "pico._adb-tls-connect._tcp",
            ):
                with self.subTest(selector=bad_sel):
                    h.write_state({"devices": []})
                    rc_sel, out_sel, _ = _run_cli(
                        [
                            "backup",
                            "plan",
                            "--serial",
                            bad_sel,
                            "--adb-bin",
                            str(h.adb_bin),
                            "--format",
                            "json",
                        ]
                    )
                    self.assertEqual(rc_sel, 2)
                    self.assertEqual(
                        json.loads(out_sel)["stop_code"], "INVALID_SERIAL_SELECTOR"
                    )
                    self.assertEqual(h.read_log(), [])
                    self.assertNotIn(bad_sel, out_sel)

            # 4. Ambiguous multiple USB devices with --usb
            h.write_state(
                {
                    "devices": [
                        _make_pico4_with_files("PA8110MULTI01"),
                        _make_pico4_with_files("PA8110MULTI02"),
                    ]
                }
            )
            rc_m, out_m, _ = _run_cli(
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
            self.assertEqual(rc_m, 2)
            self.assertEqual(json.loads(out_m)["stop_code"], "AMBIGUOUS_USB_TARGETS")
            self.assertFalse(any("shell" in c or "pull" in c for c in h.read_log()))

            # 5. Remote ADB server env override stops BEFORE invoking fake adb at all
            os.environ["ADB_SERVER_SOCKET"] = "tcp:10.99.0.5:5037"
            h.write_state({"devices": [_make_pico4_with_files("PA8110REM01")]})
            rc_r, out_r, _ = _run_cli(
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
            os.environ.pop("ADB_SERVER_SOCKET", None)
            self.assertEqual(rc_r, 2)
            self.assertEqual(
                json.loads(out_r)["stop_code"], "REMOTE_ADB_SERVER_OVERRIDE"
            )
            self.assertEqual(h.read_log(), [])
            self.assertNotIn("10.99.0.5", out_r)

            # 6. Non-PICO phone & PICO sibling variants stop BEFORE any storage query
            non_pico = _make_pico4_with_files("PIXELSECRET01")
            non_pico["props"]["ro.product.manufacturer"] = "Google"
            non_pico["props"]["ro.product.brand"] = "google"
            non_pico["props"]["ro.product.model"] = "Pixel 9"
            non_pico["props"]["ro.product.device"] = "tokay"
            h.write_state({"devices": [non_pico]})
            rc_np, out_np, _ = _run_cli(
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
            self.assertEqual(rc_np, 2)
            self.assertEqual(
                json.loads(out_np)["stop_code"], "IDENTITY_STOP_NON_PICO_DEVICE"
            )
            self.assertNotIn("PIXELSECRET01", out_np)
            # Only getprop identity queries allowed; NEVER inventory shell script or pull!
            for cmd in h.read_log():
                self.assertNotIn("pull", cmd)
                if "shell" in cmd:
                    self.assertEqual(cmd[3], "getprop")

            pico_ultra = _make_pico4_with_files("ULTRASECRET01")
            pico_ultra["props"]["ro.product.model"] = "PICO 4 Ultra"
            pico_ultra["props"]["ro.product.device"] = "A9210"
            h.write_state({"devices": [pico_ultra]})
            rc_u, out_u, _ = _run_cli(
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
            self.assertEqual(rc_u, 2)
            self.assertEqual(
                json.loads(out_u)["stop_code"], "IDENTITY_STOP_PICO_OTHER_VARIANT"
            )
            for cmd in h.read_log():
                self.assertNotIn("pull", cmd)
                if "shell" in cmd:
                    self.assertEqual(cmd[3], "getprop")

            # 7. Conflicting runtime arch stops BEFORE storage inventory
            bad_arch = _make_pico4_with_files("ARCHCONFLICT01")
            bad_arch["uname"] = {"-m": "x86_64", "-r": "5.15.0"}
            h.write_state({"devices": [bad_arch]})
            rc_a, out_a, _ = _run_cli(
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
            self.assertEqual(rc_a, 2)
            self.assertEqual(
                json.loads(out_a)["stop_code"], "IDENTITY_STOP_NON_PICO_DEVICE"
            )
            for cmd in h.read_log():
                self.assertNotIn("pull", cmd)
                self.assertNotIn(_REMOTE_INVENTORY_SCRIPT, cmd)

    def test_truncation_errors_timeouts_changed_source_and_low_disk(self) -> None:
        with _FakeAdbHarness() as h:
            # 1. Truncated adb pull -> TRUNCATED_TRANSFER and newly created dest cleaned up
            dev_trunc = _make_pico4_with_files(
                "PA8110TRUNC01",
                files={"DCIM/shot.png": b"0123456789ABCDEF"},
                pull_opts={"truncate_rel": "shot.png"},
            )
            h.write_state({"devices": [dev_trunc]})
            dest_trunc = h.root / "dest-trunc"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_trunc),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "TRUNCATED_TRANSFER")
            self.assertFalse(dest_trunc.exists())

            # 2. Oversized adb pull -> REMOTE_FILE_SIZE_MISMATCH and cleaned up
            dev_over = _make_pico4_with_files(
                "PA8110OVER01",
                files={"DCIM/shot.png": b"0123456789"},
                pull_opts={"oversize_rel": "shot.png"},
            )
            h.write_state({"devices": [dev_over]})
            dest_over = h.root / "dest-over"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_over),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "REMOTE_FILE_SIZE_MISMATCH")
            self.assertFalse(dest_over.exists())

            # 3. Pull exits 0 without writing staged file -> TRUNCATED_TRANSFER
            dev_skip = _make_pico4_with_files(
                "PA8110SKIP01",
                files={"DCIM/shot.png": b"0123456789"},
                pull_opts={"skip_write": True},
            )
            h.write_state({"devices": [dev_skip]})
            dest_skip = h.root / "dest-skip"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_skip),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "TRUNCATED_TRANSFER")
            self.assertFalse(dest_skip.exists())

            # 4. Pull nonzero exit -> ADB_PULL_FAILED (without leaking stderr paths)
            dev_fail = _make_pico4_with_files(
                "PA8110FAIL01",
                files={"DCIM/SECRET_FAIL_NAME.png": b"0123456789"},
                pull_opts={"fail_rc": 1},
            )
            h.write_state({"devices": [dev_fail]})
            dest_fail = h.root / "dest-fail"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_fail),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "ADB_PULL_FAILED")
            self.assertNotIn("SECRET_FAIL_NAME", out)
            self.assertFalse(dest_fail.exists())

            # 5. Pull produces symlink instead of regular file -> UNSAFE_TRANSFER_ARTIFACT
            dev_sympull = _make_pico4_with_files(
                "PA8110SYMPULL",
                files={"DCIM/shot.png": b"0123456789"},
                pull_opts={"create_symlink_to": "/etc/hosts"},
            )
            h.write_state({"devices": [dev_sympull]})
            dest_sympull = h.root / "dest-sympull"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_sympull),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "UNSAFE_TRANSFER_ARTIFACT")
            self.assertFalse(dest_sympull.exists())

            # 6. Pull timeout -> ADB_TRANSFER_TIMEOUT
            dev_to = _make_pico4_with_files(
                "PA8110TO01",
                files={"DCIM/shot.png": b"0123456789"},
                pull_opts={"delay_seconds": 0.8},
            )
            h.write_state({"devices": [dev_to]})
            dest_to = h.root / "dest-to"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_to),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--timeout",
                    "0.2",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "ADB_TRANSFER_TIMEOUT")
            self.assertFalse(dest_to.exists())

            # 7. Inventory failure, timeout, truncation (missing END), and bounded memory limit
            dev_inv_fail = _make_pico4_with_files(
                "PA8110INVF01", inventory_opts={"fail_rc": 1}
            )
            h.write_state({"devices": [dev_inv_fail]})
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
            self.assertEqual(json.loads(out)["stop_code"], "ADB_INVENTORY_FAILED")
            self.assertNotIn("SECRET_STDERR_PATH", out)

            dev_inv_to = _make_pico4_with_files(
                "PA8110INVTO01", inventory_opts={"delay_seconds": 0.8}
            )
            h.write_state({"devices": [dev_inv_to]})
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "plan",
                    "--usb",
                    "--adb-bin",
                    str(h.adb_bin),
                    "--timeout",
                    "0.2",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "ADB_TIMEOUT")

            dev_inv_trunc = _make_pico4_with_files(
                "PA8110INVT01", inventory_opts={"omit_end": True}
            )
            h.write_state({"devices": [dev_inv_trunc]})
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
            self.assertEqual(json.loads(out)["stop_code"], "TRUNCATED_INVENTORY")

            with mock.patch.object(frico_backup, "MAX_INVENTORY_BYTES", 4096):
                dev_inv_big = _make_pico4_with_files(
                    "PA8110INVBIG", inventory_opts={"oversized_bytes": 65536}
                )
                h.write_state({"devices": [dev_inv_big]})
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
                    json.loads(out)["stop_code"], "INVENTORY_LIMIT_EXCEEDED"
                )

            # 8. Remote storage changed between pre- and post-pull inventory -> SOURCE_MODIFIED_DURING_BACKUP
            dev_chg = _make_pico4_with_files(
                "PA8110CHG01",
                files={"DCIM/shot.png": b"0123456789"},
                inventory_opts={
                    "second_call_records": [
                        ["F", 10, 1700009999, "/storage/emulated/0/DCIM/shot.png"]
                    ]
                },
            )
            h.write_state({"devices": [dev_chg]})
            dest_chg = h.root / "dest-chg"
            rc, out, _ = _run_cli(
                [
                    "backup",
                    "create",
                    "--usb",
                    "--dest",
                    str(dest_chg),
                    "--adb-bin",
                    str(h.adb_bin),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(
                json.loads(out)["stop_code"], "SOURCE_MODIFIED_DURING_BACKUP"
            )
            self.assertFalse(dest_chg.exists())

            # 9. Low disk preflight (both plan and create) and mid-write ENOSPC
            dev_ok = _make_pico4_with_files(
                "PA8110DISK01", files={"DCIM/shot.png": b"A" * 100}
            )
            h.write_state({"devices": [dev_ok]})
            dest_disk = h.root / "dest-disk"
            with mock.patch.object(frico_backup, "_get_free_bytes", return_value=1024):
                rc_p, out_p, _ = _run_cli(
                    [
                        "backup",
                        "plan",
                        "--usb",
                        "--dest",
                        str(dest_disk),
                        "--adb-bin",
                        str(h.adb_bin),
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(rc_p, 0)
                pj = json.loads(out_p)
                self.assertFalse(pj["ready_for_backup"])
                self.assertFalse(pj["destination_preflight"]["disk_space_sufficient"])

                rc_c, out_c, _ = _run_cli(
                    [
                        "backup",
                        "create",
                        "--usb",
                        "--dest",
                        str(dest_disk),
                        "--adb-bin",
                        str(h.adb_bin),
                        "--format",
                        "json",
                    ]
                )
                self.assertEqual(rc_c, 2)
                self.assertEqual(
                    json.loads(out_c)["stop_code"], "INSUFFICIENT_DISK_SPACE"
                )
                self.assertFalse(dest_disk.exists())

            # Mid-write ENOSPC during offline export copy cleans up newly created dest.
            src_enospc = h.root / "src-enospc"
            (src_enospc / "DCIM").mkdir(parents=True)
            (src_enospc / "DCIM" / "a.bin").write_bytes(b"DATA" * 10)
            dest_enospc = h.root / "dest-enospc"
            real_write = os.write

            def _fail_enospc(fd: int, data: object) -> int:
                raise OSError(errno.ENOSPC, "No space left on device")

            with (
                mock.patch("os.write", side_effect=_fail_enospc),
                self.assertRaises(SafetyStopError) as ctx,
            ):
                create_backup(from_export=src_enospc, dest=dest_enospc)
            self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISK_SPACE")
            self.assertFalse(dest_enospc.exists())
            self.assertIsNotNone(real_write)
