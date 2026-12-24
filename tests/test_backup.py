# SPDX-License-Identifier: MIT
"""Offline unit and CLI tests for Frico verified private owner backup.

Uses exclusively synthetic temporary private files and a fake ADB binary.
Never touches real devices, real ADB, user home directories, or repository outputs.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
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

from frico import backup as frico_backup
from frico.adb import SafetyStopError
from frico.backup import (
    ALLOWED_SHARED_FOLDERS,
    BACKUP_MANIFEST_SCHEMA_VERSION,
    BACKUP_REPORT_SCHEMA_VERSION,
    MANIFEST_FILENAME,
    PAYLOAD_DIRNAME,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    SNAPSHOT_REPORT_SCHEMA_VERSION,
    _REMOTE_INVENTORY_SCRIPT,
    create_backup,
    export_backup,
    export_shared_snapshot,
    plan_backup,
    validate_allowlisted_relpath,
    verify_backup,
    verify_shared_snapshot,
)
from frico.cli import main
from frico.compat import assess_probe_report
from tests.test_compat_and_cli import _sample_probe_report
from tests.test_probe_mock_adb import _pico4_device_fixture


_FAKE_BACKUP_ADB_SCRIPT = """#!{python}
import base64
import json
import os
import sys
import time

state_path = os.environ["FRICO_BACKUP_ADB_STATE"]
log_path = os.environ["FRICO_BACKUP_ADB_LOG"]

with open(state_path, "r", encoding="utf-8") as fh:
    state = json.load(fh)

args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if "ANDROID_SERIAL" in os.environ:
    sys.stderr.write("error: ANDROID_SERIAL leaked to child adb env\\n")
    raise SystemExit(98)

if args == ["devices", "-l"]:
    if state.get("devices_fail"):
        sys.stderr.write("adb daemon failed\\n")
        raise SystemExit(1)
    sys.stdout.write("List of devices attached\\n")
    for dev in state.get("devices", []):
        meta = dev.get("devices_l_meta", "usb:1-9")
        suffix = f" {{meta}}" if meta else ""
        sys.stdout.write(f"{{dev['serial']}}\\t{{dev['state']}}{{suffix}}\\n")
    raise SystemExit(0)

if args == ["host-features"]:
    sys.stdout.write(",".join(state.get("host_features", ["shell_v2", "cmd"])) + "\\n")
    raise SystemExit(0)

if args == ["-d", "get-serialno"]:
    usb_serials = [
        d["serial"]
        for d in state.get("devices", [])
        if d.get("is_usb_for_dash_d", False) and d.get("state") == "device"
    ]
    if len(usb_serials) == 1:
        sys.stdout.write(usb_serials[0] + "\\n")
        raise SystemExit(0)
    sys.stderr.write("error: no unique usb device\\n")
    raise SystemExit(1)

if len(args) >= 3 and args[0] == "-s":
    serial = args[1]
    cmd = args[2:]
    dev = next((d for d in state.get("devices", []) if d["serial"] == serial), None)
    if dev is None:
        sys.stderr.write("error: device not found\\n")
        raise SystemExit(1)

    if cmd == ["get-state"]:
        sys.stdout.write(dev.get("get_state", dev["state"]) + "\\n")
        raise SystemExit(0)

    if cmd == ["get-devpath"]:
        sys.stdout.write(dev.get("devpath", "usb:1-9") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "getprop":
        sys.stdout.write(dev.get("props", {{}}).get(cmd[2], "") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "uname":
        sys.stdout.write(dev.get("uname", {{}}).get(cmd[2], "") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "cat":
        entry = dev.get("proc", {{}}).get(cmd[2])
        if entry is None:
            sys.stderr.write("cat: No such file or directory\\n")
            raise SystemExit(1)
        if isinstance(entry, list):
            sys.stdout.buffer.write(bytes(entry))
        else:
            sys.stdout.write(str(entry))
        raise SystemExit(0)

    # Static inventory shell command (rigidly requires explicit `-T` non-PTY flag)
    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "-T":
        inv_cfg = dev.get("inventory", {{}})
        count_file = state_path + ".invcount"
        call_idx = 0
        if os.path.exists(count_file):
            with open(count_file, "r", encoding="utf-8") as cf:
                call_idx = int(cf.read().strip() or "0")
        with open(count_file, "w", encoding="utf-8") as cf:
            cf.write(str(call_idx + 1))

        delay = float(inv_cfg.get("delay_seconds", 0.0))
        if delay > 0:
            time.sleep(delay)

        if inv_cfg.get("fail_rc"):
            sys.stderr.write("remote inventory error SECRET_STDERR_PATH=/home/alice/x\\n")
            raise SystemExit(int(inv_cfg["fail_rc"]))

        if inv_cfg.get("raw_b64") is not None:
            sys.stdout.buffer.write(base64.b64decode(inv_cfg["raw_b64"]))
            raise SystemExit(0)

        if inv_cfg.get("oversized_bytes"):
            target = int(inv_cfg["oversized_bytes"])
            chunk = b"F\\x001\\x001\\x00/storage/emulated/0/DCIM/a.bin\\x00" * 1024
            sent = 0
            while sent < target:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                sent += len(chunk)
            raise SystemExit(0)

        records = (
            inv_cfg.get("second_call_records")
            if call_idx >= 1 and "second_call_records" in inv_cfg
            else inv_cfg.get("records", [])
        )
        out = bytearray()
        for rec in records:
            kind, size, mtime, path_val = rec
            out.extend(str(kind).encode("ascii") + b"\\x00")
            out.extend(str(size).encode("ascii") + b"\\x00")
            out.extend(str(mtime).encode("ascii") + b"\\x00")
            out.extend(str(path_val).encode("utf-8") + b"\\x00")
        if not inv_cfg.get("omit_end", False):
            out.extend(b"END\\x000\\x000\\x00OK\\x00")
        if inv_cfg.get("truncate_bytes"):
            out = out[: int(inv_cfg["truncate_bytes"])]
        sys.stdout.buffer.write(bytes(out))
        raise SystemExit(0)

    # Binary sync file pull (never shell)
    if len(cmd) == 3 and cmd[0] == "pull":
        remote_path = cmd[1]
        local_path = cmd[2]
        pull_cfg = dev.get("pull", {{}})

        delay = float(pull_cfg.get("delay_seconds", 0.0))
        if delay > 0:
            time.sleep(delay)

        if pull_cfg.get("fail_rc"):
            sys.stderr.write("adb: error: pull failed for " + remote_path + "\\n")
            raise SystemExit(int(pull_cfg["fail_rc"]))

        if pull_cfg.get("create_symlink_to"):
            os.symlink(pull_cfg["create_symlink_to"], local_path)
            raise SystemExit(0)

        if pull_cfg.get("skip_write"):
            raise SystemExit(0)

        files_map = dev.get("files_b64", {{}})
        if remote_path not in files_map:
            sys.stderr.write("adb: error: remote object does not exist\\n")
            raise SystemExit(1)

        data = base64.b64decode(files_map[remote_path])
        if pull_cfg.get("truncate_rel") and remote_path.endswith(pull_cfg["truncate_rel"]):
            data = data[:-3] if len(data) >= 3 else b""
        if pull_cfg.get("oversize_rel") and remote_path.endswith(pull_cfg["oversize_rel"]):
            data = data + b"EXTRA_BYTES_OVER_LIMIT"

        with open(local_path, "wb") as out_fh:
            out_fh.write(data)
        raise SystemExit(0)

sys.stderr.write(f"unexpected adb command: {{args}}\\n")
raise SystemExit(99)
"""


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakeAdbHarness:
    """Isolated temporary directory and fake ADB executable for backup tests."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="frico-backup-test-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.adb_bin = self.root / "fake-adb"
        self.state_file = self.root / "state.json"
        self.log_file = self.root / "adb.log.jsonl"
        self.adb_bin.write_text(
            _FAKE_BACKUP_ADB_SCRIPT.format(python=sys.executable),
            encoding="utf-8",
        )
        self.adb_bin.chmod(0o700)
        self._saved_env: dict[str, str | None] = {}

    def __enter__(self) -> "_FakeAdbHarness":
        keys = (
            "FRICO_BACKUP_ADB_STATE",
            "FRICO_BACKUP_ADB_LOG",
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ANDROID_ADB_SERVER_HOST",
            "ADB_HOST",
            "ANDROID_ADB_SERVER_PORT",
            "ANDROID_SERIAL",
        )
        self._saved_env = {k: os.environ.get(k) for k in keys}
        os.environ["FRICO_BACKUP_ADB_STATE"] = str(self.state_file)
        os.environ["FRICO_BACKUP_ADB_LOG"] = str(self.log_file)
        for k in keys[2:]:
            os.environ.pop(k, None)
        return self

    def __exit__(self, *exc: object) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def write_state(self, state: dict[str, object]) -> None:
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        inv_counter = Path(str(self.state_file) + ".invcount")
        if inv_counter.exists():
            inv_counter.unlink()
        if self.log_file.exists():
            self.log_file.unlink()

    def read_log(self) -> list[list[str]]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


def _make_pico4_with_files(
    serial: str = "PA8110SECRET99",
    *,
    files: dict[str, bytes] | None = None,
    extra_records: list[list[object]] | None = None,
    inventory_opts: dict[str, object] | None = None,
    pull_opts: dict[str, object] | None = None,
) -> dict[str, object]:
    dev = _pico4_device_fixture(serial)
    dev["devices_l_meta"] = "usb:1-9"
    dev["devpath"] = "usb:1-9"
    if files is None:
        files = {
            "DCIM/SUPER_PRIVATE_SHOT_777.png": b"\x89PNG\r\n\x1a\n" + b"A" * 128,
            "Pictures/Screenshots/shot $(id); 'a' \"b\".png": b"SHELL-SAFE-BYTES-0123",
            "Movies/capture.mp4": b"\x00\x00\x00\x18ftypmp42" + b"V" * 256,
            "Recordings/voice.ogg": b"OggS" + b"R" * 40,
            "Documents/empty.txt": b"",
            "Download/manual.pdf": b"%PDF-1.7\n" + b"D" * 64,
            "download/pico-note.txt": b"lowercase-download-ok\n",
            "Music/track.flac": b"fLaC" + b"M" * 32,
        }
    records: list[list[object]] = []
    files_b64: dict[str, str] = {}
    for idx, (rel, content) in enumerate(files.items()):
        remote = f"/storage/emulated/0/{rel}"
        records.append(["F", len(content), 1700000000 + idx, remote])
        files_b64[remote] = _b64(content)
    if extra_records:
        records.extend(extra_records)

    inv_cfg: dict[str, object] = {"records": records}
    if inventory_opts:
        inv_cfg.update(inventory_opts)
    dev["inventory"] = inv_cfg
    dev["files_b64"] = files_b64
    if pull_opts:
        dev["pull"] = dict(pull_opts)
    return dev


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class BackupCliAndProtocolTests(unittest.TestCase):
    def test_positive_usb_cli_plan_create_verify_export_privacy_and_permissions(self) -> None:
        secret_serial = "PA8110SECRET99"
        synthetic_files = {
            "DCIM/SUPER_PRIVATE_SHOT_777.png": b"\x89PNG\r\n\x1a\n" + os.urandom(200),
            "Pictures/Screenshots/shot $(id); 'a' \"b\".png": b"METACHAR-SAFE-" + os.urandom(96),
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
            self.assertFalse(plan_json["coverage"]["fixed_pico_media_layout_guaranteed"])
            self.assertFalse(plan_json["implies_install_readiness"])
            self.assertTrue(plan_json["destination_preflight"]["disk_space_sufficient"])

            # Text output for plan also succeeds and preserves privacy.
            rc_ptxt, out_ptxt, err_ptxt = _run_cli(
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "text"]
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
                c for c in shell_cmds if len(c) == 5 and c[2] == "shell" and c[3] == "-T"
            ]
            self.assertEqual(len(inv_shell_cmds), 2, "expected pre- and post-pull `adb shell -T` inventory calls")
            for scmd in inv_shell_cmds:
                self.assertEqual(scmd, ["-s", secret_serial, "shell", "-T", _REMOTE_INVENTORY_SCRIPT])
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
                self.assertEqual(manifest_by_rel[rel]["sha256"], _sha256(expected_bytes))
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
                self.assertEqual(stat.S_IMODE(os.lstat(exported_file.parent).st_mode), 0o700)
                self.assertEqual(exported_file.read_bytes(), expected_bytes)

            # 5. Privacy assertions across ALL CLI outputs (JSON & text, stdout & stderr).
            all_outputs = "\n".join(
                [out_plan, err_plan, out_ptxt, err_ptxt, out_create, err_create, out_ver, err_ver, out_exp, err_exp]
            )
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

    def test_offline_export_folder_plan_create_verify_export_and_exclusions(self) -> None:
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
            self.assertNotIn("calibration", out_plan.lower().split("excluded_categories")[0])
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
            self.assertFalse((backup_dest / PAYLOAD_DIRNAME / "PRIVATE_NON_ALLOWLIST_DIR").exists())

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
            self.assertEqual(json.loads(out_mix)["stop_code"], "CONFLICTING_TARGET_SELECTORS")

    def test_identity_and_usb_refusals_stop_before_any_storage_query(self) -> None:
        with _FakeAdbHarness() as h:
            # 1. Unauthorized headset
            unauth = _make_pico4_with_files("PA8110UNAUTH01")
            unauth["state"] = "unauthorized"
            h.write_state({"devices": [unauth]})
            rc, out, _ = _run_cli(
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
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
                        ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
                    )
                    self.assertEqual(rc_s, 2)
                    self.assertEqual(json.loads(out_s)["stop_code"], "UNSAFE_TARGET_STATE")
                    self.assertFalse(any("shell" in c or "pull" in c for c in h.read_log()))

            # 3. Non-USB selectors (TCP/IP, emulator, mDNS)
            for bad_sel in ("192.168.1.44:5555", "emulator-5554", "pico._adb-tls-connect._tcp"):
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
                    self.assertEqual(json.loads(out_sel)["stop_code"], "INVALID_SERIAL_SELECTOR")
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            self.assertEqual(rc_m, 2)
            self.assertEqual(json.loads(out_m)["stop_code"], "AMBIGUOUS_USB_TARGETS")
            self.assertFalse(any("shell" in c or "pull" in c for c in h.read_log()))

            # 5. Remote ADB server env override stops BEFORE invoking fake adb at all
            os.environ["ADB_SERVER_SOCKET"] = "tcp:10.99.0.5:5037"
            h.write_state({"devices": [_make_pico4_with_files("PA8110REM01")]})
            rc_r, out_r, _ = _run_cli(
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            os.environ.pop("ADB_SERVER_SOCKET", None)
            self.assertEqual(rc_r, 2)
            self.assertEqual(json.loads(out_r)["stop_code"], "REMOTE_ADB_SERVER_OVERRIDE")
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            self.assertEqual(rc_np, 2)
            self.assertEqual(json.loads(out_np)["stop_code"], "IDENTITY_STOP_NON_PICO_DEVICE")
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            self.assertEqual(rc_u, 2)
            self.assertEqual(json.loads(out_u)["stop_code"], "IDENTITY_STOP_PICO_OTHER_VARIANT")
            for cmd in h.read_log():
                self.assertNotIn("pull", cmd)
                if "shell" in cmd:
                    self.assertEqual(cmd[3], "getprop")

            # 7. Conflicting runtime arch stops BEFORE storage inventory
            bad_arch = _make_pico4_with_files("ARCHCONFLICT01")
            bad_arch["uname"] = {"-m": "x86_64", "-r": "5.15.0"}
            h.write_state({"devices": [bad_arch]})
            rc_a, out_a, _ = _run_cli(
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            self.assertEqual(rc_a, 2)
            self.assertEqual(json.loads(out_a)["stop_code"], "IDENTITY_STOP_NON_PICO_DEVICE")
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "TRUNCATED_INVENTORY")

            with mock.patch.object(frico_backup, "MAX_INVENTORY_BYTES", 4096):
                dev_inv_big = _make_pico4_with_files(
                    "PA8110INVBIG", inventory_opts={"oversized_bytes": 65536}
                )
                h.write_state({"devices": [dev_inv_big]})
                rc, out, _ = _run_cli(
                    ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
                )
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["stop_code"], "INVENTORY_LIMIT_EXCEEDED")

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
            self.assertEqual(json.loads(out)["stop_code"], "SOURCE_MODIFIED_DURING_BACKUP")
            self.assertFalse(dest_chg.exists())

            # 9. Low disk preflight (both plan and create) and mid-write ENOSPC
            dev_ok = _make_pico4_with_files("PA8110DISK01", files={"DCIM/shot.png": b"A" * 100})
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
                self.assertEqual(json.loads(out_c)["stop_code"], "INSUFFICIENT_DISK_SPACE")
                self.assertFalse(dest_disk.exists())

            # Mid-write ENOSPC during offline export copy cleans up newly created dest.
            src_enospc = h.root / "src-enospc"
            (src_enospc / "DCIM").mkdir(parents=True)
            (src_enospc / "DCIM" / "a.bin").write_bytes(b"DATA" * 10)
            dest_enospc = h.root / "dest-enospc"
            real_write = os.write

            def _fail_enospc(fd: int, data: object) -> int:
                raise OSError(errno.ENOSPC, "No space left on device")

            with mock.patch("os.write", side_effect=_fail_enospc):
                with self.assertRaises(SafetyStopError) as ctx:
                    create_backup(from_export=src_enospc, dest=dest_enospc)
            self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISK_SPACE")
            self.assertFalse(dest_enospc.exists())
            self.assertIsNotNone(real_write)

    def test_unsafe_names_symlinks_specials_unreadable_and_empty_selection(self) -> None:
        with _FakeAdbHarness() as h:
            # 1. Unsafe remote filenames (traversal, control chars, backslash, disallowed root)
            unsafe_paths = [
                ("/storage/emulated/0/DCIM/../../etc/passwd", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/bad\nname.png", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/bad\x1bname.png", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/DCIM/sub\\file.png", "UNSAFE_FILENAME"),
                ("/storage/emulated/0/Android/data/com.app/save.bin", "DISALLOWED_STORAGE_PATH"),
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
                        ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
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
                        ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
                    )
                    self.assertEqual(rc, 2)
                    self.assertEqual(json.loads(out)["stop_code"], "UNSAFE_SYMLINK_OR_SPECIAL_FILE")

            # 3. Unreadable entry in remote inventory: plan reports honestly, create stops closed
            dev_unr = _make_pico4_with_files(
                "PA8110UNR",
                files={"DCIM/ok.png": b"OK"},
                extra_records=[["E", 0, 0, "UNREADABLE"]],
            )
            h.write_state({"devices": [dev_unr]})
            rc_p, out_p, _ = _run_cli(
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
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
                ["backup", "plan", "--usb", "--adb-bin", str(h.adb_bin), "--format", "json"]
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
            for bad_dest in (Path("/"), Path("/etc/frico-backup"), Path("/tmp/frico-direct-unsafe")):
                with self.subTest(bad_dest=bad_dest):
                    with self.assertRaises(SafetyStopError):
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
                ["backup", "create", "--from-export", str(src), "--dest", str(existing_dir), "--force", "--format", "json"],
                ["backup", "export", str(valid_backup), "--dest", str(existing_dir), "--force", "--format", "json"],
            ):
                rc, out, _ = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["stop_code"], "INVALID_CLI_OPTIONS")
                self.assertNotIn(str(existing_dir), out)

    def test_tamper_detection_and_permission_enforcement_on_verify_and_export(self) -> None:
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
            self.assertGreaterEqual(ctx.exception.details["unsafe_entry_count"], 1)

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
            os.link(b_hl / PAYLOAD_DIRNAME / "DCIM" / "a.png", root / "outside-hardlink")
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
            m_data = json.loads((b_empty_man / MANIFEST_FILENAME).read_text(encoding="utf-8"))
            m_data["files"] = []
            m_data["file_count"] = 0
            m_data["total_bytes"] = 0
            (b_empty_man / MANIFEST_FILENAME).write_text(json.dumps(m_data), encoding="utf-8")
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
        self.assertIsNotNone(real_find, "host `find` executable required for synthetic sh test")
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
            (fake_storage / "Android" / "data" / "com.vr" / "save.bin").write_bytes(b"EXCLUDED")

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
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            self.assertFalse(marker.exists(), "Shell metacharacters in filename must NEVER execute")
            self.assertTrue(proc.stdout.endswith(b"END\x000\x000\x00OK\x00"))

            # Remap synthetic prefix back to /storage/emulated/0 to test exact parser behavior.
            remapped = proc.stdout.replace(
                str(fake_storage).encode("utf-8"),
                b"/storage/emulated/0",
            )
            entries, excluded_count, unreadable_count = frico_backup._parse_remote_inventory(
                remapped
            )
            self.assertEqual(excluded_count, 1)
            self.assertEqual(unreadable_count, 0)
            relpaths = [e.relpath for e in entries]
            self.assertEqual(
                relpaths,
                sorted([f"DCIM/{tricky_name}", "DCIM/nested/inner.png", "download/note.txt"]),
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
                    proc_s.stdout.replace(str(fake_storage).encode("utf-8"), b"/storage/emulated/0")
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
                    proc_ds.stdout.replace(str(fake_storage).encode("utf-8"), b"/storage/emulated/0")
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
                    proc_ts.stdout.replace(str(fake_storage).encode("utf-8"), b"/storage/emulated/0")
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
                    proc_f.stdout.replace(str(fake_storage).encode("utf-8"), b"/storage/emulated/0")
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
                ["backup", "plan", "--usb", "--dest", str(bkp_dest), "--adb-bin", str(h.adb_bin), "--format", "json"],
                ["backup", "create", "--usb", "--dest", str(bkp_dest), "--adb-bin", str(h.adb_bin), "--format", "json"],
                ["backup", "verify", str(bkp_dest), "--format", "json"],
                ["backup", "export", str(bkp_dest), "--dest", str(exp_dest), "--format", "json"],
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
                for secret in ("PA8110SUBPROC99", "SUBPROC_SECRET_99.png", str(bkp_dest), str(exp_dest)):
                    self.assertNotIn(secret, combined)

            self.assertEqual(
                (exp_dest / "DCIM" / "SUBPROC_SECRET_99.png").read_bytes(),
                b"SUBPROC-PAYLOAD-BYTES",
            )

            # CLI option error privacy: raw serials and raw paths never echoed on usage error.
            for argv, secret in (
                (["backup", "plan", "--serial", "-SECRETCLI99", "--format", "json"], "SECRETCLI99"),
                (["backup", "create", "--usb", "--format", "json"], "unused-check"),
                (["backup", "create", "--usb", "--dest", str(bkp_dest), "--bogus", "--format", "json"], str(bkp_dest)),
            ):
                rc, out, err = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertNotIn(secret, out + err)
                self.assertEqual(json.loads(out)["status"], "SAFETY_STOP")

    def test_assessment_keeps_install_blocked_even_with_verified_shared_backup(self) -> None:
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
        self.assertEqual(assessed_no_backup["overall_status"], "BLOCKED_ON_PREREQUISITES")

        # 2. Even WITH a real offline-verified backup via CLI, installation MUST remain blocked!
        with tempfile.TemporaryDirectory(prefix="frico-assess-backup-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            src = root / "src"
            (src / "DCIM").mkdir(parents=True)
            (src / "DCIM" / "shot.png").write_bytes(b"IMAGE")
            backup_dir = root / "backup"
            create_backup(from_export=src, dest=backup_dir)

            rc_v, out_v, _ = _run_cli(["backup", "verify", str(backup_dir), "--format", "json"])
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
            self.assertFalse(gate2["evidence"]["verifying_files_implies_install_readiness"])
            self.assertFalse(gate2["evidence"]["device_installation_allowed"])
            self.assertFalse(assessed_with_backup["native_boot_ready"])
            self.assertEqual(assessed_with_backup["overall_status"], "BLOCKED_ON_PREREQUISITES")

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
        backup_rows = [e for e in entries if e["subsystem"] == "Owner Data Backup & Stock Recovery"]
        self.assertEqual(len(backup_rows), 1)
        self.assertEqual(backup_rows[0]["readiness"], "HARD_BLOCKER")
        for folder in ALLOWED_SHARED_FOLDERS:
            self.assertIn(folder, backup_rows[0]["pico4_confirmed_fact"])


def _write_synthetic_snapshot(
    snap_dir: Path,
    files: dict[str, bytes],
    *,
    per_file_meta: dict[str, dict[str, object]] | None = None,
    extra_top_meta: dict[str, object] | None = None,
    manifest_overrides: dict[str, object] | None = None,
) -> dict[str, object]:
    """Create a private (0700/0600) synthetic owner shared-storage snapshot fixture."""
    snap_dir.mkdir(mode=0o700)
    os.chmod(snap_dir, 0o700)
    files_root = snap_dir / PAYLOAD_DIRNAME
    files_root.mkdir(mode=0o700)
    os.chmod(files_root, 0o700)

    records: list[dict[str, object]] = []
    total_bytes = 0
    meta_map = per_file_meta or {}

    for relpath, content in sorted(files.items()):
        parts = relpath.split("/")
        cur = files_root
        for subdir in parts[:-1]:
            cur = cur / subdir
            cur.mkdir(mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        fpath = cur / parts[-1]
        fpath.write_bytes(content)
        os.chmod(fpath, 0o600)

        rec: dict[str, object] = {
            "relpath": relpath,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "source_digest_status": "matched",
            "source_sha256_verified": True,
        }
        if relpath in meta_map:
            rec.update(meta_map[relpath])
        records.append(rec)
        total_bytes += len(content)

    manifest: dict[str, object] = {
        "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "payload_root": PAYLOAD_DIRNAME,
        "source_root": "/storage/emulated/0",
        "full_os_or_internal_data_backup": False,
        "is_frico_allowlist_backup": False,
        "implies_install_readiness": False,
        "file_count": len(records),
        "total_bytes": total_bytes,
        "files": records,
    }
    if extra_top_meta:
        manifest.update(extra_top_meta)
    if manifest_overrides:
        manifest.update(manifest_overrides)

    manifest_path = snap_dir / SNAPSHOT_MANIFEST_FILENAME
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    return manifest


class TestSharedSnapshotVerifyExport(unittest.TestCase):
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
                "category_summary": {"PrivateOpaqueCategory": {"file_count": len(payload)}},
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
            self.assertEqual(v_report["manifest_schema_version"], SNAPSHOT_MANIFEST_SCHEMA_VERSION)
            self.assertEqual(v_report["operation"], "verify-snapshot")
            self.assertTrue(v_report["local_integrity_verified"])
            self.assertTrue(v_report["local_integrity"]["verified"])
            self.assertEqual(v_report["file_count"], len(payload))
            self.assertEqual(v_report["total_bytes"], expected_bytes)
            self.assertEqual(v_report["recorded_source_digests"]["matched_count"], len(payload))
            self.assertEqual(
                v_report["recorded_source_digests"]["changed_on_device_after_pull_count"], 0
            )
            self.assertEqual(v_report["recorded_source_digests"]["transient_size_changed_count"], 0)
            self.assertTrue(v_report["recorded_source_digests"]["all_source_digests_matched"])
            self.assertFalse(v_report["recorded_source_digests"]["rechecked_against_device"])
            self.assertFalse(v_report["is_frico_allowlist_backup"])
            self.assertFalse(v_report["implies_install_readiness"])
            self.assertFalse(v_report["coverage"]["eligible_for_frico_assess_backup_gate"])
            self.assertNotIn("folder_summary", v_report)
            self.assertNotIn("target_identity", v_report)
            self.assertEqual(v_report["warnings"], [])

            for fmt in ("json", "text"):
                rc, out, err = _run_cli(["backup", "verify-snapshot", str(snap_dir), "--format", fmt])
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
                (export_dir_cli / "Android" / "obb" / "com.example.vrgame" / "main.1.obb").read_bytes(),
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
            self.assertEqual(vt["recorded_source_digests"]["changed_on_device_after_pull_count"], 0)
            self.assertEqual(vt["recorded_source_digests"]["transient_size_changed_count"], 1)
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
            self.assertEqual(vc["recorded_source_digests"]["changed_on_device_after_pull_count"], 1)
            self.assertEqual(vc["recorded_source_digests"]["transient_size_changed_count"], 1)
            self.assertFalse(vc["recorded_source_digests"]["all_source_digests_matched"])
            self.assertEqual(len(vc["warnings"]), 2)
            self.assertIn("changed_on_device_after_pull", vc["warnings"][0])
            self.assertIn("transient_size_changed=true", vc["warnings"][1])

            exp_changed = root / "exp-changed"
            rc, out, err = _run_cli(
                ["backup", "export-snapshot", str(snap_changed), "--dest", str(exp_changed), "--format", "text"]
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

            # 1. Zero ADB / subprocess execution during verify-snapshot and export-snapshot
            with (
                mock.patch.object(
                    frico_backup, "ReadOnlyAdbClient", side_effect=AssertionError("ADB must never be used")
                ),
                mock.patch.object(
                    frico_backup.subprocess, "run", side_effect=AssertionError("subprocess.run forbidden")
                ),
                mock.patch.object(
                    frico_backup.subprocess, "Popen", side_effect=AssertionError("subprocess.Popen forbidden")
                ),
            ):
                v_rep = verify_shared_snapshot(snap_dir)
                e_rep = export_shared_snapshot(snap_dir, dest=exp_dir)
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
                with self.subTest(relpath=non_allowlisted):
                    with self.assertRaises(SafetyStopError):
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
            gate = {g["gate_id"]: g for g in assessed["gates"]}["pre_install_backup_and_recovery"]
            self.assertEqual(gate["status"], "BLOCKED")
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
            self.assertEqual(cli_gate["status"], "BLOCKED")
            self.assertFalse(cli_gate["evidence"]["shared_file_backup_verified"])

    def test_snapshot_manifest_and_path_validation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-snap-inv-") as td:
            root = Path(td)
            os.chmod(root, 0o700)

            def _make_manifest_case(name: str, mutate) -> Path:
                sdir = root / name
                manifest = _write_synthetic_snapshot(sdir, {"a.txt": b"HELLO"})
                mutate(manifest, sdir)
                mpath = sdir / SNAPSHOT_MANIFEST_FILENAME
                if mpath.exists() and not mpath.is_symlink():
                    mpath.write_text(json.dumps(manifest), encoding="utf-8")
                    os.chmod(mpath, 0o600)
                return sdir

            # Schema, boundary flags, empty files, totals, and digest status checks
            bad_cases: list[tuple[str, object, str]] = [
                ("bad-schema", lambda m, _d: m.__setitem__("schema_version", "frico.backup.manifest.v1"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-payload-root", lambda m, _d: m.__setitem__("payload_root", "data"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-source-root", lambda m, _d: m.__setitem__("source_root", "/data/data"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-full-os", lambda m, _d: m.__setitem__("full_os_or_internal_data_backup", True), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-allowlist-flag", lambda m, _d: m.__setitem__("is_frico_allowlist_backup", True), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-install-flag", lambda m, _d: m.__setitem__("implies_install_readiness", True), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-bool-flag-int", lambda m, _d: m.__setitem__("implies_install_readiness", 0), "SNAPSHOT_MANIFEST_INVALID"),
                ("empty-files", lambda m, _d: (m.__setitem__("files", []), m.__setitem__("file_count", 0), m.__setitem__("total_bytes", 0)), "SNAPSHOT_MANIFEST_EMPTY"),
                ("bad-count", lambda m, _d: m.__setitem__("file_count", 2), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-count-bool", lambda m, _d: m.__setitem__("file_count", True), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-total-bytes", lambda m, _d: m.__setitem__("total_bytes", 999), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-size-neg", lambda m, _d: m["files"][0].__setitem__("size", -1), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-size-bool", lambda m, _d: m["files"][0].__setitem__("size", True), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-sha-upper", lambda m, _d: m["files"][0].__setitem__("sha256", "A" * 64), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-sha-short", lambda m, _d: m["files"][0].__setitem__("sha256", "abcd"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-status-unknown", lambda m, _d: m["files"][0].__setitem__("source_digest_status", "skipped"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-status-matched-false", lambda m, _d: m["files"][0].__setitem__("source_sha256_verified", False), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-status-changed-true", lambda m, _d: m["files"][0].__setitem__("source_digest_status", "changed_on_device_after_pull"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-transient-str", lambda m, _d: m["files"][0].__setitem__("transient_size_changed", "true"), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-transient-int", lambda m, _d: m["files"][0].__setitem__("transient_size_changed", 1), "SNAPSHOT_MANIFEST_INVALID"),
                ("bad-missing-field", lambda m, _d: m["files"][0].pop("source_digest_status"), "SNAPSHOT_MANIFEST_INVALID"),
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
                        lambda m, _d, r=bad_rel: m["files"][0].__setitem__("relpath", r),
                    )
                    with self.assertRaises(SafetyStopError) as ctx:
                        verify_shared_snapshot(sdir)
                    self.assertEqual(ctx.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # Duplicate relpath & prefix collision (both orders)
            def _dup_case(m, _d):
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
                def _prefix_case(m, _d, p=pair):
                    base = dict(m["files"][0])
                    r1 = dict(base, relpath=p[0])
                    r2 = dict(base, relpath=p[1])
                    m["files"] = [r1, r2]
                    m["file_count"] = 2
                    m["total_bytes"] = base["size"] * 2

                with self.assertRaises(SafetyStopError) as ctx_pfx:
                    verify_shared_snapshot(_make_manifest_case(order_name, _prefix_case))
                self.assertEqual(ctx_pfx.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # Corrupt JSON / empty manifest file
            s_corrupt = root / "corrupt-json"
            _write_synthetic_snapshot(s_corrupt, {"a.txt": b"A"})
            (s_corrupt / SNAPSHOT_MANIFEST_FILENAME).write_text("{not-json", encoding="utf-8")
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
            os.link(s_hl_man / SNAPSHOT_MANIFEST_FILENAME, root / "hardlink-snap-manifest.json")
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
            f_save = s_hash / PAYLOAD_DIRNAME / "Android" / "data" / "com.app" / "save.bin"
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
            f_sz = s_size / PAYLOAD_DIRNAME / "Android" / "data" / "com.app" / "save.bin"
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
                ("perm-payload-file", lambda s: s / PAYLOAD_DIRNAME / ".nomedia", 0o644),
            ):
                with self.subTest(perm_case=perm_name):
                    sp = _fresh_snap(perm_name)
                    target = target_fn(sp)
                    os.chmod(target, bad_mode)
                    try:
                        with self.assertRaises(SafetyStopError) as ctx:
                            verify_shared_snapshot(sp)
                        self.assertEqual(ctx.exception.code, "SNAPSHOT_PERMISSIONS_NOT_PRIVATE")
                        self.assertGreaterEqual(ctx.exception.details["permission_issue_count"], 1)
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
                (["backup", "export-snapshot", str(s_ok), "--format", "json"], str(s_ok)),
                (
                    ["backup", "export-snapshot", str(s_ok), "--dest", str(existing), "--force", "--format", "json"],
                    str(existing),
                ),
            ):
                rc, out, err = _run_cli(argv)
                self.assertEqual(rc, 2)
                self.assertNotIn(secret, out + err)
                self.assertEqual(json.loads(out)["status"], "SAFETY_STOP")

            # 7. Rollback removes partial export destination on readback verification failure
            rb_dest = root / "rollback-dest"
            real_verify_tree = frico_backup._verify_payload_tree_against_entries
            call_count = 0

            def _fail_second_verify(payload_fd, entries):
                nonlocal call_count
                call_count += 1
                if call_count == 2:
                    return {
                        "verified_files": 0,
                        "verified_bytes": 0,
                        "missing_count": 0,
                        "unexpected_count": 0,
                        "size_mismatch_count": 0,
                        "hash_mismatch_count": 1,
                        "unsafe_entry_count": 0,
                        "permission_issue_count": 0,
                    }
                return real_verify_tree(payload_fd, entries)

            with mock.patch.object(
                frico_backup, "_verify_payload_tree_against_entries", side_effect=_fail_second_verify
            ):
                with self.assertRaises(SafetyStopError) as ctx_rb:
                    export_shared_snapshot(s_ok, dest=rb_dest)
            self.assertEqual(ctx_rb.exception.code, "EXPORT_VERIFICATION_FAILED")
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
                extra_top_meta={"target_identity": {"serial": "UNIQUE_OPAQUE_SECRET_888"}},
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
                ["backup", "export-snapshot", "snapshot", "--dest", "export", "--format", "json"],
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
                self.assertEqual(stat.S_IMODE(os.lstat(export_dir / rel).st_mode), 0o600)

    def test_export_late_report_failure_cleans_up_dest_and_preserves_original(self) -> None:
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
                    ["backup", "export", str(v1_bkp), "--dest", str(v1_exp), "--format", "json"]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out)["stop_code"], "REDACTION_INVARIANT_VIOLATION")
            self.assertFalse(os.path.lexists(v1_exp), "v1 export must remove dest on late report failure")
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
            self.assertEqual(json.loads(out_s)["stop_code"], "SIMULATED_LATE_REPORT_ERROR")
            self.assertFalse(
                os.path.lexists(snap_exp), "snapshot export must remove dest on late report failure"
            )
            # Retry into the same destination succeeds cleanly and original snapshot is intact
            retry_snap = export_shared_snapshot(snap_dir, dest=snap_exp)
            self.assertTrue(retry_snap["readback_verified"])
            self.assertTrue(verify_shared_snapshot(snap_dir)["local_integrity_verified"])
            self.assertEqual((snap_dir / PAYLOAD_DIRNAME / "a.txt").read_bytes(), b"SNAP-ORIG-BYTES")

    def test_oversized_json_int_deep_nesting_and_midstream_read_oserror_fail_closed(self) -> None:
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

            (snap_big / SNAPSHOT_MANIFEST_FILENAME).write_text(big_json, encoding="utf-8")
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

            (snap_nest / SNAPSHOT_MANIFEST_FILENAME).write_text(deep_json, encoding="utf-8")
            os.chmod(snap_nest / SNAPSHOT_MANIFEST_FILENAME, 0o600)
            with self.assertRaises(SafetyStopError) as ctx_sn:
                verify_shared_snapshot(snap_nest)
            self.assertEqual(ctx_sn.exception.code, "SNAPSHOT_MANIFEST_INVALID")

            # 3. Mid-stream read OSError during manifest read -> safe generic error (no raw OSError/path)
            with mock.patch.object(
                frico_backup.os,
                "read",
                side_effect=OSError(errno.EIO, "simulated EIO on /secret/device/path"),
            ):
                with self.assertRaises(SafetyStopError) as ctx_me:
                    verify_shared_snapshot(snap_ok)
            self.assertEqual(ctx_me.exception.code, "SNAPSHOT_MANIFEST_UNREADABLE")
            self.assertNotIn("/secret/device/path", ctx_me.exception.reason)

            # 4. Mid-stream read OSError during export copy -> safe generic error + clean rollback
            exp_eio = root / "exp-eio"
            real_read = os.read
            read_calls = 0

            def _fail_on_export_copy_read(fd: int, n: int) -> bytes:
                nonlocal read_calls
                read_calls += 1
                # First 2 reads occur during Gate 1 (manifest + payload verify); fail on export copy read.
                if read_calls >= 5:
                    raise OSError(errno.EIO, "simulated EIO on /secret/copy/path")
                return real_read(fd, n)

            with mock.patch.object(frico_backup.os, "read", side_effect=_fail_on_export_copy_read):
                with self.assertRaises(SafetyStopError) as ctx_ce:
                    export_shared_snapshot(snap_ok, dest=exp_eio)
            self.assertEqual(ctx_ce.exception.code, "SOURCE_READ_FAILED")
            self.assertNotIn("/secret/copy/path", ctx_ce.exception.reason)
            self.assertFalse(os.path.lexists(exp_eio))
            self.assertTrue(verify_shared_snapshot(snap_ok)["local_integrity_verified"])


if __name__ == "__main__":
    unittest.main()
