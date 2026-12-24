#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone offline Python <-> Rust (`frico-rs`) interoperability verification.

Uses solely synthetic temporary directories and Frico's existing Python production
APIs as the independent reference (no live hardware, ADB, USB, network, or real
owner files). Requires an explicit path to an already-compiled `frico-rs` binary.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from frico.backup import (  # noqa: E402
    PAYLOAD_DIRNAME,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    create_backup,
    export_backup,
    export_shared_snapshot,
    verify_backup,
    verify_shared_snapshot,
)
from frico.compat import assess_probe_report  # noqa: E402
from frico.probe import run_read_only_probe  # noqa: E402

_MOCK_ADB_TEMPLATE = """#!{python}
import json
import sys

with open({state_path!r}, "r", encoding="utf-8") as fh:
    state = json.load(fh)

args = sys.argv[1:]
if args == ["devices", "-l"]:
    sys.stdout.write("List of devices attached\\n")
    for dev in state["devices"]:
        sys.stdout.write(f"{{dev['serial']}}\\t{{dev['state']}} usb:1-1\\n")
    raise SystemExit(0)
if args == ["host-features"]:
    sys.stdout.write("shell_v2,cmd\\n")
    raise SystemExit(0)
if args == ["-d", "get-serialno"]:
    sys.stdout.write(state["devices"][0]["serial"] + "\\n")
    raise SystemExit(0)
if len(args) >= 3 and args[0] == "-s":
    dev = next((d for d in state["devices"] if d["serial"] == args[1]), None)
    if dev is None:
        raise SystemExit(1)
    cmd = args[2:]
    if cmd == ["get-state"]:
        sys.stdout.write(dev["state"] + "\\n")
        raise SystemExit(0)
    if cmd == ["get-devpath"]:
        sys.stdout.write("usb:1-1\\n")
        raise SystemExit(0)
    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "getprop":
        sys.stdout.write(dev["props"].get(cmd[2], "") + "\\n")
        raise SystemExit(0)
    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "uname":
        sys.stdout.write(dev["uname"].get(cmd[2], "") + "\\n")
        raise SystemExit(0)
    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "cat":
        val = dev["proc"].get(cmd[2])
        if val is None:
            raise SystemExit(1)
        if isinstance(val, list):
            sys.stdout.buffer.write(bytes(val))
        else:
            sys.stdout.write(str(val))
        raise SystemExit(0)
raise SystemExit(99)
"""


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _assert_no_leaks(combined_output: str, sentinels: list[str], context: str) -> None:
    lowered = combined_output.lower()
    for token in sentinels:
        if token and token.lower() in lowered:
            raise AssertionError(f"{context}: output leaked sensitive token {token!r}")


def _walk_bool_keys(obj: Any) -> list[tuple[str, bool]]:
    found: list[tuple[str, bool]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, bool):
                found.append((k, v))
            else:
                found.extend(_walk_bool_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_walk_bool_keys(item))
    return found


def _assert_no_install_claim(payload: dict[str, Any], context: str) -> None:
    for key, val in _walk_bool_keys(payload):
        low = key.lower()
        if any(
            tok in low
            for tok in (
                "install_readiness",
                "installation_allowed",
                "native_boot_ready",
                "full_os",
                "supports_stock_os_rollback",
                "device_write_attempted",
            )
        ):
            _assert(val is False, f"{context}: {key} must be False, got {val!r}")


def _assert_backup_verified_json(payload: dict[str, Any], context: str) -> None:
    _assert(isinstance(payload, dict), f"{context}: JSON output must be an object")
    _assert_no_install_claim(payload, context)
    status = payload.get("status")
    if isinstance(status, str):
        _assert(
            status.upper() not in ("SAFETY_STOP", "ERROR", "FAIL", "FAILED", "MISMATCH", "BLOCKED", "UNVERIFIED"),
            f"{context}: unexpected failure status {status!r}",
        )
    bool_map = dict(_walk_bool_keys(payload))
    for bad_key in ("verified", "local_integrity_verified", "restored_verified", "source_verified"):
        if bad_key in bool_map:
            _assert(bool_map[bad_key] is True, f"{context}: {bad_key} must be True")
    positive = (
        bool_map.get("verified") is True
        or bool_map.get("local_integrity_verified") is True
        or (isinstance(status, str) and status.upper() in ("PASS", "OK", "VERIFIED"))
    )
    _assert(positive, f"{context}: JSON report did not assert verified/pass state")


def _assert_backup_failed_json(payload: dict[str, Any], context: str) -> None:
    _assert(isinstance(payload, dict), f"{context}: JSON output must be an object")
    _assert_no_install_claim(payload, context)
    status = str(payload.get("status", "")).upper()
    bool_map = dict(_walk_bool_keys(payload))
    failed_signal = (
        status in ("SAFETY_STOP", "ERROR", "FAIL", "FAILED", "MISMATCH", "BLOCKED", "UNVERIFIED")
        or bool_map.get("verified") is False
        or bool_map.get("local_integrity_verified") is False
        or bool_map.get("restored_verified") is False
        or bool_map.get("all_matched") is False
    )
    _assert(failed_signal, f"{context}: expected failure/mismatch status in JSON output")


def _run_cli(
    bin_path: Path,
    qemu_wrapper: list[str],
    args: list[str],
) -> tuple[int, str, str]:
    cmd = [*qemu_wrapper, str(bin_path), *args]
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _parse_json_stdout(stdout: str, context: str) -> dict[str, Any]:
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{context}: stdout is not valid JSON: {exc}") from exc
    _assert(isinstance(parsed, dict), f"{context}: JSON root must be an object")
    return parsed


def _generate_python_probe_report(work_root: Path, serial: str) -> dict[str, Any]:
    state_path = work_root / "mock-adb-state.json"
    mock_adb = work_root / "mock-adb"
    state = {
        "devices": [
            {
                "serial": serial,
                "state": "device",
                "props": {
                    "ro.product.manufacturer": "Pico",
                    "ro.product.brand": "Pico",
                    "ro.product.model": "PICO 4",
                    "ro.product.device": "phoenix",
                    "ro.product.name": "phoenix",
                    "ro.hardware": "qcom",
                    "ro.board.platform": "kona",
                    "ro.boot.hardware": "qcom",
                    "ro.product.cpu.abi": "arm64-v8a",
                    "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
                    "ro.build.version.release": "10",
                    "ro.build.version.sdk": "29",
                    "ro.build.type": "user",
                    "ro.build.tags": "release-keys",
                    "ro.build.display.id": f"5.11.2.S-{serial}",
                    "ro.boot.verifiedbootstate": "green",
                    "ro.boot.flash.locked": "1",
                    "ro.boot.vbmeta.device_state": "locked",
                    "ro.boot.slot_suffix": "_a",
                    "ro.boot.dynamic_partitions": "true",
                    "ro.build.ab_update": "true",
                    "ro.crypto.state": "encrypted",
                    "sys.oem_unlock_allowed": "0",
                },
                "uname": {"-r": "4.19.81-perf+", "-m": "aarch64"},
                "proc": {
                    "/proc/meminfo": "MemTotal:        7912448 kB\nMemFree: 100000 kB\n",
                    "/proc/device-tree/compatible": list(
                        b"pico,phoenix\x00qcom,sxr2130p\x00qcom,sm8250\x00"
                    ),
                    "/proc/device-tree/model": "Qualcomm Technologies, Inc. SXR2130P PICO 4\x00",
                },
            }
        ]
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    mock_adb.write_text(
        _MOCK_ADB_TEMPLATE.format(python=sys.executable, state_path=str(state_path)),
        encoding="utf-8",
    )
    os.chmod(mock_adb, 0o700)
    return run_read_only_probe(usb=True, adb_bin=str(mock_adb), timeout=5.0)


def _create_synthetic_snapshot(snap_dir: Path, opaque_token: str) -> None:
    snap_dir.mkdir(mode=0o700)
    os.chmod(snap_dir, 0o700)
    files_root = snap_dir / PAYLOAD_DIRNAME
    files_root.mkdir(mode=0o700)
    os.chmod(files_root, 0o700)

    payload = {
        "SENTINEL_TOP_04.txt": b"synthetic top-level snapshot note\n",
        ".hidden_dir/SENTINEL_CFG_05.json": b'{"mode":"synthetic"}\n',
        "Android/data/com.example.demo/SENTINEL_SAVE_03.dat": b"SYNTHETIC-SAVE-BYTES-0123456789",
    }
    records: list[dict[str, Any]] = []
    total_bytes = 0
    for relpath, data in sorted(payload.items()):
        parts = relpath.split("/")
        cur = files_root
        for sub in parts[:-1]:
            cur = cur / sub
            cur.mkdir(mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        fpath = cur / parts[-1]
        fpath.write_bytes(data)
        os.chmod(fpath, 0o600)
        records.append(
            {
                "relpath": relpath,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "source_digest_status": "matched",
                "source_sha256_verified": True,
                "opaque_capture_note": opaque_token,
            }
        )
        total_bytes += len(data)

    manifest = {
        "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "payload_root": PAYLOAD_DIRNAME,
        "source_root": "/storage/emulated/0",
        "full_os_or_internal_data_backup": False,
        "is_frico_allowlist_backup": False,
        "implies_install_readiness": False,
        "opaque_header_note": opaque_token,
        "file_count": len(records),
        "total_bytes": total_bytes,
        "files": records,
    }
    mpath = snap_dir / SNAPSHOT_MANIFEST_FILENAME
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(mpath, 0o600)


def _flip_first_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    _assert(len(data) > 0, f"Cannot flip byte in empty file {path.name}")
    data[0] ^= 0x01
    path.write_bytes(bytes(data))
    os.chmod(path, 0o600)


def run_interop_suite(bin_path: Path, qemu_wrapper: list[str]) -> list[str]:
    completed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="frico-rs-interop-") as td:
        root = Path(td).resolve(strict=True)
        os.chmod(root, 0o700)

        serial_sentinel = "PA8110SENTINEL99"
        root_name = root.name
        opaque_sentinel = "OPAQUE_SECRET_TOKEN_77"
        file_sentinels = [
            "SENTINEL_SHOT_01.jpg",
            "SENTINEL_NOTE_02.txt",
            "SENTINEL_SAVE_03.dat",
            "SENTINEL_TOP_04.txt",
            "SENTINEL_CFG_05.json",
        ]
        all_sentinels = [
            root_name,
            str(root),
            "SECRETDIR",
            serial_sentinel,
            opaque_sentinel,
            *file_sentinels,
        ]

        # 1. Generate real Python allowlist v1 backup, verify report, and exported restored copy.
        export_src = root / "synthetic-mtp-export-SECRETDIR"
        (export_src / "DCIM" / "Camera").mkdir(parents=True)
        (export_src / "Documents").mkdir(parents=True)
        (export_src / "DCIM" / "Camera" / "SENTINEL_SHOT_01.jpg").write_bytes(b"SYNTH-JPEG-DATA-01")
        (export_src / "Documents" / "SENTINEL_NOTE_02.txt").write_bytes(b"synthetic note payload\n")

        backup_v1_dir = root / "private-backup-v1-SECRETDIR"
        restored_v1_dir = root / "private-restored-v1-SECRETDIR"
        py_create = create_backup(dest=backup_v1_dir, from_export=export_src)
        _assert(py_create["verified"] is True, "Python create_backup failed")
        py_verify = verify_backup(backup_v1_dir)
        _assert(py_verify["verified"] is True, "Python verify_backup failed")
        py_export = export_backup(backup_v1_dir, dest=restored_v1_dir)
        _assert(py_export["readback_verified"] is True, "Python export_backup failed")

        py_backup_verify_json = root / "py-backup-verify.json"
        py_backup_verify_json.write_text(json.dumps(py_verify, indent=2) + "\n", encoding="utf-8")

        # 2. Generate real Python sanitized frico.probe.v1 and compare device assess.
        probe_report = _generate_python_probe_report(root, serial_sentinel)
        _assert(serial_sentinel not in json.dumps(probe_report), "Python probe leaked serial")
        probe_path = root / "py-probe.json"
        probe_path.write_text(json.dumps(probe_report, indent=2) + "\n", encoding="utf-8")

        py_assess_plain = assess_probe_report(probe_report)
        py_assess_with_bkp = assess_probe_report(probe_report, backup_verification=py_verify)

        rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", "json", "device", "assess", str(probe_path)])
        _assert(rc == 0, f"device assess (plain) exited {rc}: {err}")
        _assert_no_leaks(out + err, all_sentinels, "device assess plain")
        rs_assess_plain = _parse_json_stdout(out, "device assess plain")
        _assert(rs_assess_plain.get("schema_version") == "frico.assessment.v1", "wrong assessment schema")
        _assert(
            rs_assess_plain.get("overall_status") == py_assess_plain["overall_status"],
            "Rust/Python overall_status mismatch",
        )
        _assert_no_install_claim(rs_assess_plain, "device assess plain")

        rc, out, err = _run_cli(
            bin_path,
            qemu_wrapper,
            [
                "--format",
                "json",
                "device",
                "assess",
                str(probe_path),
                "--backup-verify-json",
                str(py_backup_verify_json),
            ],
        )
        _assert(rc == 0, f"device assess (+backup) exited {rc}: {err}")
        _assert_no_leaks(out + err, all_sentinels, "device assess +backup")
        rs_assess_bkp = _parse_json_stdout(out, "device assess +backup")
        _assert(
            rs_assess_bkp.get("overall_status") == py_assess_with_bkp["overall_status"],
            "Rust/Python overall_status (+backup) mismatch",
        )
        _assert_no_install_claim(rs_assess_bkp, "device assess +backup")
        bkp_gate = next(
            (g for g in rs_assess_bkp.get("gates", []) if g.get("gate_id") == "pre_install_backup_and_recovery"),
            None,
        )
        _assert(bkp_gate is not None, "missing pre_install_backup_and_recovery gate")
        _assert(bkp_gate.get("status") == "BLOCKED", "backup gate must stay BLOCKED")
        _assert(
            bkp_gate.get("evidence", {}).get("shared_file_backup_verified") is True,
            "Rust device assess did not recognize verified Python frico.backup.v1 report",
        )

        # Incompatible non-PICO probe (preserving spoofed identity header) must exit 2.
        non_pico = copy.deepcopy(probe_report)
        _assert(
            non_pico.get("identity", {}).get("status") == "confirmed_pico4_candidate",
            "expected spoofable confirmed_pico4_candidate header in probe fixture",
        )
        non_pico["properties"]["identity"]["ro.product.manufacturer"] = "Samsung"
        non_pico["properties"]["identity"]["ro.product.brand"] = "Samsung"
        non_pico["properties"]["identity"]["ro.product.model"] = "SM-S928U"
        non_pico_path = root / "non-pico-probe.json"
        non_pico_path.write_text(json.dumps(non_pico, indent=2) + "\n", encoding="utf-8")
        rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", "json", "device", "assess", str(non_pico_path)])
        _assert(rc == 2, f"incompatible device assess expected rc=2, got {rc}")
        _assert_no_leaks(out + err, all_sentinels, "device assess incompatible")
        rs_non_pico = _parse_json_stdout(out, "device assess incompatible")
        _assert(rs_non_pico.get("target_compatible") is False, "non-PICO must report target_compatible=False")
        _assert_no_install_claim(rs_non_pico, "device assess incompatible")
        completed.append("device_assess_python_rust_interop")

        # 3. Rust backup verify on Python allowlist v1 backup (with and without restored copy + corruption).
        for fmt in ("json", "text"):
            rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", fmt, "backup", "verify", str(backup_v1_dir)])
            _assert(rc == 0, f"backup verify v1 ({fmt}) exited {rc}: {err}")
            _assert_no_leaks(out + err, all_sentinels, f"backup verify v1 ({fmt})")
            if fmt == "json":
                _assert_backup_verified_json(_parse_json_stdout(out, "backup verify v1"), "backup verify v1")

        rc, out, err = _run_cli(
            bin_path,
            qemu_wrapper,
            ["--format", "json", "backup", "verify", str(backup_v1_dir), "--restored", str(restored_v1_dir)],
        )
        _assert(rc == 0, f"backup verify v1 --restored exited {rc}: {err}")
        _assert_no_leaks(out + err, all_sentinels, "backup verify v1 --restored")
        rs_bkp_v1_restored = _parse_json_stdout(out, "backup verify v1 --restored")
        _assert_backup_verified_json(rs_bkp_v1_restored, "backup verify v1 --restored")

        # Feed genuine Rust allowlist frico.rs.backup.verify.v1 report into `device assess`.
        rs_bkp_v1_json = root / "rs-backup-v1-verify.json"
        rs_bkp_v1_json.write_text(out, encoding="utf-8")
        rc, out_dev, err_dev = _run_cli(
            bin_path,
            qemu_wrapper,
            [
                "--format",
                "json",
                "device",
                "assess",
                str(probe_path),
                "--backup-verify-json",
                str(rs_bkp_v1_json),
            ],
        )
        _assert(rc == 0, f"device assess (+Rust allowlist report) exited {rc}: {err_dev}")
        _assert_no_leaks(out_dev + err_dev, all_sentinels, "device assess +Rust allowlist")
        rs_assess_rs_bkp = _parse_json_stdout(out_dev, "device assess +Rust allowlist")
        _assert_no_install_claim(rs_assess_rs_bkp, "device assess +Rust allowlist")
        rs_bkp_gate = next(
            (g for g in rs_assess_rs_bkp.get("gates", []) if g.get("gate_id") == "pre_install_backup_and_recovery"),
            None,
        )
        _assert(rs_bkp_gate is not None and rs_bkp_gate.get("status") == "BLOCKED", "Rust allowlist gate must stay BLOCKED")
        _assert(
            rs_bkp_gate.get("evidence", {}).get("shared_file_backup_verified") is True,
            "Rust device assess must accept verified Rust allowlist backup report",
        )

        # Post-export byte corruption in restored allowlist copy.
        _flip_first_byte(restored_v1_dir / "DCIM" / "Camera" / "SENTINEL_SHOT_01.jpg")
        rc, out, err = _run_cli(
            bin_path,
            qemu_wrapper,
            ["--format", "json", "backup", "verify", str(backup_v1_dir), "--restored", str(restored_v1_dir)],
        )
        _assert(rc == 2, f"corrupted v1 restored copy expected rc=2, got {rc}")
        _assert_no_leaks(out + err, all_sentinels, "backup verify v1 restored corruption")
        _assert_backup_failed_json(
            _parse_json_stdout(out, "backup verify v1 restored corruption"),
            "backup verify v1 restored corruption",
        )

        # Rejected failed Rust backup report must NOT satisfy device assess backup gate.
        rs_bkp_bad_json = root / "rs-backup-v1-corrupt.json"
        rs_bkp_bad_json.write_text(out, encoding="utf-8")
        rc, out_bad_dev, err_bad_dev = _run_cli(
            bin_path,
            qemu_wrapper,
            [
                "--format",
                "json",
                "device",
                "assess",
                str(probe_path),
                "--backup-verify-json",
                str(rs_bkp_bad_json),
            ],
        )
        _assert(rc == 0, f"device assess (+failed Rust report) exited {rc}: {err_bad_dev}")
        _assert_no_leaks(out_bad_dev + err_bad_dev, all_sentinels, "device assess +failed Rust report")
        rs_assess_bad = _parse_json_stdout(out_bad_dev, "device assess +failed Rust report")
        _assert_no_install_claim(rs_assess_bad, "device assess +failed Rust report")
        bad_gate = next(
            (g for g in rs_assess_bad.get("gates", []) if g.get("gate_id") == "pre_install_backup_and_recovery"),
            None,
        )
        _assert(bad_gate is not None and bad_gate.get("status") == "BLOCKED", "failed Rust backup gate must stay BLOCKED")
        _assert(
            bad_gate.get("evidence", {}).get("shared_file_backup_verified") is False,
            "Rust device assess must reject failed Rust backup report",
        )

        # Source byte corruption in allowlist backup.
        _flip_first_byte(backup_v1_dir / "files" / "Documents" / "SENTINEL_NOTE_02.txt")
        rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", "json", "backup", "verify", str(backup_v1_dir)])
        _assert(rc == 2, f"corrupted v1 backup expected rc=2, got {rc}")
        _assert_no_leaks(out + err, all_sentinels, "backup verify v1 source corruption")
        _assert_backup_failed_json(
            _parse_json_stdout(out, "backup verify v1 source corruption"),
            "backup verify v1 source corruption",
        )
        completed.append("backup_allowlist_v1_python_rust_interop")

        # 4. Rust backup verify on Python shared-snapshot v1 (with and without restored copy + corruption).
        snap_dir = root / "private-snapshot-v1-SECRETDIR"
        snap_restored_dir = root / "private-snapshot-restored-SECRETDIR"
        _create_synthetic_snapshot(snap_dir, opaque_sentinel)
        py_snap_v = verify_shared_snapshot(snap_dir)
        _assert(py_snap_v["local_integrity_verified"] is True, "Python verify_shared_snapshot failed")
        py_snap_e = export_shared_snapshot(snap_dir, dest=snap_restored_dir)
        _assert(py_snap_e["readback_verified"] is True, "Python export_shared_snapshot failed")

        for fmt in ("json", "text"):
            rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", fmt, "backup", "verify", str(snap_dir)])
            _assert(rc == 0, f"snapshot verify ({fmt}) exited {rc}: {err}")
            _assert_no_leaks(out + err, all_sentinels, f"snapshot verify ({fmt})")
            if fmt == "json":
                _assert_backup_verified_json(_parse_json_stdout(out, "snapshot verify"), "snapshot verify")

        rc, out, err = _run_cli(
            bin_path,
            qemu_wrapper,
            ["--format", "json", "backup", "verify", str(snap_dir), "--restored", str(snap_restored_dir)],
        )
        _assert(rc == 0, f"snapshot verify --restored exited {rc}: {err}")
        _assert_no_leaks(out + err, all_sentinels, "snapshot verify --restored")
        _assert_backup_verified_json(
            _parse_json_stdout(out, "snapshot verify --restored"),
            "snapshot verify --restored",
        )

        # Rust shared-snapshot report must NEVER satisfy device assess allowlist backup gate.
        rs_snap_json = root / "rs-snapshot-v1-verify.json"
        rs_snap_json.write_text(out, encoding="utf-8")
        rc, out_snap_dev, err_snap_dev = _run_cli(
            bin_path,
            qemu_wrapper,
            [
                "--format",
                "json",
                "device",
                "assess",
                str(probe_path),
                "--backup-verify-json",
                str(rs_snap_json),
            ],
        )
        _assert(rc == 0, f"device assess (+Rust snapshot report) exited {rc}: {err_snap_dev}")
        _assert_no_leaks(out_snap_dev + err_snap_dev, all_sentinels, "device assess +Rust snapshot")
        rs_assess_snap = _parse_json_stdout(out_snap_dev, "device assess +Rust snapshot")
        _assert_no_install_claim(rs_assess_snap, "device assess +Rust snapshot")
        snap_gate = next(
            (g for g in rs_assess_snap.get("gates", []) if g.get("gate_id") == "pre_install_backup_and_recovery"),
            None,
        )
        _assert(snap_gate is not None and snap_gate.get("status") == "BLOCKED", "snapshot gate must stay BLOCKED")
        _assert(
            snap_gate.get("evidence", {}).get("shared_file_backup_verified") is False,
            "Rust device assess must reject Rust shared-snapshot report",
        )

        # Post-export byte corruption in restored snapshot copy.
        _flip_first_byte(snap_restored_dir / "Android" / "data" / "com.example.demo" / "SENTINEL_SAVE_03.dat")
        rc, out, err = _run_cli(
            bin_path,
            qemu_wrapper,
            ["--format", "json", "backup", "verify", str(snap_dir), "--restored", str(snap_restored_dir)],
        )
        _assert(rc == 2, f"corrupted snapshot restored copy expected rc=2, got {rc}")
        _assert_no_leaks(out + err, all_sentinels, "snapshot verify restored corruption")
        _assert_backup_failed_json(
            _parse_json_stdout(out, "snapshot verify restored corruption"),
            "snapshot verify restored corruption",
        )

        # Source byte corruption in snapshot.
        _flip_first_byte(snap_dir / "files" / "SENTINEL_TOP_04.txt")
        rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", "json", "backup", "verify", str(snap_dir)])
        _assert(rc == 2, f"corrupted snapshot source expected rc=2, got {rc}")
        _assert_no_leaks(out + err, all_sentinels, "snapshot verify source corruption")
        _assert_backup_failed_json(
            _parse_json_stdout(out, "snapshot verify source corruption"),
            "snapshot verify source corruption",
        )
        completed.append("backup_shared_snapshot_v1_python_rust_interop")

        # 5. CLI invalid-arg error privacy check.
        bad_arg = "/tmp/SENTINEL_CLI_ARG_88"
        rc, out, err = _run_cli(bin_path, qemu_wrapper, ["--format", "json", "--unknown-flag", bad_arg])
        _assert(rc == 2, f"invalid CLI args expected rc=2, got {rc}")
        _assert_no_leaks(out + err, [bad_arg, "SENTINEL_CLI_ARG_88"], "invalid CLI args")
        err_json = _parse_json_stdout(out, "invalid CLI args")
        _assert(err_json.get("status") == "SAFETY_STOP", "expected SAFETY_STOP on invalid CLI args")
        _assert(err_json.get("stop_code") == "INVALID_CLI_OPTIONS", "expected INVALID_CLI_OPTIONS")
        completed.append("cli_error_privacy")

    return completed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Offline synthetic Python <-> Rust interoperability test for an already-compiled "
            "`frico-rs` executable (no build steps, no real host/device data)."
        )
    )
    parser.add_argument(
        "--bin",
        required=True,
        dest="bin_path",
        help="Explicit path to an already-compiled `frico-rs` executable.",
    )
    parser.add_argument(
        "--qemu-wrapper",
        nargs=argparse.REMAINDER,
        default=[],
        help="Optional experimental wrapper command prefix placed last (e.g. `--qemu-wrapper bwrap ... -- qemu-aarch64`).",
    )
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    qemu_wrapper: list[str] = []
    if "--qemu-wrapper" in raw_argv:
        idx = raw_argv.index("--qemu-wrapper")
        qemu_wrapper = raw_argv[idx + 1 :]
        raw_argv = raw_argv[:idx]
        if not qemu_wrapper:
            parser.error("--qemu-wrapper requires at least one command token")

    args = parser.parse_args(raw_argv)
    bin_path = Path(args.bin_path)
    if not bin_path.exists() or not stat.S_ISREG(bin_path.stat().st_mode):
        print("interop error: --bin must point to an existing regular compiled executable.", file=sys.stderr)
        return 2

    try:
        checks = run_interop_suite(bin_path, qemu_wrapper)
    except AssertionError as exc:
        print(f"INTEROP FAIL: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"status": "PASS", "checks": checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
