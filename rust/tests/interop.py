# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone offline Python <-> Rust (`frico-rs`) interoperability verification.

Uses solely synthetic temporary directories and Frico's existing Python production
APIs as the independent reference (no live hardware, ADB, USB, network, or real
owner files). Requires an explicit path to an already-compiled `frico-rs` binary.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import TypedDict, TypeGuard
from unittest.mock import patch

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from frico.backup import (
    PAYLOAD_DIRNAME,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    create_backup,
    export_backup,
    export_shared_snapshot,
    verify_backup,
    verify_shared_snapshot,
)
from frico.compat import assess_probe_report
from frico.probe import run_read_only_probe
from frico.recovery import PARTITION_ROLES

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


class _ReferenceEntry(TypedDict):
    role: str
    path: str
    size: int
    sha256: str


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _is_str_dict(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict) and all(isinstance(k, str) for k in value)


def _require_dict(value: object, context: str) -> dict[str, object]:
    if not _is_str_dict(value):
        raise AssertionError(
            f"{context}: JSON value must be an object with string keys"
        )
    return value


def _nested_dict(
    root: dict[str, object], *keys: str, context: str
) -> dict[str, object]:
    current = root
    for key in keys:
        current = _require_dict(current.get(key), f"{context}.{key}")
    return current


def _is_object_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _require_list(value: object, context: str) -> list[object]:
    if not _is_object_list(value):
        raise AssertionError(f"{context}: JSON value must be a list")
    return value


def _require_gate(
    report: Mapping[str, object], gate_id: str, context: str
) -> dict[str, object]:
    for item in _require_list(report.get("gates"), f"{context} gates"):
        gate = _require_dict(item, f"{context} gate")
        if gate.get("gate_id") == gate_id:
            return gate
    raise AssertionError(f"{context}: missing {gate_id} gate")


def _assert_no_leaks(combined_output: str, sentinels: list[str], context: str) -> None:
    lowered = combined_output.lower()
    for token in sentinels:
        if token and token.lower() in lowered:
            raise AssertionError(f"{context}: output leaked sensitive token {token!r}")


def _walk_bool_keys(obj: object) -> list[tuple[str, bool]]:
    found: list[tuple[str, bool]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and isinstance(v, bool):
                found.append((k, v))
            else:
                found.extend(_walk_bool_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_walk_bool_keys(item))
    return found


def _assert_no_install_claim(payload: Mapping[str, object], context: str) -> None:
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


_FAILURE_STATUSES = (
    "SAFETY_STOP",
    "ERROR",
    "FAIL",
    "FAILED",
    "MISMATCH",
    "BLOCKED",
    "UNVERIFIED",
)


def _assert_backup_verified_json(payload: Mapping[str, object], context: str) -> None:
    _assert(isinstance(payload, dict), f"{context}: JSON output must be an object")
    _assert_no_install_claim(payload, context)
    status = payload.get("status")
    if isinstance(status, str):
        _assert(
            status.upper() not in _FAILURE_STATUSES,
            f"{context}: unexpected failure status {status!r}",
        )
    bool_map = dict(_walk_bool_keys(payload))
    for bad_key in (
        "verified",
        "local_integrity_verified",
        "restored_verified",
        "source_verified",
    ):
        if bad_key in bool_map:
            _assert(bool_map[bad_key] is True, f"{context}: {bad_key} must be True")
    positive = (
        bool_map.get("verified") is True
        or bool_map.get("local_integrity_verified") is True
        or (isinstance(status, str) and status.upper() in ("PASS", "OK", "VERIFIED"))
    )
    _assert(positive, f"{context}: JSON report did not assert verified/pass state")


def _assert_backup_failed_json(payload: Mapping[str, object], context: str) -> None:
    _assert(isinstance(payload, dict), f"{context}: JSON output must be an object")
    _assert_no_install_claim(payload, context)
    status = str(payload.get("status", "")).upper()
    bool_map = dict(_walk_bool_keys(payload))
    failed_signal = (
        status in _FAILURE_STATUSES
        or bool_map.get("verified") is False
        or bool_map.get("local_integrity_verified") is False
        or bool_map.get("restored_verified") is False
        or bool_map.get("all_matched") is False
    )
    _assert(
        failed_signal, f"{context}: expected failure/mismatch status in JSON output"
    )


def _run_cli(
    bin_path: Path,
    qemu_wrapper: list[str],
    args: list[str],
    *,
    cwd: Path | None = None,
    payload: str | None = None,
) -> tuple[int, str, str]:
    cmd = [*qemu_wrapper, str(bin_path), *args]
    proc = subprocess.run(
        cmd,
        input=payload,
        stdin=subprocess.DEVNULL if payload is None else None,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        cwd=cwd,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _run_python_assess(
    args: list[str], fmt: str, *, cwd: Path | None = None
) -> tuple[int, str, str]:
    result = subprocess.run(
        [sys.executable, "-B", "-m", "frico", "assess", *args, "--format", fmt],
        env={**os.environ, "PYTHONPATH": str(SRC_DIR)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        cwd=cwd,
    )
    return result.returncode, result.stdout, result.stderr


def _parse_json_stdout(stdout: str, context: str) -> dict[str, object]:
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{context}: stdout is not valid JSON: {exc}") from exc
    return _require_dict(parsed, f"{context}: JSON root")


@dataclass(frozen=True)
class _CliRunner:
    bin_path: Path
    wrapper: list[str]
    sentinels: list[str]

    def json(
        self,
        args: list[str],
        context: str,
        *,
        expected_rc: int = 0,
        sentinels: list[str] | None = None,
    ) -> tuple[str, dict[str, object]]:
        rc, out, err = _run_cli(
            self.bin_path, self.wrapper, ["--format", "json", *args]
        )
        _assert(
            rc == expected_rc,
            f"{context} expected rc={expected_rc}, got {rc}: {err}",
        )
        _assert_no_leaks(
            out + err, self.sentinels if sentinels is None else sentinels, context
        )
        return out, _parse_json_stdout(out, context)

    def check_backup_gate(
        self,
        probe_path: Path,
        backup_json: Path,
        context: str,
        *,
        expected_verified: bool,
        gate_msg: str,
        verified_msg: str,
        expected_status: str | None = None,
    ) -> None:
        _, payload = self.json(
            [
                "device",
                "assess",
                str(probe_path),
                "--backup-verify-json",
                str(backup_json),
            ],
            context,
        )
        if expected_status is not None:
            _assert(
                payload.get("overall_status") == expected_status,
                f"{context}: Rust/Python overall_status mismatch",
            )
        _assert_no_install_claim(payload, context)
        gate = _require_gate(payload, "pre_install_backup_and_recovery", context)
        _assert(
            gate.get("status") == ("WARN" if expected_verified else "UNKNOWN"), gate_msg
        )
        evidence = _require_dict(gate.get("evidence"), f"{context} gate evidence")
        _assert(
            evidence.get("shared_file_backup_verified") is expected_verified,
            verified_msg,
        )

    def verify_backup(
        self,
        target: Path,
        context: str,
        *,
        restored: Path | None = None,
        expect_ok: bool = True,
        check_text: bool = False,
    ) -> str:
        args = ["backup", "verify", str(target)]
        if restored is not None:
            args.extend(["--restored", str(restored)])
        out, payload = self.json(args, context, expected_rc=0 if expect_ok else 2)
        if expect_ok:
            _assert_backup_verified_json(payload, context)
        else:
            _assert_backup_failed_json(payload, context)
        if check_text:
            rc, text_out, text_err = _run_cli(
                self.bin_path, self.wrapper, ["--format", "text", *args]
            )
            _assert(rc == 0, f"{context} (text) exited {rc}: {text_err}")
            _assert_no_leaks(text_out + text_err, self.sentinels, f"{context} (text)")
        return out


def _check_recovery_assess(
    root: Path,
    probe: dict[str, object],
    bin_path: Path,
    wrapper: list[str],
    sentinels: list[str],
) -> None:
    candidate_path = root / "unlocked-probe.json"
    manifest = root / "recovery-fixture.json"
    candidate = copy.deepcopy(probe)
    _nested_dict(candidate, "properties", "identity", context="candidate").update(
        {
            "ro.product.model": "A8110",
            "ro.product.device": "PICOA8110",
            "ro.product.name": "Phoenix_ovs",
        }
    )
    _nested_dict(candidate, "properties", "boot_and_os", context="candidate").update(
        {
            "ro.build.display.id": "5.13.8",
            "ro.boot.flash.locked": "0",
            "ro.boot.vbmeta.device_state": "unlocked",
            "ro.boot.verifiedbootstate": "orange",
            "sys.oem_unlock_allowed": "0",
        }
    )
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

    def reference_entry(role: str) -> _ReferenceEntry:
        name = f"fixture-{role}.bin"
        payload = f"Fictitious recovery reference: {role}".encode()
        reference = root / name
        reference.write_bytes(payload)
        reference.chmod(0o600)
        digest = hashlib.sha256(payload).hexdigest()
        sentinels.extend((name, digest))
        return {"role": role, "path": name, "size": len(payload), "sha256": digest}

    files = [
        reference_entry(role)
        for role in ("stock_archive", "gpt_layout", *PARTITION_ROLES)
    ]
    sentinels.append(manifest.name)

    def check(
        entries: Sequence[Mapping[str, object]],
        expected: str,
        *,
        location: Path = manifest,
        cwd: Path | None = None,
        requested: list[str] | None = None,
        raw: str | None = None,
    ) -> None:
        doc: dict[str, object] = {
            "schema_version": "frico.recovery.manifest.v1",
            "files": [dict(entry) for entry in entries],
        }
        if requested is not None:
            doc.update(
                schema_version="frico.recovery.manifest.v2",
                requested_partition_roles=requested,
            )
        location.write_text(json.dumps(doc) if raw is None else raw)
        location.chmod(0o600)
        manifest_arg = str(location if cwd is None else location.relative_to(cwd))
        args = [str(candidate_path), "--recovery-manifest", manifest_arg]
        py_rc, py_out, py_err = _run_python_assess(args, "json", cwd=cwd)
        rc, out, err = _run_cli(
            bin_path, wrapper, ["--format", "json", "device", "assess", *args], cwd=cwd
        )
        _assert_no_leaks(out + err + py_out + py_err, sentinels, "recovery assess")
        py_result = _parse_json_stdout(py_out, "Python recovery assess")
        result = _parse_json_stdout(out, "Rust recovery assess")
        if expected in ("partial", "complete"):
            _assert(rc == py_rc == 0, "matching recovery references did not verify")
            for key in (
                "observed_boot_state",
                "already_unlocked",
                "oem_unlock_allowed",
                "recovery_evidence",
            ):
                _assert(
                    result[key] == py_result[key],
                    f"recovery assessment differs for {key}",
                )
            _assert(
                bool(result["already_unlocked"])
                and result["oem_unlock_allowed"] == "0",
                "missing unlocked observation",
            )
            evidence = _require_dict(result["recovery_evidence"], "recovery_evidence")
            completeness_key = (
                "scope_complete" if requested is not None else "checklist_complete"
            )
            _assert(
                evidence[completeness_key] == (expected == "complete"), "wrong coverage"
            )
            _assert(
                not evidence["stock_provenance_verified"]
                and not evidence["restore_capability_verified"],
                "reference matches cannot verify provenance or restore capability",
            )
            privacy = _require_dict(result["privacy_guarantees"], "privacy_guarantees")
            _assert(
                privacy["authorization_granted"] is False,
                "reference matches cannot grant authorization",
            )
            if requested is not None:
                roles = {entry["role"] for entry in entries}
                matched = [role for role in requested if role in roles]
                missing = [role for role in requested if role not in roles]
                for field, want, msg in (
                    ("requested_partition_roles", requested, "scope order changed"),
                    ("matched_partition_roles", matched, "matched roles changed"),
                    ("missing_partition_roles", missing, "missing roles changed"),
                    (
                        "stock_archive_reference_matched",
                        "stock_archive" in roles,
                        "stock archive match changed",
                    ),
                    (
                        "gpt_layout_reference_matched",
                        "gpt_layout" in roles,
                        "layout match changed",
                    ),
                ):
                    _assert(evidence[field] == want, msg)
                _assert(
                    "checklist_complete" not in evidence,
                    "scoped evidence cannot complete the legacy checklist",
                )
                py_text_rc, py_text, py_text_err = _run_python_assess(
                    args, "text", cwd=cwd
                )
                rs_text_rc, rs_text, rs_text_err = _run_cli(
                    bin_path,
                    wrapper,
                    ["--format", "text", "device", "assess", *args],
                    cwd=cwd,
                )
                _assert(py_text_rc == rs_text_rc == 0, "text assessment failed")
                _assert_no_leaks(
                    py_text + py_text_err + rs_text + rs_text_err,
                    sentinels,
                    "text recovery assess",
                )
                for label, values in (
                    ("Requested", requested),
                    ("Matched", matched),
                    ("Missing", missing),
                ):
                    line = f"{label} roles: {', '.join(values) or 'none'}"
                    _assert(
                        line in py_text and line in rs_text,
                        f"text omits {label.lower()} roles",
                    )
            for report in (result, py_result):
                _assert_no_install_claim(report, "recovery assess")
                _assert(
                    report["ram_boot_ready"] is False,
                    "recovery evidence cannot establish RAM boot",
                )
                gate = _require_gate(
                    report, "pre_install_backup_and_recovery", "recovery assess"
                )
                _assert(
                    gate["status"] == ("WARN" if entries else "UNKNOWN"),
                    "wrong assessment of recovery coverage",
                )
        else:
            _assert(rc == py_rc == 2, "invalid recovery reference did not fail")
            _assert(
                result["stop_code"] == py_result["stop_code"] == expected,
                "recovery refusal codes differ",
            )

    check(files[:2], "partial")
    check(files, "complete")
    boot, dtbo, vbmeta, recovery, recovery_a, recovery_b = (
        reference_entry(role)
        for role in ("boot", "dtbo", "vbmeta", "recovery", "recovery_a", "recovery_b")
    )
    requested = ["recovery", "vbmeta", "boot", "dtbo"]
    check([], "partial", requested=requested)
    check([*files[:2], boot, recovery], "partial", requested=requested)
    check([boot, dtbo, vbmeta, recovery], "complete", requested=requested)
    check([recovery_b, recovery_a], "complete", requested=["recovery_a", "recovery_b"])
    invalid = "INVALID_RECOVERY_MANIFEST"
    invalid_role = "private-scope-marker"
    sentinels.append(invalid_role)
    for wrong_scope in (
        [],
        ["recovery", "recovery"],
        ["boot", "boot_a"],
        ["recovery", "recovery_a"],
        ["gpt_layout"],
        [invalid_role],
    ):
        check([], invalid, requested=wrong_scope)
    check([boot], invalid, requested=["boot_a"])
    check([recovery_b], invalid, requested=["recovery"])
    check(
        [boot, recovery | {"path": boot["path"]}],
        invalid,
        requested=["boot", "recovery"],
    )
    check([boot, boot | {"path": dtbo["path"]}], invalid, requested=["boot"])
    for extra in (
        '"requested_partition_roles":["boot"],',
        '"scope_complete":true,',
        '"files":NaN,',
    ):
        duplicate = (
            "{" + extra + '"schema_version":"frico.recovery.manifest.v2",'
            '"requested_partition_roles":["recovery"],"files":[]}'
        )
        check([], invalid, requested=["recovery"], raw=duplicate)
    for mutation, code in (
        ({"size": recovery["size"] + 1}, "RECOVERY_REFERENCE_MISMATCH"),
        ({"sha256": boot["sha256"]}, "RECOVERY_REFERENCE_MISMATCH"),
        ({"path": "absent.fixture"}, "UNSAFE_RECOVERY_PATH"),
    ):
        check([recovery | mutation], code, requested=["recovery"])
    ancestor = root / "writable-ancestor"
    private = ancestor / "private"
    private.mkdir(mode=0o700, parents=True)
    reference = private / str(files[0]["path"])
    reference.write_bytes((root / reference.name).read_bytes())
    reference.chmod(0o600)
    nested_manifest = private / manifest.name
    ancestor.chmod(0o777)
    check(files[:1], "UNSAFE_RECOVERY_PATH", location=nested_manifest)
    check(files[:1], "UNSAFE_RECOVERY_PATH", location=nested_manifest, cwd=private)
    ancestor.chmod(0o1777)
    check(files[:1], "partial", location=nested_manifest)
    check(files[:1], "partial", location=nested_manifest, cwd=private)

    check(
        [files[0], {**files[1], "path": files[0]["path"]}], "INVALID_RECOVERY_MANIFEST"
    )
    target = root / str(files[0]["path"])
    alias = root / "fictional-alias.bin"
    os.link(target, alias)
    check(files[:1], "UNSAFE_RECOVERY_PATH")
    alias.unlink()
    alias.symlink_to(target)
    check([{**files[0], "path": alias.name}], "UNSAFE_RECOVERY_PATH")
    target.chmod(0o640)
    check(files[:1], "UNSAFE_RECOVERY_PATH")
    target.chmod(0o600)
    target.write_bytes(bytes(int(files[0]["size"])))
    check(files[:1], "RECOVERY_REFERENCE_MISMATCH")
    _check_assessment_input_boundaries(
        candidate_path, candidate, bin_path, wrapper, sentinels
    )


def _check_assessment_input_boundaries(
    probe_path: Path,
    probe: dict[str, object],
    bin_path: Path,
    wrapper: list[str],
    sentinels: list[str],
) -> None:
    baseline = json.dumps(probe)
    backup = probe_path.with_name("strict-backup-fixture.json")
    sentinel = "PRIVATE_PROBE_FIELD_26"
    sentinels = [*sentinels, sentinel]

    def run(
        args: list[str], fmt: str = "json"
    ) -> tuple[tuple[int, str], tuple[int, str]]:
        py_rc, py_out, py_err = _run_python_assess(args, fmt)
        rs_rc, rs_out, rs_err = _run_cli(
            bin_path, wrapper, ["--format", fmt, "device", "assess", *args]
        )
        _assert_no_leaks(
            py_out + py_err + rs_out + rs_err, sentinels, "assessment input boundaries"
        )
        return (py_rc, py_out), (rs_rc, rs_out)

    for field in (
        f'"{sentinel}":NaN',
        f'"{sentinel}":Infinity',
        f'"{sentinel}":-Infinity',
        f'"{sentinel}":1e999',
        f'"{sentinel}":0,"{sentinel}":1',
    ):
        probe_path.write_text("{" + field + "," + baseline[1:], encoding="utf-8")
        for rc, out in run([str(probe_path)]):
            _assert(
                rc == 2
                and _parse_json_stdout(out, "invalid probe")["stop_code"]
                == "INVALID_PROBE_JSON",
                "invalid JSON probe was not refused",
            )

        probe_path.write_text(baseline, encoding="utf-8")
        backup.write_text("{" + field + "}", encoding="utf-8")
        for rc, out in run([str(probe_path), "--backup-verify-json", str(backup)]):
            _assert(
                rc == 2
                and _parse_json_stdout(out, "invalid backup")["stop_code"]
                == "INVALID_BACKUP_VERIFY_JSON",
                "invalid JSON backup report was not refused",
            )

    for sibling in ("PICO 4Pro", "PICO 4Enterprise"):
        wrong_sibling = copy.deepcopy(probe)
        _nested_dict(
            wrong_sibling, "runtime_observed", "device_tree", context="wrong sibling"
        )["model"] = sibling
        probe_path.write_text(json.dumps(wrong_sibling), encoding="utf-8")
        (py_rc, py_out), (rs_rc, rs_out) = run([str(probe_path)])
        _assert(
            py_rc == 0 and rs_rc == 2,
            "wrong sibling changed established CLI exit semantics",
        )
        stdin_rc, stdin_out, stdin_err = _run_cli(
            bin_path,
            wrapper,
            ["device", "python-v1"],
            payload=json.dumps({"operation": "probe", "probe": wrong_sibling}),
        )
        _assert_no_leaks(stdin_out + stdin_err, sentinels, "stdin assessment bridge")
        projection = _parse_json_stdout(stdin_out, "stdin assessment bridge")
        _assert(
            stdin_rc == 0 and projection["protocol"] == "frico.assessment.bridge.v1",
            "wrong stdin assessment protocol or status",
        )
        _assert(
            projection["result"]
            == _parse_json_stdout(py_out, "Python sibling assessment"),
            "stdin and saved Python assessments differ across runtimes",
        )
        for out in (py_out, rs_out):
            assessment = _parse_json_stdout(out, "wrong device-tree sibling")
            _assert(
                assessment["observed_boot_state"] == "unknown"
                and not assessment["already_unlocked"],
                "wrong device-tree sibling was recognized",
            )

    private_fields = copy.deepcopy(probe)
    _nested_dict(private_fields, "identity", context="private probe")["status"] = (
        sentinel
    )
    _nested_dict(
        private_fields, "properties", "boot_and_os", context="private probe"
    ).update(
        dict.fromkeys(
            ("ro.build.ab_update", "ro.boot.slot_suffix", "ro.boot.dynamic_partitions"),
            sentinel,
        )
    )
    probe_path.write_text(json.dumps(private_fields), encoding="utf-8")
    run([str(probe_path)], "text")
    for _, out in run([str(probe_path)]):
        assessment = _parse_json_stdout(out, "canonical probe labels")
        target_evidence = _require_dict(
            _require_gate(assessment, "target_identity", "canonical probe labels").get(
                "evidence"
            ),
            "target_identity evidence",
        )
        auth_evidence = _require_dict(
            _require_gate(
                assessment, "bootloader_authorization", "canonical probe labels"
            ).get("evidence"),
            "bootloader_authorization evidence",
        )
        _assert(
            target_evidence["reported_status"] == "unrecognized_status",
            "unexpected target status was not canonicalized",
        )
        _assert(
            list(auth_evidence.values()).count("unrecognized") == 3,
            "optional boot properties were not canonicalized",
        )


def _generate_python_probe_report(work_root: Path, serial: str) -> dict[str, object]:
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
    return _require_dict(
        run_read_only_probe(usb=True, adb_bin=str(mock_adb), timeout=5.0),
        "Python probe report",
    )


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
    records: list[dict[str, object]] = []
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
        (export_src / "DCIM" / "Camera" / "SENTINEL_SHOT_01.jpg").write_bytes(
            b"SYNTH-JPEG-DATA-01"
        )
        (export_src / "Documents" / "SENTINEL_NOTE_02.txt").write_bytes(
            b"synthetic note payload\n"
        )

        backup_v1_dir = root / "private-backup-v1-SECRETDIR"
        restored_v1_dir = root / "private-restored-v1-SECRETDIR"
        py_create = create_backup(dest=backup_v1_dir, from_export=export_src)
        _assert(py_create["verified"] is True, "Python create_backup failed")
        py_verify = verify_backup(backup_v1_dir)
        _assert(py_verify["verified"] is True, "Python verify_backup failed")
        py_export = export_backup(backup_v1_dir, dest=restored_v1_dir)
        _assert(py_export["readback_verified"] is True, "Python export_backup failed")

        py_backup_verify_json = root / "py-backup-verify.json"
        py_backup_verify_json.write_text(
            json.dumps(py_verify, indent=2) + "\n", encoding="utf-8"
        )

        # 2. Generate real Python sanitized frico.probe.v1 and compare device assess.
        probe_report = _generate_python_probe_report(root, serial_sentinel)
        _assert(
            serial_sentinel not in json.dumps(probe_report),
            "Python probe leaked serial",
        )
        probe_path = root / "py-probe.json"
        probe_path.write_text(
            json.dumps(probe_report, indent=2) + "\n", encoding="utf-8"
        )

        py_rc, py_out, py_err = _run_python_assess([str(probe_path)], "json")
        _assert(py_rc == 0, "Python assess without a manifest failed")
        _assert_no_leaks(py_out + py_err, all_sentinels, "Python device assess plain")
        py_assess_plain = _parse_json_stdout(py_out, "Python device assess plain")
        py_assess_with_bkp = assess_probe_report(
            probe_report, backup_verification=py_verify
        )

        cli = _CliRunner(bin_path, qemu_wrapper, all_sentinels)
        _, rs_assess_plain = cli.json(
            ["device", "assess", str(probe_path)], "device assess plain"
        )
        _assert(
            rs_assess_plain.get("schema_version") == "frico.assessment.v1",
            "wrong assessment schema",
        )
        _assert(
            rs_assess_plain["recovery_evidence"]
            is py_assess_plain["recovery_evidence"]
            is None,
            "assessment without a manifest must not claim recovery evidence",
        )
        _assert(
            rs_assess_plain.get("overall_status") == py_assess_plain["overall_status"],
            "Rust/Python overall_status mismatch",
        )
        _assert_no_install_claim(rs_assess_plain, "device assess plain")

        cli.check_backup_gate(
            probe_path,
            py_backup_verify_json,
            "device assess +backup",
            expected_verified=True,
            expected_status=py_assess_with_bkp["overall_status"],
            gate_msg="backup coverage status mismatch",
            verified_msg="Rust device assess did not recognize verified Python frico.backup.v1 report",
        )

        # Incompatible non-PICO probe (preserving spoofed identity header) must exit 2.
        non_pico = copy.deepcopy(probe_report)
        _assert(
            _nested_dict(non_pico, "identity", context="non-PICO").get("status")
            == "confirmed_pico4_candidate",
            "expected spoofable confirmed_pico4_candidate header in probe fixture",
        )
        _nested_dict(non_pico, "properties", "identity", context="non-PICO").update(
            {
                "ro.product.manufacturer": "Samsung",
                "ro.product.brand": "Samsung",
                "ro.product.model": "SM-S928U",
            }
        )
        non_pico_path = root / "non-pico-probe.json"
        non_pico_path.write_text(
            json.dumps(non_pico, indent=2) + "\n", encoding="utf-8"
        )
        _, rs_non_pico = cli.json(
            ["device", "assess", str(non_pico_path)],
            "device assess incompatible",
            expected_rc=2,
        )
        _assert(
            rs_non_pico.get("target_compatible") is False,
            "non-PICO must report target_compatible=False",
        )
        _assert_no_install_claim(rs_non_pico, "device assess incompatible")
        completed.append("device_assess_python_rust_interop")
        _check_recovery_assess(
            root, probe_report, bin_path, qemu_wrapper, all_sentinels
        )
        completed.append("recovery_assess_python_rust_interop")

        # 3. Rust backup verify on Python allowlist v1 backup (with and without restored copy + corruption).
        cli.verify_backup(backup_v1_dir, "backup verify v1", check_text=True)
        out = cli.verify_backup(
            backup_v1_dir, "backup verify v1 --restored", restored=restored_v1_dir
        )

        # Feed genuine Rust allowlist frico.rs.backup.verify.v1 report into `device assess`.
        rs_bkp_v1_json = root / "rs-backup-v1-verify.json"
        rs_bkp_v1_json.write_text(out, encoding="utf-8")
        cli.check_backup_gate(
            probe_path,
            rs_bkp_v1_json,
            "device assess +Rust allowlist",
            expected_verified=True,
            gate_msg="Rust allowlist coverage status mismatch",
            verified_msg="Rust device assess must accept verified Rust allowlist backup report",
        )

        # Post-export byte corruption in restored allowlist copy.
        _flip_first_byte(restored_v1_dir / "DCIM" / "Camera" / "SENTINEL_SHOT_01.jpg")
        out = cli.verify_backup(
            backup_v1_dir,
            "backup verify v1 restored corruption",
            restored=restored_v1_dir,
            expect_ok=False,
        )

        # Rejected failed Rust backup report must NOT satisfy device assess backup gate.
        rs_bkp_bad_json = root / "rs-backup-v1-corrupt.json"
        rs_bkp_bad_json.write_text(out, encoding="utf-8")
        cli.check_backup_gate(
            probe_path,
            rs_bkp_bad_json,
            "device assess +failed Rust report",
            expected_verified=False,
            gate_msg="failed Rust backup coverage status mismatch",
            verified_msg="Rust device assess must reject failed Rust backup report",
        )

        # Source byte corruption in allowlist backup.
        _flip_first_byte(backup_v1_dir / "files" / "Documents" / "SENTINEL_NOTE_02.txt")
        cli.verify_backup(
            backup_v1_dir, "backup verify v1 source corruption", expect_ok=False
        )
        completed.append("backup_allowlist_v1_python_rust_interop")

        # 4. Rust backup verify on Python shared-snapshot v1 (with and without restored copy + corruption).
        snap_dir = root / "private-snapshot-v1-SECRETDIR"
        snap_restored_dir = root / "private-snapshot-restored-SECRETDIR"
        _create_synthetic_snapshot(snap_dir, opaque_sentinel)
        py_snap_v = verify_shared_snapshot(snap_dir)
        _assert(
            py_snap_v["local_integrity_verified"] is True,
            "Python verify_shared_snapshot failed",
        )
        py_snap_e = export_shared_snapshot(snap_dir, dest=snap_restored_dir)
        _assert(
            py_snap_e["readback_verified"] is True,
            "Python export_shared_snapshot failed",
        )

        cli.verify_backup(snap_dir, "snapshot verify", check_text=True)
        out = cli.verify_backup(
            snap_dir, "snapshot verify --restored", restored=snap_restored_dir
        )

        # Rust shared-snapshot report must NEVER satisfy device assess allowlist backup gate.
        rs_snap_json = root / "rs-snapshot-v1-verify.json"
        rs_snap_json.write_text(out, encoding="utf-8")
        cli.check_backup_gate(
            probe_path,
            rs_snap_json,
            "device assess +Rust snapshot",
            expected_verified=False,
            gate_msg="snapshot coverage status mismatch",
            verified_msg="Rust device assess must reject Rust shared-snapshot report",
        )

        # Post-export byte corruption in restored snapshot copy.
        _flip_first_byte(
            snap_restored_dir / "Android/data/com.example.demo/SENTINEL_SAVE_03.dat"
        )
        cli.verify_backup(
            snap_dir,
            "snapshot verify restored corruption",
            restored=snap_restored_dir,
            expect_ok=False,
        )

        # Source byte corruption in snapshot.
        _flip_first_byte(snap_dir / "files" / "SENTINEL_TOP_04.txt")
        cli.verify_backup(
            snap_dir, "snapshot verify source corruption", expect_ok=False
        )
        completed.append("backup_shared_snapshot_v1_python_rust_interop")

        # 5. CLI invalid-arg error privacy check.
        bad_arg = "/tmp/SENTINEL_CLI_ARG_88"
        _, err_json = cli.json(
            ["--unknown-flag", bad_arg],
            "invalid CLI args",
            expected_rc=2,
            sentinels=[bad_arg, "SENTINEL_CLI_ARG_88"],
        )
        _assert(
            err_json.get("status") == "SAFETY_STOP",
            "expected SAFETY_STOP on invalid CLI args",
        )
        _assert(
            err_json.get("stop_code") == "INVALID_CLI_OPTIONS",
            "expected INVALID_CLI_OPTIONS",
        )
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
    parser.add_argument(
        "--host-bin",
        type=Path,
        help="Native frico-rs for Python when --bin runs under an emulation wrapper.",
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
    bin_path = Path(args.bin_path).absolute()
    if not bin_path.exists() or not stat.S_ISREG(bin_path.stat().st_mode):
        print(
            "interop error: --bin must point to an existing regular compiled executable.",
            file=sys.stderr,
        )
        return 2

    host_bin = args.host_bin
    if host_bin is None:
        if qemu_wrapper:
            configured = os.environ.get("FRICO_RS_BIN")
            if configured is None:
                parser.error(
                    "emulated interop requires --host-bin or FRICO_RS_BIN for the Python facade"
                )
            host_bin = Path(configured)
        else:
            host_bin = bin_path
    try:
        with patch.dict(os.environ, {"FRICO_RS_BIN": str(host_bin.absolute())}):
            checks = run_interop_suite(bin_path, qemu_wrapper)
    except AssertionError as exc:
        print(f"INTEROP FAIL: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"status": "PASS", "checks": checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
