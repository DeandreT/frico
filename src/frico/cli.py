# SPDX-License-Identifier: MIT
"""Command-line entry point for Frico host-side compatibility tooling."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, NoReturn, Sequence

from . import __version__
from .adb import SafetyStopError
from .backup import (
    create_backup,
    export_backup,
    export_shared_snapshot,
    plan_backup,
    verify_backup,
    verify_shared_snapshot,
)
from .compat import COMPATIBILITY_MATRIX, assess_probe_report
from .image_inspect import ImageInspectionError, inspect_local_artifact
from .probe import run_read_only_probe
from .recovery import RecoveryError


class _CliUsageError(Exception):
    """Sanitized CLI usage error that never echoes raw user arguments or selectors."""

    def __init__(self, message: str, *, stop_code: str = "INVALID_CLI_OPTIONS") -> None:
        super().__init__(message)
        self.message = message
        self.stop_code = stop_code


class _PrivateArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that prevents option parsing from echoing raw selectors."""

    def error(self, message: str) -> NoReturn:
        lowered = message.lower()
        if "one of the arguments --usb --serial is required" in lowered:
            raise _CliUsageError(
                "Explicit target selection is required: pass `--usb` for one connected USB headset "
                "or `--serial <USB_SERIAL>` when multiple USB devices are attached.",
                stop_code="MISSING_TARGET_SELECTOR",
            )
        if "one of the arguments --usb --serial --from-export is required" in lowered:
            raise _CliUsageError(
                "Explicit source selection is required: pass `--usb` for one connected USB headset, "
                "`--serial <USB_SERIAL>`, or `--from-export <DIR>` for an offline exported folder.",
                stop_code="MISSING_TARGET_SELECTOR",
            )
        if "not allowed with argument" in lowered:
            raise _CliUsageError(
                "Specify only one target/source selector (`--usb`, `--serial`, or `--from-export`).",
                stop_code="CONFLICTING_TARGET_SELECTORS",
            )
        if "argument --serial" in lowered:
            raise _CliUsageError(
                "Invalid `--serial` option usage; pass a valid local USB serial (not starting with '-') or use `--usb`.",
                stop_code="INVALID_SERIAL_SELECTOR",
            )
        if "required: --dest" in lowered:
            raise _CliUsageError(
                "A brand-new private destination directory is required via `--dest <NEW_PRIVATE_DIR>`.",
                stop_code="MISSING_DESTINATION",
            )
        raise _CliUsageError(
            f"Invalid command-line arguments for `{self.prog}`. Run `{self.prog} --help` for usage."
        )


def _requested_json_format(argv: Sequence[str]) -> bool:
    for idx, token in enumerate(argv):
        if token == "--format=json":
            return True
        if token == "--format" and idx + 1 < len(argv) and argv[idx + 1] == "json":
            return True
    return False


def _emit_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, indent=2, sort_keys=False))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Assessment input contains duplicate JSON keys.")
    return result


def _reject_nonfinite(_: str) -> NoReturn:
    raise ValueError("Assessment input contains a non-finite JSON number.")


def _finite_json_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        _reject_nonfinite(raw)
    return value


def _read_assessment_json(path: str) -> Any:
    return json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite,
        parse_float=_finite_json_float,
    )


def _format_probe_text(report: dict[str, Any], assessment: dict[str, Any]) -> str:
    lines: list[str] = [
        "Frico Read-Only PICO 4 First Probe (Sanitized)",
        "==============================================",
        f"Target selection : {report['target_selection']}",
        f"Identity status  : {report['identity']['status']}",
        f"Matched signals  : {', '.join(report['identity']['matched_signals']) or 'none'}",
        f"Kernel release   : {report['runtime_observed']['kernel_release'] or 'unavailable'}",
        f"Machine arch     : {report['runtime_observed']['machine_arch'] or 'unavailable'}",
        f"RAM (MemTotal)   : {report['runtime_observed']['mem_total_mib'] or 'unavailable'} MiB",
        "",
        f"Overall Readiness: {assessment['overall_status']} (native_boot_ready={assessment['native_boot_ready']})",
        f"Summary          : {assessment['summary']}",
        "",
        "Compatibility Gates:",
    ]
    for gate in assessment["gates"]:
        lines.append(f"  [{gate['status']:7s}] {gate['title']}: {gate['summary']}")
        lines.append(f"            Next: {gate['next_action']}")
    return "\n".join(lines)


def _format_assessment_text(assessment: dict[str, Any]) -> str:
    lines: list[str] = [
        "Frico Offline Compatibility Gate Assessment",
        "===========================================",
        f"Overall Status   : {assessment['overall_status']}",
        f"Observed Boot    : {assessment['observed_boot_state']}",
        f"OEM Unlock Flag  : {assessment['oem_unlock_allowed'] or 'unknown'}",
        f"RAM Boot Ready   : {assessment['ram_boot_ready']}",
        f"Native Boot Ready: {assessment['native_boot_ready']}",
        f"Summary          : {assessment['summary']}",
        "",
        "Gates:",
    ]
    recovery = assessment["recovery_evidence"]
    if recovery is not None:
        lines.insert(-2, f"Recovery Evidence : {recovery['matched_file_count']} listed file(s) matched")
        if "requested_partition_roles" in recovery:
            for key, label in (
                ("requested_partition_roles", "Requested roles"),
                ("matched_partition_roles", "Matched roles"),
                ("missing_partition_roles", "Missing roles"),
            ):
                lines.insert(-2, f"  {label}: {', '.join(recovery[key]) or 'none'}")
            extra_references = [
                role for role in ("stock_archive", "gpt_layout")
                if recovery[f"{role}_reference_matched"]
            ]
            if extra_references:
                lines.insert(-2, f"  Matched archive/layout references: {', '.join(extra_references)}")
    for gate in assessment["gates"]:
        lines.append(f"  [{gate['status']:7s}] {gate['title']}")
        lines.append(f"            {gate['summary']}")
        lines.append(f"            Next: {gate['next_action']}")
    return "\n".join(lines)


def _format_image_text(result: dict[str, Any]) -> str:
    insp = result["inspection"]
    lines: list[str] = [
        "Frico Offline Local Artifact Inspection (Read-Only)",
        "===================================================",
        f"Artifact : {result['artifact_name']} ({result['file_size_bytes']} bytes)",
        f"Format   : {insp['format']}",
    ]
    if result["hash"]["computed"]:
        lines.append(f"SHA-256  : {result['hash']['sha256']}")
    else:
        lines.append(f"SHA-256  : skipped ({result['hash']['reason']})")

    if insp["format"] == "gpt_disk_image":
        lines.append(
            f"GPT      : LBA={insp['lba_size']}B, header_crc={insp['header_crc32_valid']}, "
            f"array_crc={insp['partition_array_crc32_valid']}, partitions={insp['partition_count']}"
        )
        for part in insp["partitions"]:
            lines.append(
                f"  #{part['index']:02d} {part['name'] or '(unnamed)':20s} "
                f"{part['type_label']:28s} {part['size_bytes']} bytes"
            )
    elif insp["format"] == "linux_arm64_image":
        lines.append(
            f"Kernel   : ARM64 {insp['endianness']}-endian, page_hint={insp['page_size_hint']}, "
            f"effective_memory_size={insp['declared_image_size']} bytes"
        )
    elif insp["format"] == "flattened_device_tree":
        lines.append(
            f"FDT/DTB  : v{insp['version']} (compat v{insp['last_compatible_version']}), "
            f"model={insp['root_model'] or 'n/a'}, compatible={', '.join(insp['root_compatible']) or 'n/a'}"
        )
    elif insp["format"] == "android_boot_image":
        ver = f"v{insp['header_version']}" if insp["header_version"] is not None else "unknown"
        ksize = f"{insp['kernel_size']}B" if insp["kernel_size"] is not None else "n/a"
        rsize = f"{insp['ramdisk_size']}B" if insp["ramdisk_size"] is not None else "n/a"
        psize = insp["page_size"] if insp["page_size"] is not None else "n/a"
        extra = (
            f", signature={insp['signature_size']}B"
            if insp.get("signature_size") is not None
            else ""
        )
        lines.append(
            f"BootImg  : header {ver}, kernel={ksize}, ramdisk={rsize}{extra}, page={psize}"
        )

    if insp.get("warnings"):
        lines.append("Warnings :")
        for warn in insp["warnings"]:
            lines.append(f"  - {warn}")
    lines.append(f"Notice   : {result['licensing_notice']}")
    return "\n".join(lines)


def _format_matrix_text() -> str:
    lines: list[str] = [
        "Frico Compatibility Matrix: Standard PICO 4 -> Steam Frame OS",
        "=============================================================",
    ]
    for row in COMPATIBILITY_MATRIX:
        lines.append(f"\n[{row['readiness']}] {row['subsystem']}")
        lines.append(f"  Steam Frame (Ref) : {row['steam_frame_reference']}")
        lines.append(f"  PICO 4 (Fact)     : {row['pico4_confirmed_fact']}")
        lines.append(f"  Unknowns / Gaps   : {row['unknowns_and_gaps']}")
    return "\n".join(lines)


def _format_backup_text(result: dict[str, Any]) -> str:
    op = result["operation"]
    titles = {
        "plan": "Frico Private Owner Backup Plan (Dry-Run, Read-Only)",
        "create": "Frico Verified Private Owner Backup (Partial Coverage)",
        "verify": "Frico Offline Private Backup Verification (Read-Only)",
        "export": "Frico Offline Verified Backup Export (Host-Only)",
    }
    title = titles.get(op, "Frico Private Owner Backup")
    lines: list[str] = [
        title,
        "=" * len(title),
        f"Operation              : {op}",
        f"Source kind            : {result.get('source_kind') or 'unknown'}",
    ]
    if op == "plan":
        lines.append(f"Selection status       : {result['selection_status']}")
        lines.append(f"Ready for backup       : {result['ready_for_backup']}")
        lines.append(f"Files planned          : {result['file_count']} ({result['total_bytes']} bytes)")
        lines.append(
            f"Exclusions / unreadable: excluded_top_level={result.get('excluded_top_level_count', 0)}, "
            f"unreadable={result.get('unreadable_count', 0)}"
        )
        if result.get("destination_preflight") is not None:
            dp = result["destination_preflight"]
            lines.append(
                f"Destination preflight  : confined={dp['path_confined']}, "
                f"disk_ok={dp['disk_space_sufficient']} "
                f"(free={dp['available_bytes']} B, need={dp['required_bytes']} B)"
            )
    elif op == "create":
        lines.append(f"Readback verified      : {result['readback_verified']}")
        lines.append(f"Files backed up        : {result['file_count']} ({result['total_bytes']} bytes)")
        lines.append(
            f"Exclusions / unreadable: excluded_top_level={result.get('excluded_top_level_count', 0)}, "
            f"unreadable={result.get('unreadable_count', 0)}"
        )
        lines.append(
            f"Private permissions    : dir={result['destination_permissions']}, "
            f"manifest={result['manifest_permissions']}"
        )
    elif op == "verify":
        lines.append(f"Verified               : {result['verified']}")
        lines.append(f"Files verified         : {result['file_count']} ({result['total_bytes']} bytes)")
    elif op == "export":
        lines.append(f"Readback verified      : {result['readback_verified']}")
        lines.append(
            f"Files exported         : {result['exported_files']} ({result['exported_bytes']} bytes)"
        )
        lines.append(f"Restore method         : {result['restore_method']}")
        lines.append(f"Device write attempted : {result['device_write_attempted']}")

    folder_summary = result.get("folder_summary") or {}
    if folder_summary:
        lines.append("Allowlisted folders    :")
        for folder, stats in folder_summary.items():
            lines.append(
                f"  - {folder}: {stats['file_count']} file(s), {stats['total_bytes']} bytes"
            )
    else:
        lines.append("Allowlisted folders    : none populated")

    cov = result["coverage"]
    lines.append(f"Coverage scope         : {cov['scope']}")
    lines.append(
        f"Coverage limits        : full_os_backup={cov['full_os_backup']}, "
        f"app_save_backup={cov['app_save_backup']}, "
        f"supports_stock_os_rollback={cov['supports_stock_os_rollback']}"
    )
    lines.append(
        f"Install readiness      : implies_install_readiness={result['implies_install_readiness']} "
        "(verifying backed-up files alone never unlocks device installation)"
    )
    if result.get("warnings"):
        lines.append("Warnings               :")
        for warn in result["warnings"]:
            lines.append(f"  - {warn}")
    return "\n".join(lines)


def _format_snapshot_text(result: dict[str, Any]) -> str:
    op = result["operation"]
    titles = {
        "verify-snapshot": "Frico Offline Shared-Storage Snapshot Verification (Read-Only)",
        "export-snapshot": "Frico Offline Shared-Storage Snapshot Export (Host-Only)",
    }
    title = titles.get(op, "Frico Offline Shared-Storage Snapshot")
    local = result["local_integrity"]
    src = result["recorded_source_digests"]
    cov = result["coverage"]
    lines: list[str] = [
        title,
        "=" * len(title),
        f"Operation              : {op}",
        f"Manifest schema        : {result['manifest_schema_version']}",
    ]
    if op == "verify-snapshot":
        lines.append(
            f"Local integrity        : verified={local['verified']}, "
            f"files={local['verified_files']} ({local['verified_bytes']} bytes)"
        )
    else:
        lines.append(
            f"Local integrity        : source_verified={local['source_verified']}, "
            f"readback_verified={local['readback_verified']}, "
            f"exported={local['exported_files']} ({local['exported_bytes']} bytes)"
        )
        lines.append(
            f"Private permissions    : dir={local['destination_permissions']}, "
            f"file={local['file_permissions']}"
        )
        lines.append(f"Restore method         : {result['restore_method']}")
        lines.append(f"Device write attempted : {result['device_write_attempted']}")

    lines.append(
        "Recorded source digests: "
        f"matched={src['matched_count']}, "
        f"changed_on_device_after_pull={src['changed_on_device_after_pull_count']}, "
        f"transient_size_changed={src['transient_size_changed_count']} "
        f"(rechecked_against_device={src['rechecked_against_device']})"
    )
    lines.append(f"Coverage scope         : {cov['scope']} (source_root={cov['source_root']})")
    lines.append(
        f"Coverage limits        : is_frico_allowlist_backup={cov['is_frico_allowlist_backup']}, "
        f"full_os_or_internal_data_backup={cov['full_os_or_internal_data_backup']}, "
        f"private_internal_app_save_backup={cov['private_internal_app_save_backup']}, "
        f"supports_stock_os_rollback={cov['supports_stock_os_rollback']}"
    )
    lines.append(
        f"Install readiness      : implies_install_readiness={result['implies_install_readiness']}, "
        f"eligible_for_frico_assess_backup_gate={cov['eligible_for_frico_assess_backup_gate']} "
        "(verifying or exporting a snapshot never permits OS installation)"
    )
    if result.get("warnings"):
        lines.append("Warnings               :")
        for warn in result["warnings"]:
            lines.append(f"  - {warn}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = _PrivateArgumentParser(
        prog="frico",
        description=(
            "Frico: MIT-licensed host tooling for owner-authorized Steam Frame OS "
            "compatibility analysis and read-only standard PICO 4 readiness probing."
        ),
    )
    parser.add_argument("--version", action="version", version=f"frico {__version__}")
    sub = parser.add_subparsers(
        dest="command",
        required=True,
        parser_class=_PrivateArgumentParser,
    )

    p_probe = sub.add_parser(
        "probe",
        help="Run least-privilege, read-only first probe on an explicitly selected USB PICO 4.",
    )
    target_group = p_probe.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--usb",
        action="store_true",
        help=(
            "Explicitly probe the single connected, verified, authorized physical USB device "
            "(avoids pasting a serial on the command line)."
        ),
    )
    target_group.add_argument(
        "--serial",
        default=None,
        help="Explicit local USB serial from `adb devices -l` when multiple USB devices are connected (never emitted in output).",
    )
    p_probe.add_argument(
        "--adb-bin",
        default=None,
        help="Optional explicit path to the `adb` binary.",
    )
    p_probe.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-command read-only ADB timeout in seconds (default: 5.0, max: 30.0).",
    )
    p_probe.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_assess = sub.add_parser(
        "assess",
        help="Evaluate compatibility gates offline from a sanitized probe JSON file.",
    )
    p_assess.add_argument("probe_json", help="Path to sanitized `frico.probe.v1` JSON report.")
    p_assess.add_argument(
        "--backup-verify-json",
        default=None,
        help=(
            "Optional path to a sanitized `frico backup verify --format json` report "
            "(verifying shared files alone never unlocks device installation)."
        ),
    )
    p_assess.add_argument(
        "--recovery-manifest",
        type=Path,
        help="Verify listed local recovery references read-only; does not establish restore capability.",
    )
    p_assess.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_inspect = sub.add_parser(
        "inspect-image",
        help="Inspect a local ARM64 kernel Image, DTB, Android boot.img, or GPT disk image offline.",
    )
    p_inspect.add_argument("artifact", help="Path to local regular file to inspect read-only.")
    p_inspect.add_argument(
        "--full-hash",
        action="store_true",
        help="Compute SHA-256 even for files larger than 64 MiB.",
    )
    p_inspect.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_matrix = sub.add_parser(
        "matrix",
        help="Display verified PICO 4 vs. Steam Frame OS compatibility matrix.",
    )
    p_matrix.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_backup = sub.add_parser(
        "backup",
        help=(
            "Plan, create, verify, or offline-export a private partial owner backup "
            "(conservative fixed allowlist: DCIM, Pictures, Movies, Recordings, Documents, Download, download, Music)."
        ),
    )
    backup_sub = p_backup.add_subparsers(
        dest="backup_command",
        required=True,
        parser_class=_PrivateArgumentParser,
    )

    def _add_backup_source_options(sp: argparse.ArgumentParser) -> None:
        src_group = sp.add_mutually_exclusive_group(required=True)
        src_group.add_argument(
            "--usb",
            action="store_true",
            help=(
                "Explicitly select the single connected, verified, authorized physical USB "
                "standard PICO 4."
            ),
        )
        src_group.add_argument(
            "--serial",
            default=None,
            help="Explicit local USB serial from `adb devices -l` (never emitted in output).",
        )
        src_group.add_argument(
            "--from-export",
            default=None,
            help="Offline host directory containing an already exported USB/MTP storage folder.",
        )
        sp.add_argument(
            "--adb-bin",
            default=None,
            help="Optional explicit path to the local `adb` binary (device mode only).",
        )
        sp.add_argument(
            "--timeout",
            type=float,
            default=5.0,
            help="Bounded per-command / stall timeout in seconds (default: 5.0, max: 30.0).",
        )

    p_bplan = backup_sub.add_parser(
        "plan",
        help="Read-only dry-run inventory of allowlisted shared folders (recommended first step).",
    )
    _add_backup_source_options(p_bplan)
    p_bplan.add_argument(
        "--dest",
        default=None,
        help="Optional brand-new private destination path to preflight read-only (nothing created).",
    )
    p_bplan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_bcreate = backup_sub.add_parser(
        "create",
        help="Create and independently readback-verify a new exclusive private owner backup.",
    )
    _add_backup_source_options(p_bcreate)
    p_bcreate.add_argument(
        "--dest",
        required=True,
        help="Brand-new, non-existent private host directory outside the repository.",
    )
    p_bcreate.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_bverify = backup_sub.add_parser(
        "verify",
        help="Verify an existing private backup directory offline against its SHA-256 manifest.",
    )
    p_bverify.add_argument("backup_dir", help="Path to existing private backup directory.")
    p_bverify.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_bexport = backup_sub.add_parser(
        "export",
        help=(
            "Verify a private backup and export its files offline to a different fresh private "
            "host directory for subsequent owner-controlled transfer (never writes to a device)."
        ),
    )
    p_bexport.add_argument("backup_dir", help="Path to existing private backup directory.")
    p_bexport.add_argument(
        "--dest",
        required=True,
        help="Different brand-new, non-existent private host directory outside the repository.",
    )
    p_bexport.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_sverify = backup_sub.add_parser(
        "verify-snapshot",
        help=(
            "Verify an existing private owner shared-storage snapshot offline against "
            "snapshot-manifest.json (frico.owner_shared_snapshot.v1; read-only, zero ADB)."
        ),
    )
    p_sverify.add_argument("snapshot_dir", help="Path to existing private shared-storage snapshot directory.")
    p_sverify.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    p_sexport = backup_sub.add_parser(
        "export-snapshot",
        help=(
            "Verify a private owner shared-storage snapshot and export its files offline to a "
            "different fresh private host directory with readback verification (zero ADB)."
        ),
    )
    p_sexport.add_argument("snapshot_dir", help="Path to existing private shared-storage snapshot directory.")
    p_sexport.add_argument(
        "--dest",
        required=True,
        help="Different brand-new, non-existent private host directory outside the repository.",
    )
    p_sexport.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except _CliUsageError as exc:
        if _requested_json_format(raw_argv):
            _emit_json(
                {
                    "status": "SAFETY_STOP",
                    "stop_code": exc.stop_code,
                    "stop_reason": exc.message,
                    "remediation": "Run `frico --help` or `frico probe --help` for valid read-only options.",
                    "details": {},
                }
            )
        else:
            print(f"SAFETY STOP [{exc.stop_code}]: {exc.message}", file=sys.stderr)
        return 2

    if args.command == "matrix":
        if args.format == "json":
            _emit_json({"schema_version": "frico.matrix.v1", "entries": list(COMPATIBILITY_MATRIX)})
        else:
            print(_format_matrix_text())
        return 0

    if args.command == "probe":
        try:
            report = run_read_only_probe(
                args.serial,
                usb=args.usb,
                adb_bin=args.adb_bin,
                timeout=args.timeout,
            )
            assessment = assess_probe_report(report)
        except SafetyStopError as exc:
            if args.format == "json":
                _emit_json(exc.to_dict())
            else:
                print(
                    f"SAFETY STOP [{exc.code}]: {exc.reason}\nRemediation: {exc.remediation}",
                    file=sys.stderr,
                )
            return 2

        if args.format == "json":
            _emit_json(report)
        else:
            print(_format_probe_text(report, assessment))
        return 0

    if args.command == "assess":
        json_stop_code = "INVALID_PROBE_JSON"
        try:
            parsed = _read_assessment_json(args.probe_json)
            json_stop_code = "INVALID_BACKUP_VERIFY_JSON"
            backup_ver = (
                _read_assessment_json(args.backup_verify_json) if args.backup_verify_json is not None else None
            )
        except (OSError, ValueError, RecursionError):
            reason = "Assessment input could not be read as strict JSON."
            if args.format == "json":
                _emit_json({"status": "SAFETY_STOP", "stop_code": json_stop_code, "stop_reason": reason})
            else:
                print(f"Assessment error ({json_stop_code}): {reason}", file=sys.stderr)
            return 2

        try:
            if args.backup_verify_json is not None and not isinstance(backup_ver, dict):
                raise ValueError("Backup verification JSON must be a JSON object.")
            assessment = assess_probe_report(
                parsed, backup_verification=backup_ver, recovery_manifest=args.recovery_manifest
            )
        except RecoveryError as exc:
            if args.format == "json":
                _emit_json({"status": "SAFETY_STOP", "stop_code": exc.code, "stop_reason": str(exc)})
            else:
                print(f"Assessment error ({exc.code}): {exc}", file=sys.stderr)
            return 2
        except ValueError as exc:
            reason = str(exc)
            err = {"status": "ERROR", "reason": reason}
            if args.format == "json":
                _emit_json(err)
            else:
                print(f"Assessment error: {reason}", file=sys.stderr)
            return 2

        if args.format == "json":
            _emit_json(assessment)
        else:
            print(_format_assessment_text(assessment))
        return 0

    if args.command == "backup":
        try:
            if args.backup_command == "plan":
                result = plan_backup(
                    usb=args.usb,
                    serial=args.serial,
                    from_export=args.from_export,
                    dest=args.dest,
                    adb_bin=args.adb_bin,
                    timeout=args.timeout,
                )
            elif args.backup_command == "create":
                result = create_backup(
                    dest=args.dest,
                    usb=args.usb,
                    serial=args.serial,
                    from_export=args.from_export,
                    adb_bin=args.adb_bin,
                    timeout=args.timeout,
                )
            elif args.backup_command == "verify":
                result = verify_backup(args.backup_dir)
            elif args.backup_command == "export":
                result = export_backup(args.backup_dir, dest=args.dest)
            elif args.backup_command == "verify-snapshot":
                result = verify_shared_snapshot(args.snapshot_dir)
            elif args.backup_command == "export-snapshot":
                result = export_shared_snapshot(args.snapshot_dir, dest=args.dest)
            else:
                return 2
        except SafetyStopError as exc:
            if args.format == "json":
                _emit_json(exc.to_dict())
            else:
                print(
                    f"SAFETY STOP [{exc.code}]: {exc.reason}\nRemediation: {exc.remediation}",
                    file=sys.stderr,
                )
            return 2

        if args.format == "json":
            _emit_json(result)
        else:
            if args.backup_command in ("verify-snapshot", "export-snapshot"):
                print(_format_snapshot_text(result))
            else:
                print(_format_backup_text(result))
        return 0

    if args.command == "inspect-image":
        try:
            result = inspect_local_artifact(args.artifact, full_hash=args.full_hash)
        except ImageInspectionError as exc:
            err = {"status": "SAFETY_STOP", "reason": str(exc)}
            if args.format == "json":
                _emit_json(err)
            else:
                print(f"Inspection stopped: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            _emit_json(result)
        else:
            print(_format_image_text(result))
        return 0

    return 1
