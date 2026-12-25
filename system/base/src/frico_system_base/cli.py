# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compact offline CLI for ``frico_system_base`` (suitable for root developer workflows)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .builder import (
    BaseBuildError,
    BaseVerifyError,
    assemble_with_target_ext4,
    build_clean_base,
    check_merged_viability,
    describe_profile_inputs,
    plan_clean_base,
    verify_clean_base,
    verify_sandbox_binaries,
)
from .profiles import PROFILE_MINIMAL, PROFILE_PICO4_RUNTIME, SUPPORTED_PROFILES
from .safety import BaseSafetyError


def _emit(payload: dict[str, Any], fmt: str, summary_lines: list[str]) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    for line in summary_lines:
        print(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_system_base",
        description=(
            "Offline clean minimal ARM64 Steam Frame OS / Holo Core base builder, verifier, "
            "viability auditor, and frico_system ext4 handoff tool."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inputs = sub.add_parser(
        "profile-inputs",
        help="Emit offline machine-readable delegated manifest refs & delta pins for a profile",
    )
    p_inputs.add_argument(
        "--profile", choices=SUPPORTED_PROFILES, default=PROFILE_PICO4_RUNTIME
    )
    p_inputs.add_argument("--format", choices=("text", "json"), default="text")

    p_plan = sub.add_parser(
        "plan", help="Verify pinned FOSS inputs offline without writing output"
    )
    p_plan.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        type=Path,
        help="Local staged FOSS packages dir (repeatable to combine shared + delta dirs read-only)",
    )
    p_plan.add_argument(
        "--profile", choices=SUPPORTED_PROFILES, default=PROFILE_MINIMAL
    )
    p_plan.add_argument("--format", choices=("text", "json"), default="text")

    p_build = sub.add_parser(
        "build", help="Materialize a fresh private (0700) clean base tree"
    )
    p_build.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        type=Path,
        help="Local staged FOSS packages dir (repeatable to combine shared + delta dirs read-only)",
    )
    p_build.add_argument(
        "--output",
        required=True,
        type=Path,
        help="New non-existent private output dir outside repo",
    )
    p_build.add_argument(
        "--profile", choices=SUPPORTED_PROFILES, default=PROFILE_MINIMAL
    )
    p_build.add_argument("--format", choices=("text", "json"), default="text")

    p_verify = sub.add_parser(
        "verify", help="Verify an existing clean base output read-only"
    )
    p_verify.add_argument(
        "output_dir",
        type=Path,
        help="Clean base output directory containing manifest.json & base/",
    )
    p_verify.add_argument("--format", choices=("text", "json"), default="text")

    p_viab = sub.add_parser(
        "check-viability",
        help="Audit DT_NEEDED, PT_INTERP, and #! interpreters offline",
    )
    p_viab.add_argument(
        "--base-dir",
        required=True,
        type=Path,
        help="Path to clean base rootfs directory (e.g. <OUT>/base)",
    )
    p_viab.add_argument(
        "--target-overlay-dir",
        type=Path,
        default=None,
        help="Optional staged frico_target overlay/ dir",
    )
    p_viab.add_argument("--format", choices=("text", "json"), default="text")

    p_ext4 = sub.add_parser(
        "assemble-ext4",
        help="Assemble & verify offline ext4 with verified frico_target overlay",
    )
    p_ext4.add_argument(
        "--base-dir",
        required=True,
        type=Path,
        help="Path to clean base rootfs directory (<OUT>/base)",
    )
    p_ext4.add_argument(
        "--target-stage-dir",
        required=True,
        type=Path,
        help="Verified frico_target stage dir",
    )
    p_ext4.add_argument(
        "--output", required=True, type=Path, help="New non-existent output .ext4 file"
    )
    p_ext4.add_argument(
        "--work-dir",
        required=True,
        type=Path,
        help="Existing private scratch dir for mke2fs staging",
    )
    p_ext4.add_argument("--volume-label", default="frico-clean-base")
    p_ext4.add_argument("--no-check-all-bytes", action="store_true")
    p_ext4.add_argument("--format", choices=("text", "json"), default="text")

    p_sbx = sub.add_parser(
        "verify-sandbox",
        help="Check real ARM64 binary versions & ld.so --list inside closed bwrap + qemu-aarch64",
    )
    p_sbx.add_argument("--base-dir", required=True, type=Path)
    p_sbx.add_argument("--target-overlay-dir", type=Path, default=None)
    p_sbx.add_argument("--timeout", type=int, default=30)
    p_sbx.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "profile-inputs":
            res = describe_profile_inputs(profile=args.profile)
            lines = [
                (
                    f"Profile: {res['profile']} (packages={res['package_count']}, delta={res['delta_package_count']}, "
                    f"total={res['total_compressed_bytes']} B, lavapipe_excluded={res['lavapipe_excluded']})"
                ),
                f"Delta manifest: {res['delta_manifest_relpath'] or 'none'}",
                "Reused manifests: "
                + ", ".join(m["repo_relpath"] for m in res["reused_manifests"]),
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "plan":
            in_dirs = (
                args.inputs_dir[0] if len(args.inputs_dir) == 1 else args.inputs_dir
            )
            res = plan_clean_base(in_dirs, profile=args.profile)
            lines = [
                f"Profile: {res['profile']} (ready={res['ready']}, boot_ready={res['boot_ready']})",
                (
                    f"Packages: {res['verified_package_count']}/{res['expected_package_count']} verified "
                    f"({res['total_compressed_bytes']} B compressed)"
                ),
            ]
            if res["errors"]:
                lines.extend(f"  ERROR: {e}" for e in res["errors"])
            _emit(res, args.format, lines)
            return 0 if res["ready"] else 1

        if args.command == "build":
            in_dirs = (
                args.inputs_dir[0] if len(args.inputs_dir) == 1 else args.inputs_dir
            )
            res = build_clean_base(in_dirs, args.output, profile=args.profile)
            c = res["counts"]
            lines = [
                f"Built clean ARM64 base ({res['profile']}) at {res['base_dir']}",
                f"Entries: {c['total_entries']} ({c['regular_files']} files, {c['symlinks']} symlinks, {c['directories']} dirs, {c['regular_file_bytes']} B)",
                f"base_tree_sha256: {res['base_tree_sha256']}",
                f"manifest: {res['manifest_path']} (boot_ready={res['boot_ready']}, flashable_image={res['flashable_image']})",
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "verify":
            res = verify_clean_base(args.output_dir)
            lines = [
                f"Verified: {res['verified']} ({res['profile']}, checked={res['checked_entries']}, boot_ready={res['boot_ready']})",
                f"base_tree_sha256: {res['base_tree_sha256']}",
            ]
            if res["errors"]:
                lines.extend(f"  ERROR: {e}" for e in res["errors"])
            _emit(res, args.format, lines)
            return 0 if res["verified"] else 1

        if args.command == "check-viability":
            res = check_merged_viability(args.base_dir, args.target_overlay_dir)
            bs = res["base_summary"]
            lines = [
                f"Base ELFs: {bs['elf_viable']}/{bs['elf_total']} DT_NEEDED-viable; scripts: {bs['script_interpreter_present']}/{bs['script_total']}",
            ]
            if res["target_summary"] is not None:
                ts = res["target_summary"]
                lines.append(
                    f"Target ELFs: {ts['elf_viable']}/{ts['elf_total']} DT_NEEDED-viable; "
                    f"scripts: {ts['script_interpreter_present']}/{ts['script_total']}"
                )
            lines.append(f"Missing SONAMEs: {sorted(res['missing_sonames'])}")
            lines.append(f"Missing interpreters: {sorted(res['missing_interpreters'])}")
            lines.append(f"boot_ready: {res['boot_ready']}")
            _emit(res, args.format, lines)
            return 0

        if args.command == "assemble-ext4":
            res = assemble_with_target_ext4(
                args.base_dir,
                args.target_stage_dir,
                args.output,
                args.work_dir,
                volume_label=args.volume_label,
                verify=True,
                check_all_bytes=not args.no_check_all_bytes,
            )
            ver = res.get("verification") or {}
            lines = [
                f"Assembled ext4: {res['ext4_output_path']} (verified={ver.get('verified')}, entries={res['entry_count']})",
                f"Overridden paths: {len(res['overridden_paths'])}, SUID paths: {len(res['suid_paths'])}, boot_ready={res['boot_ready']}",
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "verify-sandbox":
            res = verify_sandbox_binaries(
                args.base_dir,
                target_overlay_dir=args.target_overlay_dir,
                timeout=args.timeout,
            )
            lines = [f"Isolation: {res['isolation']}"]
            for k, v in res["version_checks"].items():
                lines.append(f"  version[{k}]: ok={v['ok']} ({v['first_line']})")
            for k, v in res["ld_bind_now_checks"].items():
                lines.append(
                    f"  ld[{k}]: clean={v['clean_bind_now']} resolved={v['resolved_count']} "
                    f"not_found={v['not_found']} undef={len(v['undefined_symbols'])}"
                )
            _emit(res, args.format, lines)
            all_ok = all(v["ok"] for v in res["version_checks"].values()) and all(
                v["clean_bind_now"] for v in res["ld_bind_now_checks"].values()
            )
            return 0 if all_ok else 1

        return 2
    except (BaseBuildError, BaseVerifyError, BaseSafetyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
