# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Command-line interface for ``frico_target``."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import sys
from typing import Any

from .catalog import (
    CURATED_PACKAGES,
    FIRMWARE_PREREQUISITES,
    NATIVE_SESSION_CONDITIONS,
    OMITTED_UPSTREAM_PACKAGES,
    PERSIST_PREREQUISITES,
    PROFILES,
    UPSTREAM_PIN,
)
from .safety import SafetyPolicyError
from .stager import StageError, plan_target_staging, stage_pico4_target
from .verifier import VerifyError, verify_staged_target


def _print_result(
    payload: dict[str, Any],
    fmt: str,
    text_renderer: Callable[[dict[str, Any]], str],
) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(text_renderer(payload))


def _render_plan_text(res: dict[str, Any]) -> str:
    pin = res["upstream_pin"]
    lines = [
        f"Frico PICO 4 Target Adaptation Plan (profile: {res['profile']})",
        f"  Upstream pin : {pin['repository']} @ {pin['tag']} ({pin['commit'][:12]})",
        f"  SHA256SUMS   : {pin['sha256sums_sha256']}",
        f"  Packages     : {len(res['selected_packages'])} curated FOSS packages",
    ]
    if res["pkg_dir"] is not None:
        lines.append(
            f"  Local pkg_dir: {res['pkg_dir']} (ready={res['all_inputs_ready']})"
        )
    lines.append("")
    for pkg in res["selected_packages"]:
        status = ""
        if pkg["pin_verified"] is True:
            status = " [VERIFIED]"
        elif pkg["present"] is False:
            status = " [MISSING]"
        elif pkg["error"]:
            status = f" [ERROR: {pkg['error']}]"
        lines.append(
            f"  - {pkg['pkgname']:22s} ({pkg['arch']:7s}, {pkg['upstream_license']:16s}, {pkg['subsystem']}){status}"
        )
        lines.append(f"    file: {pkg['filename']}  sha256={pkg['sha256'][:16]}...")
    return "\n".join(lines)


def _render_stage_text(res: dict[str, Any]) -> str:
    xr = res["xr_contract_validation"]
    lines = [
        "Frico PICO 4 Target Overlay Staged",
        f"  Output dir         : {res['output_dir']} (mode 0700)",
        f"  Overlay rootfs dir : {res['overlay_dir']} (mode 0755)",
        f"  Overlay tree SHA256: {res['overlay_tree_sha256']}",
        f"  Profile            : {res['profile']} (standalone_session={res.get('include_standalone_session', False)}, dsp_runtime_helper={res.get('include_dsp_runtime_helper', False)})",
        f"  Packages staged    : {len(res['packages'])}",
        f"  Entries staged     : {res['staged_entry_count']} (omitted {res['omitted_entry_count']} unsafe/unneeded entries)",
        f"  ELFs by arch       : {res['elf_summary']['counts_by_arch']}",
        f"  XR contract check  : {'PASS' if xr['passed'] else 'FAIL'} (checked={xr['checked']})",
        f"  Boot-ready image   : {res['boot_ready']} (flashable={res['flashable_image']})",
        "",
        "System assembly handoff:",
        f"  {res['system_handoff_interface']['example_command']}",
    ]
    return "\n".join(lines)


def _render_verify_text(res: dict[str, Any]) -> str:
    lines = [
        f"Frico PICO 4 Target Overlay Verification: {'PASS' if res['verified'] else 'FAIL'}",
        f"  Verification scope : {res['verification_scope']} (proves_release_authenticity={res['proves_release_authenticity']})",
        f"  Stage dir          : {res['stage_dir']}",
        f"  Overlay dir        : {res['overlay_dir']}",
        f"  Profile            : {res['profile']} (standalone_session={res['include_standalone_session']}, dsp_runtime_helper={res.get('include_dsp_runtime_helper', False)})",
        f"  Manifest SHA256    : {res['manifest_sha256']}",
        f"  Overlay tree SHA256: {res['overlay_tree_sha256']}",
        f"  Checked entries    : {res['checked_dirs']} dirs, {res['checked_files']} files, {res['checked_symlinks']} symlinks",
        f"  XR contract check  : {'PASS' if res['xr_contract_validation']['passed'] else 'FAIL'}",
        f"  Note               : {res['authenticity_note']}",
    ]
    if res["errors"]:
        lines.append("  Errors:")
        for err in res["errors"]:
            lines.append(f"    - {err}")
    return "\n".join(lines)


def _render_prereq_text(res: dict[str, Any]) -> str:
    lines = [
        "Frico PICO 4 Native Session Prerequisites & Deliberate Omissions",
        "",
        "Required Owner-Supplied Firmware Paths (never bundled by Frico):",
    ]
    for fw in res["firmware_prerequisites"]:
        lines.append(f"  [{fw['subsystem']}] ({fw['driver']})")
        for p in fw["linux_paths"]:
            lines.append(f"    - {p}")
    lines.append("")
    lines.append("Required Read-Only /mnt/vendor/persist Device Data:")
    for item in res["persist_prerequisites"]:
        lines.append(f"  - {item['path']} -> {item['consumer']}: {item['purpose']}")
    lines.append("")
    lines.append("Deliberately Omitted Upstream Packages:")
    for om in res["omitted_upstream_packages"]:
        lines.append(f"  - {om['pkgname']} ({om['origin']}): {om['reason']}")
    lines.append("")
    lines.append("Native Session Conditions & Conflicts:")
    for idx, cond in enumerate(res["native_session_conditions"], start=1):
        lines.append(f"  {idx}. {cond}")
    return "\n".join(lines)


def _parse_packages_arg(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    return [part.strip() for part in raw.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_target",
        description=(
            "MIT-licensed PICO 4 target adaptation overlay stager & verifier "
            "(stages license-cleared upstream FOSS payloads for frico_system)"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser(
        "plan", help="Show curated package pins and optionally check local pkg_dir"
    )
    p_plan.add_argument(
        "--pkg-dir", type=Path, help="Local directory of pinned .pkg.tar.zst archives"
    )
    p_plan.add_argument(
        "--sha256sums",
        type=Path,
        help="Local overpressure/packages 2026.12.6 SHA256SUMS file",
    )
    p_plan.add_argument("--profile", choices=tuple(sorted(PROFILES)), default="default")
    p_plan.add_argument(
        "--packages", help="Comma-separated curated package names overriding --profile"
    )
    p_plan.add_argument(
        "--include-standalone-session",
        action="store_true",
        help="Include opt-in standalone session package requirements (adds pico4-power to xr-core)",
    )
    p_plan.add_argument("--format", choices=("text", "json"), default="text")

    p_stage = sub.add_parser(
        "stage",
        help="Stage curated PICO 4 overlay into a fresh private directory",
        epilog="Complete default stages require FRICO_DSP_RUNTIME_BIN to point to the pinned offline-built static helper.",
    )
    p_stage.add_argument(
        "--pkg-dir",
        type=Path,
        required=True,
        help="Local directory of pinned .pkg.tar.zst archives",
    )
    p_stage.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Non-existent private output directory path",
    )
    p_stage.add_argument(
        "--sha256sums",
        type=Path,
        help="Optional verified SHA256SUMS file for cross-checking",
    )
    p_stage.add_argument(
        "--profile", choices=tuple(sorted(PROFILES)), default="default"
    )
    p_stage.add_argument(
        "--packages", help="Comma-separated curated package names overriding --profile"
    )
    p_stage.add_argument(
        "--work-dir",
        type=Path,
        help="Private scratch parent directory (cleaned up immediately)",
    )
    p_stage.add_argument(
        "--include-standalone-session",
        action="store_true",
        help="Explicit opt-in: stage MIT unprivileged standalone Monado (Basalt) helper and disabled-by-default systemd user unit",
    )
    p_stage.add_argument(
        "--no-validate-xr",
        action="store_true",
        help="Skip xr/ SteamVR JSON contract validation",
    )
    p_stage.add_argument("--format", choices=("text", "json"), default="text")

    p_ver = sub.add_parser(
        "verify", help="Read-only verification of a staged target directory"
    )
    p_ver.add_argument(
        "stage_dir",
        type=Path,
        help="Path to staged target directory containing overlay/ and manifest.json",
    )
    p_ver.add_argument(
        "--expected-manifest-sha256",
        help="Optional independent SHA-256 pin for manifest.json",
    )
    p_ver.add_argument(
        "--expected-tree-sha256",
        help="Optional independent SHA-256 pin for overlay_tree_sha256",
    )
    p_ver.add_argument(
        "--no-validate-xr",
        action="store_true",
        help="Skip xr/ SteamVR JSON contract validation",
    )
    p_ver.add_argument("--format", choices=("text", "json"), default="text")

    p_pre = sub.add_parser(
        "prerequisites",
        help="Print firmware paths, persist inputs, conflicts, and omissions",
    )
    p_pre.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "plan":
            res = plan_target_staging(
                pkg_dir=args.pkg_dir,
                sha256sums_path=args.sha256sums,
                profile=args.profile,
                package_names=_parse_packages_arg(args.packages),
                include_standalone_session=bool(args.include_standalone_session),
            )
            _print_result(res, args.format, _render_plan_text)
            if args.pkg_dir is not None and not res["all_inputs_ready"]:
                return 2
            return 0

        if args.command == "stage":
            res = stage_pico4_target(
                args.pkg_dir,
                args.output,
                sha256sums_path=args.sha256sums,
                profile=args.profile,
                package_names=_parse_packages_arg(args.packages),
                work_dir=args.work_dir,
                validate_xr=not args.no_validate_xr,
                include_standalone_session=bool(args.include_standalone_session),
            )
            _print_result(res, args.format, _render_stage_text)
            return 0

        if args.command == "verify":
            res = verify_staged_target(
                args.stage_dir,
                validate_xr=not args.no_validate_xr,
                expected_manifest_sha256=args.expected_manifest_sha256,
                expected_tree_sha256=args.expected_tree_sha256,
            )
            _print_result(res, args.format, _render_verify_text)
            return 0 if res["verified"] else 2

        if args.command == "prerequisites":
            res = {
                "schema_version": 1,
                "upstream_pin": dict(UPSTREAM_PIN),
                "curated_packages": [p.to_dict() for p in CURATED_PACKAGES],
                "firmware_prerequisites": list(FIRMWARE_PREREQUISITES),
                "persist_prerequisites": list(PERSIST_PREREQUISITES),
                "omitted_upstream_packages": list(OMITTED_UPSTREAM_PACKAGES),
                "native_session_conditions": list(NATIVE_SESSION_CONDITIONS),
            }
            _print_result(res, args.format, _render_prereq_text)
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 1
    except (StageError, SafetyPolicyError, VerifyError, ValueError, OSError) as exc:
        if getattr(args, "format", "text") == "json":
            print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
