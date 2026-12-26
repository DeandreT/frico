# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline CLI for ``frico_system_gamescope`` (optional ARM64 Gamescope + Xwayland layer)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from ._imports import import_frico_system_base
from .builder import (
    GamescopeBuildError,
    GamescopeVerifyError,
    build_gamescope_layer,
    check_composed_viability,
    compose_and_verify_ext4,
    compose_base_with_gamescope,
    describe_layer_inputs,
    inspect_composed_session,
    plan_gamescope_layer,
    verify_composed_base,
    verify_gamescope_layer,
    verify_sandbox_execution,
)
from .safety import GamescopeSafetyError


def _emit(payload: dict[str, Any], fmt: str, summary_lines: list[str]) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    for line in summary_lines:
        print(line)


def _viability_summary_ok(summary: dict[str, Any]) -> bool:
    return bool(
        summary["elf_viable"] == summary["elf_total"]
        and summary["script_interpreter_present"] == summary["script_total"]
    )


def _viability_passed(report: dict[str, Any]) -> bool:
    if report["missing_sonames"] or report["missing_interpreters"]:
        return False
    if not _viability_summary_ok(report["base_summary"]):
        return False
    target_summary = report.get("target_summary")
    if target_summary is not None and not _viability_summary_ok(target_summary):
        return False
    if any(not entry.get("viable") for entry in report.get("elf_details", ())):
        return False
    return not any(
        not entry.get("interpreter_present")
        for entry in report.get("script_details", ())
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_system_gamescope",
        description=(
            "Optional offline verifiable FOSS ARM64 Gamescope (--backend openvr), Xwayland, "
            "and SDL3/sdl2-compat session layer builder, base composer, verifier, and sandbox checker."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_in = sub.add_parser(
        "layer-inputs",
        help="Emit offline machine-readable delegated sibling refs & delta pins for root workflows",
    )
    p_in.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional custom delta manifest JSON",
    )
    p_in.add_argument("--format", choices=("text", "json"), default="text")

    p_plan = sub.add_parser(
        "plan", help="Verify staged FOSS archives offline without writing output"
    )
    p_plan.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        type=Path,
        help="Read-only staged FOSS package directory (repeatable for shared + base + gamescope delta)",
    )
    p_plan.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Optional clean base rootfs directory",
    )
    p_plan.add_argument("--manifest", type=Path, default=None)
    p_plan.add_argument("--format", choices=("text", "json"), default="text")

    p_build = sub.add_parser(
        "build", help="Stage optional Gamescope+Xwayland overlay into a fresh 0700 dir"
    )
    p_build.add_argument("--inputs-dir", action="append", required=True, type=Path)
    p_build.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Brand-new non-existent private output dir",
    )
    p_build.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Optional clean base dir for zero-clobber check",
    )
    p_build.add_argument("--target-overlay-dir", type=Path, default=None)
    p_build.add_argument("--manifest", type=Path, default=None)
    p_build.add_argument("--format", choices=("text", "json"), default="text")

    p_ver = sub.add_parser(
        "verify", help="Verify materialized Gamescope+Xwayland layer read-only"
    )
    p_ver.add_argument(
        "output_dir",
        type=Path,
        help="Output directory containing manifest.json & overlay/",
    )
    p_ver.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Optional clean base dir for conflict check",
    )
    p_ver.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Explicit custom delta manifest (default verifies shipped canonical catalog)",
    )
    p_ver.add_argument("--format", choices=("text", "json"), default="text")

    p_cb = sub.add_parser(
        "compose-base",
        help="Compose verified shipped pico4-runtime clean-base + Gamescope layer into a fresh private base/ for native-build --base-dir",
    )
    p_cb.add_argument(
        "--base-out-dir",
        required=True,
        type=Path,
        help="Verified shipped pico4-runtime clean-base output dir",
    )
    p_cb.add_argument(
        "--gamescope-out-dir",
        required=True,
        type=Path,
        help="Verified shipped Gamescope layer output dir",
    )
    p_cb.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Brand-new non-existent private output dir",
    )
    p_cb.add_argument("--format", choices=("text", "json"), default="text")

    p_vcb = sub.add_parser(
        "verify-composed-base", help="Verify a compose-base output directory read-only"
    )
    p_vcb.add_argument(
        "output_dir",
        type=Path,
        help="Composed output directory containing composed-manifest.json & base/",
    )
    p_vcb.add_argument("--format", choices=("text", "json"), default="text")

    p_viab = sub.add_parser(
        "check-viability",
        help="Check merged base + Gamescope (+ optional target) ELF and script viability",
    )
    p_viab.add_argument("--base-dir", required=True, type=Path)
    p_viab.add_argument("--gamescope-overlay-dir", required=True, type=Path)
    p_viab.add_argument("--target-overlay-dir", type=Path, default=None)
    p_viab.add_argument("--format", choices=("text", "json"), default="text")

    p_sess = sub.add_parser(
        "inspect-session",
        help="Run offline xr/session audit on combined base + Gamescope + target",
    )
    p_sess.add_argument("--base-dir", required=True, type=Path)
    p_sess.add_argument("--gamescope-overlay-dir", required=True, type=Path)
    p_sess.add_argument("--target-stage-dir", required=True, type=Path)
    p_sess.add_argument("--format", choices=("text", "json"), default="text")

    p_ext4 = sub.add_parser(
        "compose-ext4",
        help="Compose clean base + Gamescope + target into rootless ext4",
    )
    p_ext4.add_argument("--base-dir", required=True, type=Path)
    p_ext4.add_argument("--gamescope-out-dir", required=True, type=Path)
    p_ext4.add_argument("--target-stage-dir", required=True, type=Path)
    p_ext4.add_argument("--output", required=True, type=Path)
    p_ext4.add_argument("--work-dir", required=True, type=Path)
    p_ext4.add_argument("--volume-label", default="frico-pico4-gs")
    p_ext4.add_argument("--no-check-all-bytes", action="store_true")
    p_ext4.add_argument("--format", choices=("text", "json"), default="text")

    p_sbx = sub.add_parser(
        "verify-sandbox",
        help="Verify gamescope --version/--help (OpenVR), Xwayland -version, and ld.so on VERIFIED inputs in closed bwrap+qemu-aarch64",
    )
    p_sbx.add_argument(
        "--composed-base-dir",
        type=Path,
        default=None,
        help="Verified compose-base output dir",
    )
    p_sbx.add_argument(
        "--base-out-dir",
        type=Path,
        default=None,
        help="Verified shipped pico4-runtime clean-base output dir",
    )
    p_sbx.add_argument(
        "--gamescope-out-dir",
        type=Path,
        default=None,
        help="Verified shipped Gamescope output dir",
    )
    p_sbx.add_argument(
        "--target-stage-dir",
        type=Path,
        default=None,
        help="Optional verified frico_target stage dir",
    )
    p_sbx.add_argument("--timeout", type=int, default=30)
    p_sbx.add_argument("--format", choices=("text", "json"), default="text")
    client = sub.add_parser(
        "compose-client-libraries",
        help="Add pinned GTK2 and IBus libraries to a fresh copy of the shipped Gamescope base",
    )
    client.add_argument(
        "--base-dir", required=True, type=Path, help="compose-base output's base/ tree"
    )
    client.add_argument("--inputs-dir", required=True, action="append", type=Path)
    client.add_argument(
        "--output", required=True, type=Path, help="New private output containing base/"
    )
    client.add_argument(
        "--probe-loader",
        action="store_true",
        help="Test ARM64 SONAMEs in isolated QEMU",
    )
    client.add_argument("--format", choices=("text", "json"), default="text")
    users = sub.add_parser(
        "compose-user-services",
        help="Add stock user-manager files to the exact client-library base, offline",
    )
    users.add_argument("--base-dir", required=True, type=Path)
    users.add_argument("--inputs-dir", required=True, type=Path)
    users.add_argument("--output", required=True, type=Path)
    users.add_argument("--format", choices=("text", "json"), default="text")
    wifi = sub.add_parser(
        "compose-wifi-authorization",
        help="Add stock polkit and NetworkManager actions to the exact user-service base, offline",
    )
    wifi.add_argument("--base-dir", required=True, type=Path)
    wifi.add_argument("--inputs-dir", required=True, type=Path)
    wifi.add_argument("--output", required=True, type=Path)
    wifi.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("compose-user-services", "compose-wifi-authorization"):
            from .user_services import compose_user_services, compose_wifi_authorization

            wifi = args.command == "compose-wifi-authorization"
            compose = compose_wifi_authorization if wifi else compose_user_services
            result = compose(args.base_dir, args.inputs_dir, args.output)
            label = "Stock Wi-Fi authorization" if wifi else "Stock user services"
            _emit(
                result,
                args.format,
                [
                    f"{label}: {result['base_dir']}",
                    f"Tree SHA-256: {result['tree_sha256']}",
                    "Offline files only; no user created or service activated.",
                ],
            )
            return 0

        if args.command == "compose-client-libraries":
            from .client_libraries import compose_client_libraries

            result = compose_client_libraries(
                args.base_dir,
                args.inputs_dir,
                args.output,
                probe_loader=args.probe_loader,
            )
            _emit(
                result,
                args.format,
                [
                    f"Client libraries: {result['base_dir']}",
                    f"Tree SHA-256: {result['tree_sha256']}",
                    f"ARM64 loader tested: {result['loader_verified']} (Steam not run)",
                ],
            )
            return 0

        if args.command == "layer-inputs":
            res = describe_layer_inputs(delta_manifest_path=args.manifest)
            lines = [
                f"Layer: {res['layer_name']} (compatible base: {res['compatible_base_profile']})",
                (
                    f"Packages: {res['package_count']} total ({res['delta_package_count']} new delta = "
                    f"{res['delta_compressed_bytes']} B, {res['reused_package_count']} reused from sibling manifests)"
                ),
                f"Delta manifest: {res['delta_manifest_relpath']}",
                "Reused manifests: "
                + ", ".join(m["repo_relpath"] for m in res["reused_manifests"]),
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "plan":
            in_dirs = (
                args.inputs_dir[0] if len(args.inputs_dir) == 1 else args.inputs_dir
            )
            res = plan_gamescope_layer(
                in_dirs, base_dir=args.base_dir, delta_manifest_path=args.manifest
            )
            public = {k: v for k, v in res.items() if not k.startswith("_")}
            lines = [
                f"Layer: {public['layer_name']} (ready={public['ready']}, boot_ready={public['boot_ready']})",
                (
                    f"Packages: {public['verified_package_count']}/{public['expected_package_count']} verified "
                    f"(missing={public['missing_package_count']}, mismatched={public['mismatched_package_count']})"
                ),
            ]
            if public["errors"]:
                lines.extend(f"  ERROR: {e}" for e in public["errors"])
            _emit(public, args.format, lines)
            return 0 if public["ready"] else 1

        if args.command == "build":
            in_dirs = (
                args.inputs_dir[0] if len(args.inputs_dir) == 1 else args.inputs_dir
            )
            res = build_gamescope_layer(
                in_dirs,
                args.output,
                base_dir=args.base_dir,
                target_overlay_dir=args.target_overlay_dir,
                delta_manifest_path=args.manifest,
            )
            c = res["counts"]
            lines = [
                f"Built optional Gamescope+Xwayland overlay at {res['overlay_dir']}",
                (
                    f"Entries: {c['total_entries']} ({c['regular_files']} files, {c['symlinks']} symlinks, "
                    f"{c['directories']} dirs, {c['regular_file_bytes']} B)"
                ),
                f"overlay_tree_sha256: {res['overlay_tree_sha256']}",
                (
                    f"manifest: {res['manifest_path']} (base_non_clobber_checked={res['base_non_clobber_checked']}, "
                    f"boot_ready={res['boot_ready']})"
                ),
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "verify":
            res = verify_gamescope_layer(
                args.output_dir,
                base_dir=args.base_dir,
                delta_manifest_path=args.manifest,
            )
            lines = [
                (
                    f"Verified: {res['verified']} (entries={res['checked_entries']}, "
                    f"shipped_provenance={res['shipped_provenance_checked']}, "
                    f"base_clobbers={res['base_clobber_count']}, boot_ready={res['boot_ready']})"
                ),
                f"overlay_tree_sha256: {res['overlay_tree_sha256']}",
            ]
            if res["errors"]:
                lines.extend(f"  ERROR: {e}" for e in res["errors"])
            _emit(res, args.format, lines)
            return 0 if res["verified"] else 1

        if args.command == "compose-base":
            res = compose_base_with_gamescope(
                args.base_out_dir,
                args.gamescope_out_dir,
                args.output,
            )
            c = res["counts"]
            lines = [
                f"Composed pico4-runtime + Gamescope base at {res['base_dir']}",
                (
                    f"Entries: {c['total_entries']} ({c['regular_files']} files, {c['symlinks']} symlinks, "
                    f"{c['directories']} dirs, overridden={c['overridden_paths']})"
                ),
                f"composed_base_tree_sha256: {res['composed_base_tree_sha256']}",
                f"manifest: {res['manifest_path']} (boot_ready={res['boot_ready']})",
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "verify-composed-base":
            res = verify_composed_base(args.output_dir)
            lines = [
                f"Verified: {res['verified']} (entries={res['checked_entries']}, boot_ready={res['boot_ready']})",
                f"composed_base_tree_sha256: {res['composed_base_tree_sha256']}",
            ]
            if res["errors"]:
                lines.extend(f"  ERROR: {e}" for e in res["errors"])
            _emit(res, args.format, lines)
            return 0 if res["verified"] else 1

        if args.command == "check-viability":
            base_mod = import_frico_system_base()
            try:
                res = check_composed_viability(
                    args.base_dir,
                    args.gamescope_overlay_dir,
                    target_overlay_dir=args.target_overlay_dir,
                )
            except base_mod.BaseVerifyError as exc:
                raise GamescopeVerifyError(str(exc)) from None
            bs = res["base_summary"]
            lines = [
                (
                    f"Composed Base+Gamescope ELFs: {bs['elf_viable']}/{bs['elf_total']} viable; "
                    f"scripts: {bs['script_interpreter_present']}/{bs['script_total']}"
                ),
            ]
            ts = res.get("target_summary")
            if ts is not None:
                lines.append(
                    f"Target ELFs: {ts['elf_viable']}/{ts['elf_total']} viable; "
                    f"scripts: {ts['script_interpreter_present']}/{ts['script_total']}"
                )
            lines.append(f"Missing SONAMEs: {sorted(res['missing_sonames'])}")
            lines.append(f"Missing interpreters: {sorted(res['missing_interpreters'])}")
            lines.append(f"boot_ready: {res['boot_ready']}")
            _emit(res, args.format, lines)
            return 0 if _viability_passed(res) else 1

        if args.command == "inspect-session":
            res = inspect_composed_session(
                args.base_dir,
                args.gamescope_overlay_dir,
                args.target_stage_dir,
                redact_paths=True,
            )
            lines = [
                f"Overall Status      : {res['overall_status']}",
                f"FOSS Integration    : {res['foss_integration_status']}",
                f"Owner SteamVR (/opt): {res['owner_steamvr_status']}",
                (
                    f"Gamescope (--openvr): {res['nested_compositor_and_graphics']['gamescope']['status']} "
                    f"(openvr_supported={res['nested_compositor_and_graphics']['gamescope']['openvr_backend_supported']})"
                ),
            ]
            _emit(res, args.format, lines)
            return 0 if res["overall_status"] != "blocked" else 1

        if args.command == "compose-ext4":
            res = compose_and_verify_ext4(
                args.base_dir,
                args.gamescope_out_dir,
                args.target_stage_dir,
                args.output,
                args.work_dir,
                volume_label=args.volume_label,
                verify=True,
                check_all_bytes=not args.no_check_all_bytes,
            )
            ver = res.get("verification") or {}
            lines = [
                f"Composed ext4: {res['ext4_output_path']} (verified={ver.get('verified')}, entries={res['entry_count']})",
                f"Overridden paths: {len(res['overridden_paths'])}, SUID paths: {len(res['suid_paths'])}, boot_ready={res['boot_ready']}",
            ]
            _emit(res, args.format, lines)
            return 0

        if args.command == "verify-sandbox":
            res = verify_sandbox_execution(
                composed_base_dir=args.composed_base_dir,
                base_out_dir=args.base_out_dir,
                gamescope_out_dir=args.gamescope_out_dir,
                target_stage_dir=args.target_stage_dir,
                timeout=args.timeout,
            )
            lines = [
                (
                    f"Verified: {res['verified']} (inputs_verified={res['inputs_verified_before_exec']}, "
                    f"compositor_started={res['compositor_started']}, steamvr_started={res['steamvr_started']})"
                ),
                f"Isolation: {res['isolation']}",
                f"gamescope --version: {' '.join(res['gamescope_version_line'])}",
                f"Xwayland -version  : {' '.join(res['xwayland_version_lines'][:2])}",
                f"xkbcomp -version   : {' '.join(res['xkbcomp_version_line'])}",
                f"ld.so --list clean : {res['ld_list_clean']}",
                (
                    f"dlopen(RTLD_NOW)   : all_loaded={res['rtld_now_all_loaded']} "
                    f"({sum(1 for v in res['rtld_now_checks'].values() if v['ok'])}/{len(res['rtld_now_checks'])}, "
                    f"legacy_dri_stubs_absent={res['legacy_dri_stubs_absent']})"
                ),
            ]
            if res["xr_session_audit"] is not None:
                sa = res["xr_session_audit"]
                lines.append(
                    f"xr/session offline : overall={sa['overall_status']} foss={sa['foss_integration_status']} "
                    f"owner_steamvr={sa['owner_steamvr_status']}"
                )
            if res["errors"]:
                lines.extend(f"  ERROR: {e}" for e in res["errors"])
            _emit(res, args.format, lines)
            return 0 if res["verified"] else 1

    except (
        GamescopeBuildError,
        GamescopeVerifyError,
        GamescopeSafetyError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1
