# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Command-line interface for ``frico_native``."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import sys
from typing import Any

from .base_compare import BaseCompareError
from .board_layer import export_board_layer, verify_board_layer
from .builder import (
    BundleBuildError,
    BundleVerifyError,
    build_native_bundle,
    compare_bundle_to_base,
    plan_native_bundle,
    verify_native_bundle,
)
from .kernel import KernelVerifyError
from .safety import PathSafetyError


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
    kpin = res["kernel"]["pin"]
    tpin = res["target"]["upstream_pin"]
    lines = [
        "Frico Native PICO 4 Offline Board Bundle Plan",
        f"  Verdict boundary : {res['boundaries']['verdict_status']} (boot_ready={res['boundaries']['boot_ready']})",
        f"  Kernel release   : {kpin['repository']} @ {kpin['tag']} ({kpin['commit'][:12]})",
        f"  Target release   : {tpin['repository']} @ {tpin['tag']} ({tpin['commit'][:12]})",
    ]
    if res["all_inputs_ready"] is not None:
        lines.append(f"  All inputs ready : {res['all_inputs_ready']}")
    lines.append("")
    lines.append(
        "Pinned Kernel Release Files (4 files; Image.gz or phoenix-7.2-15-Image.gz accepted):"
    )
    for f in res["kernel"]["files"]:
        tag = ""
        if f["pin_verified"] is True:
            tag = f" [VERIFIED as {f['matched_input_name']}]"
        elif f["present"] is False:
            tag = " [MISSING]"
        elif f["error"]:
            tag = f" [ERROR: {f['error']}]"
        lines.append(f"  - {f['canonical_name']:26s} sha256={f['sha256'][:16]}...{tag}")
    lines.append("")
    lines.append(
        f"Curated PICO 4 FOSS Packages ({len(res['target']['selected_packages'])} packages + SHA256SUMS):"
    )
    sums = res["target"].get("sha256sums")
    if sums is not None:
        s_tag = (
            "[VERIFIED]" if sums.get("verified") else f"[ERROR: {sums.get('error')}]"
        )
        lines.append(f"  - SHA256SUMS                {s_tag}")
    for pkg in res["target"]["selected_packages"]:
        tag = ""
        if pkg["pin_verified"] is True:
            tag = " [VERIFIED]"
        elif pkg["present"] is False:
            tag = " [MISSING]"
        elif pkg["error"]:
            tag = f" [ERROR: {pkg['error']}]"
        lines.append(
            f"  - {pkg['pkgname']:26s} ({pkg['arch']:7s}, {pkg['upstream_license']}){tag}"
        )
    return "\n".join(lines)


def _render_build_text(res: dict[str, Any]) -> str:
    brd = res["board"]
    drv = brd["driver_module_analysis"]
    tgt = res["target"]
    sm = brd["steamos_manager_dtb_match"]
    lines = [
        "Frico Native PICO 4 Offline Board Bundle Built",
        f"  Output dir         : {res['output_dir']} (mode 0700)",
        f"  Verdict boundary   : {res['verdict_status']}",
        f"  Boot/flash ready   : boot_ready={res['boot_ready']}, flashable_image={res['flashable_image']}",
        f"  Kernel & DTB       : {brd['version_text']} ({brd['kernel_pin']['tag']}, commit {brd['kernel_pin']['commit'][:12]})",
        f"  Board audit        : {brd['board_audit_status']}",
        f"  Steam Frame kernel : prereqs_met={brd['steamframe_kernel_prereqs_met']} (warnings={brd['steamframe_kernel_warnings']})",
        f"  Offline DTB match  : steamos-manager device_model={sm['device_model']} (offline FDT match only; daemon not run)",
        (
            f"  Drivers/modules    : required_builtin={drv['all_required_pico4_drivers_builtin']} "
            f"(required_modules_needed={drv['required_loadable_modules_needed']}, "
            f"optional_unshipped_m={drv['optional_unshipped_modules_count']}, host_modules_copied={drv['host_modules_copied']})"
        ),
        (
            f"  Target overlay     : {tgt['package_count']} packages, {tgt['staged_entry_count']} staged "
            f"({tgt['omitted_entry_count']} omitted), XR contract={'PASS' if tgt['xr_contract_validation']['passed'] else 'FAIL'}"
        ),
        f"  Overlay tree SHA256: {tgt['overlay_tree_sha256']}",
    ]
    if res.get("standalone_session"):
        ss = res["standalone_session"]
        lines.append(
            f"  Standalone session : opt-in disabled-by-default Monado+Basalt user unit "
            f"(/{ss['user_unit_relative_path']}; enabled_by_default={ss['enabled_by_default']}, "
            f"services_activated={ss['services_activated']}, base_verified={ss['base_prerequisites_verified']})"
        )
    else:
        lines.append(
            "  Standalone session : not staged (pass --include-standalone-session to opt in)"
        )
    if res.get("manager_profile"):
        mp = res["manager_profile"]
        lines.append(
            f"  Manager overlay    : opt-in separate MIT identity-only overlay at {mp['overlay_dir']} "
            f"(/{mp['profile_relative_path']})"
        )
    else:
        lines.append(
            "  Manager overlay    : not staged (pass --include-manager-profile to opt in)"
        )
    if res.get("wifi_overlay"):
        wf = res["wifi_overlay"]
        lines.append(
            f"  Wi-Fi overlay      : opt-in separate MIT drop-in at {wf['overlay_dir']} "
            f"(/{wf['dropin_relative_path']}; stock_replaced=0, wifi_activated={wf['wifi_activated']}, "
            f"base_verified={wf['base_prerequisites_verified']})"
        )
    else:
        lines.append(
            "  Wi-Fi overlay      : not staged (pass --include-wifi to opt in)"
        )
    if res.get("audio_overlay"):
        au = res["audio_overlay"]
        lines.append(
            f"  Audio overlay      : opt-in scoped SPA_PLUGIN_DIR overlay at {au['stage_dir']} "
            f"(PipeWire {au['required_pipewire_version']}, stock_replaced=0, "
            f"services_activated={au['services_activated']}, files={len(au['staged_files'])})"
        )
    else:
        lines.append(
            "  Audio overlay      : not staged (pass --include-audio --base-dir <BASE> to opt in)"
        )
    if res.get("base_comparison_summary"):
        bc = res["base_comparison_summary"]
        cnt = bc["counts"]
        lines.append(
            f"  Base comparison    : os={bc['os_classification']}, action={bc['recommended_action']}, "
            f"overlay_review={bc['separate_overlay_review_status']} "
            f"(suitable={bc['suitable_for_separate_overlay_review']}), "
            f"subset_ext4=(clean={bc['suitable_for_frico_system_clean_assembly']}, "
            f"explicit_replace={bc['suitable_for_frico_system_with_explicit_replace']}), "
            f"additions={cnt['clean_additions']}, identical={cnt['identical_entries']}, "
            f"conflicts={cnt['file_conflicts']} (type_collisions={cnt['blocking_type_collisions']}, "
            f"unanswered={cnt['unanswered_overlay_entries']})"
        )
    if res.get("combined_rootfs"):
        cr = res["combined_rootfs"]
        if "pico_only_driver" in cr:
            lines.append("  OpenVR driver      : pinned PICO-only (combined ext4 only)")
        lines.append(
            f"  Combined ext4      : {cr['relative_path']} (verified={cr['verified']}, "
            f"e2fsck_clean={cr['e2fsck_clean']}, entries={cr['entry_count']}, "
            f"ownership={cr['ownership_policy']})"
        )
    lines.append("")
    handoff = res["system_handoff_interface"]
    lines.append("Native handoff:")
    lines.append(f"  {handoff['guidance']}")
    lines.append(f"  {handoff['example_command']}")
    return "\n".join(lines)


def _render_compare_text(res: dict[str, Any]) -> str:
    mp = res["merge_plan"]
    cnt = mp["counts"]
    pre = mp["frico_system_limits_preflight"]
    lim = pre["resource_limits_defaults"]
    obs = pre["observed"]
    firmware_label = (
        "Missing base firmware" if "firmware_stage" in res else "Missing firmware"
    )
    lines = [
        "Frico Native Offline Base Comparison (Read-Only, Confined)",
        f"  Base dir           : {res['base_dir']}",
        f"  OS classification  : {mp['os_classification']}",
        f"  Recommended action : {mp['recommended_action']}",
        (
            f"  Overlay review     : {mp['separate_overlay_review_status']} "
            f"(suitable={mp['suitable_for_separate_overlay_review']}; read-only review only, "
            "does not authorize overwriting owner files or verify boot/runtime)"
        ),
        (
            f"  Subset ext4 elig.  : clean={mp['suitable_for_frico_system_clean_assembly']}, "
            f"with_explicit_replace={mp['suitable_for_frico_system_with_explicit_replace']}"
        ),
        (
            f"  Scan & limits      : complete={pre['scan_complete']} (cap={pre['max_base_entries_scan_cap']}), "
            f"entries={obs['base_entries_scanned']}/{lim['max_entries']}, "
            f"est_regular_bytes={obs['estimated_regular_file_bytes']}/{lim['max_uncompressed_bytes']} (lstat sum), "
            f"largest_file={obs['largest_regular_file_bytes']}/{lim['max_file_bytes']}, "
            f"sampled_elfs={obs['sampled_elf_count']}/{obs['sampled_elf_cap']}"
        ),
        (
            f"  Counts             : checked={cnt['overlay_entries_checked']}, additions={cnt['clean_additions']}, "
            f"identical={cnt['identical_entries']}, conflicts={cnt['file_conflicts']} "
            f"(blocking_type={cnt['blocking_type_collisions']}), unanswered={cnt['unanswered_overlay_entries']}"
        ),
        f"  Missing base deps  : {', '.join(res['runtime_prerequisites']['missing_runtime_components']) or 'none'}",
        (
            f"  {firmware_label:18s} : "
            f"{res['runtime_prerequisites']['device_firmware_check']['missing_count']} key paths"
        ),
    ]
    if stage := res.get("firmware_stage"):
        lines.append(
            f"  Private firmware stage: {stage['status']} (offline input check only)"
        )
        if stage["bluetooth"] is not None:
            lines.append(f"  Bluetooth firmware : {stage['bluetooth']}")
        lines.extend(f"    - {error}" for error in stage["errors"])
    if mp["base_compatibility_blockers"]:
        lines.append(
            "  Base compatibility blockers (disqualify overlay review and subset ext4 assembly):"
        )
        for b in mp["base_compatibility_blockers"]:
            lines.append(f"    - {b}")
    if mp["rootless_ext4_assembly_blockers"]:
        lines.append(
            "  Rootless subset ext4 assembly-only blockers (do not disqualify read-only overlay review):"
        )
        for b in mp["rootless_ext4_assembly_blockers"]:
            lines.append(f"    - {b}")
    if res["file_conflicts"]:
        lines.append("  Per-file conflicts:")
        for c in res["file_conflicts"]:
            lines.append(
                f"    - {c['path']} [{c['conflict_kind']}]: {c['resolution_guidance']}"
            )
    if res["runtime_prerequisites"]["semantic_conflicts"]:
        lines.append("  Semantic conflicts:")
        for s in res["runtime_prerequisites"]["semantic_conflicts"]:
            lines.append(f"    - [{s['id']}] {s['detail']}")
    return "\n".join(lines)


def _render_steam_compare_text(res: dict[str, Any]) -> str:
    session = res["steam_session"]
    counts = res["comparison"]
    lines = [
        f"Steam session: {session['status']} (offline static check only)",
        (
            f"  Base blockers: {counts['base_compatibility_blockers']}; "
            f"overlay conflicts: {counts['overlay_conflicts']}; semantic conflicts: {counts['semantic_conflicts']}"
        ),
    ]
    if session["issue"]:
        lines.append(f"  Issue: {session['issue']}")
    if "target" in session:
        lines.append(f"  gamescope-session.target: {session['target']['status']}")
        for unit, status in session["services"].items():
            edges = ", ".join(session["target"]["edges"][unit]) or "no target edge"
            lines.append(f"  {unit}: {status} ({edges})")
        lines.extend(
            f"  {name}: {status}"
            for name, status in session["steamvr_binaries"].items()
        )
        lines.append(f"  Steam Client: {session['steam_client']}")
    if stage := res.get("firmware_stage"):
        lines.append(f"  Private firmware stage: {stage['status']}")
        lines.extend(f"    - {error}" for error in stage["errors"])
    return "\n".join(lines)


def _render_verify_text(res: dict[str, Any]) -> str:
    lines = [
        f"Frico Native Board Bundle Verification: {'PASS' if res['verified'] else 'FAIL'}",
        f"  Bundle dir         : {res['bundle_dir']}",
        f"  Manifest SHA256    : {res['manifest_sha256']}",
        f"  Verdict boundary   : {res['verdict_status']} (boot_ready={res['boot_ready']})",
        f"  Board verified     : {res['board_verified']}",
        f"  Target verified    : {res['target_verified']}",
        f"  Standalone session : {res['standalone_session_verified']}",
        f"  Manager overlay    : {res['manager_profile_verified']}",
        f"  Wi-Fi overlay      : {res['wifi_overlay_verified']}",
        f"  Audio overlay      : {res['audio_overlay_verified']}",
        f"  Combined rootfs    : {res['combined_rootfs_verified']}",
    ]
    if res.get("pico_only_driver_verified"):
        lines.append("  PICO-only OpenVR   : verified in combined ext4")
    if res["errors"]:
        lines.append("  Errors:")
        for err in res["errors"]:
            lines.append(f"    - {err}")
    return "\n".join(lines)


def _render_board_layer_text(res: dict[str, Any], *, action: str) -> str:
    counts = res["entry_counts"]
    features = ", ".join(res["features"]) if res["features"] else "none"
    audio_units = ", ".join(res["audio_units"]) if res["audio_units"] else "none"
    return "\n".join(
        [
            f"Frico Native PICO 4 Read-Only Board Layer ({action})",
            f"  Schema             : {res['schema']}",
            f"  Manifest SHA256    : {res['manifest_sha256']}",
            f"  Image              : {res['image_filename']} ({res['image_size_bytes']} B, sha256={res['image_sha256']})",
            f"  Index              : {res['index_filename']} ({res['index_size_bytes']} B, sha256={res['index_sha256']})",
            f"  Ext4 identity      : label={res['volume_label']} uuid={res['filesystem_uuid']} overlay_root={res['overlay_root']}",
            f"  Tree SHA256        : {res['tree_sha256']}",
            f"  Features           : {features} (audio_units={audio_units})",
            (
                f"  Entries            : {counts['total']} total "
                f"({counts['directories']} dirs, {counts['files']} files, {counts['symlinks']} symlinks)"
            ),
            (
                f"  Boundaries         : boot_ready={res['boot_ready']}, "
                f"flashable_image={res['flashable_image']}, "
                f"services_activated={res['services_activated']}"
            ),
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_native",
        description=(
            "MIT-licensed offline builder for a non-flashable private PICO 4 (A8110 / phoenix) "
            "native Linux board bundle pairing pinned phoenix/7.2-15 kernel/DTB artifacts with "
            "curated FOSS PICO 4 userspace overlays."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser(
        "plan", help="Inspect pinned kernel & curated target inputs without writing"
    )
    p_plan.add_argument(
        "--inputs-dir",
        type=Path,
        help="Shared local dir containing kernel & package inputs",
    )
    p_plan.add_argument(
        "--kernel-dir",
        type=Path,
        help="Local dir containing phoenix/7.2-15 kernel.json files",
    )
    p_plan.add_argument(
        "--pkg-dir",
        type=Path,
        help="Local dir containing 12 curated 2026.12.6 packages + SHA256SUMS",
    )
    p_plan.add_argument(
        "--sha256sums",
        type=Path,
        help="Explicit overpressure/packages 2026.12.6 SHA256SUMS path",
    )
    p_plan.add_argument("--format", choices=("text", "json"), default="text")

    p_build = sub.add_parser(
        "build", help="Build a fresh private (0700) non-flashable native board bundle"
    )
    p_build.add_argument(
        "--inputs-dir",
        type=Path,
        help="Shared local dir containing kernel & package inputs",
    )
    p_build.add_argument(
        "--kernel-dir",
        type=Path,
        help="Local dir containing phoenix/7.2-15 kernel.json files",
    )
    p_build.add_argument(
        "--pkg-dir",
        type=Path,
        help="Local dir containing 12 curated 2026.12.6 packages + SHA256SUMS",
    )
    p_build.add_argument(
        "--sha256sums",
        type=Path,
        help="Explicit SHA256SUMS path (defaults to <pkg-dir>/SHA256SUMS)",
    )
    p_build.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Non-existent private output dir outside the repo",
    )
    p_build.add_argument(
        "--workdir",
        "--work-dir",
        dest="work_dir",
        type=Path,
        help="Private scratch parent dir outside the repo (cleaned up immediately)",
    )
    p_build.add_argument(
        "--base-dir",
        type=Path,
        help="Optional explicitly specified offline prepared ARM64 Steam Frame / Holo Core base dir (read-only)",
    )
    p_build.add_argument(
        "--include-manager-profile",
        action="store_true",
        help="Opt-in: stage verified identity-only steamos-manager PICO 4 profile in separate manager-profile/ overlay",
    )
    p_build.add_argument(
        "--include-standalone-session",
        action="store_true",
        help=(
            "Opt-in (disabled by default): stage guarded frico_target standalone Monado+Basalt user session "
            "after verifying kernel/DTB power/thermal and pico4-power prerequisites"
        ),
    )
    p_build.add_argument(
        "--include-wifi",
        action="store_true",
        help=(
            "Opt-in: stage separate MIT NetworkManager iwd backend drop-in (45-frico-pico4-wifi-backend.conf) "
            "preserving all stock files after verifying QCA6390 kernel/DTB, pico4-base, and base NM+iwd prereqs"
        ),
    )
    p_build.add_argument(
        "--include-audio",
        action="store_true",
        help=(
            "Opt-in (requires --base-dir): stage separate non-destructive SPA_PLUGIN_DIR ALSA override "
            "preserving stock libspa-alsa.so after verifying pristine PipeWire 1:1.6.8 base and user units"
        ),
    )
    p_build.add_argument(
        "--assemble-rootfs",
        action="store_true",
        help="Opt-in (requires --base-dir): assemble combined private ext4 via frico_system when base is suitable",
    )
    p_build.add_argument(
        "--pico-only-driver",
        type=Path,
        help="Select the exact PICO-only OpenVR plugin in combined ext4 only (requires --assemble-rootfs; excludes --allow-overlay-replace)",
    )
    p_build.add_argument(
        "--allow-overlay-replace",
        action="store_true",
        help="Opt-in (requires --assemble-rootfs): permit curated overlay to replace differing base files",
    )
    p_build.add_argument("--format", choices=("text", "json"), default="text")

    p_cmp = sub.add_parser(
        "compare-base",
        help="Read-only confined comparison of a bundle against an offline base",
    )
    p_cmp.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="Existing frico_native bundle directory",
    )
    p_cmp.add_argument(
        "--base-dir",
        type=Path,
        required=True,
        help="Offline prepared ARM64 base directory",
    )
    p_cmp.add_argument(
        "--firmware-stage",
        type=Path,
        help=(
            "Check an absolute private PICO 4 firmware stage read-only. Requires the trusted prebuilt "
            "firmware-image (FRICO_FIRMWARE_IMAGE_BIN or sys.prefix/bin/firmware-image)."
        ),
    )
    p_cmp.add_argument(
        "--check-steam-session",
        action="store_true",
        help="Check the static Steam user launch graph on the proposed offline overlay",
    )
    p_cmp.add_argument("--format", choices=("text", "json"), default="text")

    p_ver = sub.add_parser(
        "verify",
        help="Strictly read-only verification of an existing native board bundle",
    )
    p_ver.add_argument(
        "bundle_dir", type=Path, help="Existing frico_native bundle directory"
    )
    p_ver.add_argument("--format", choices=("text", "json"), default="text")

    p_exp = sub.add_parser(
        "export-board-layer",
        help="Export a deterministic read-only ext4 board layer from a verified native bundle",
    )
    p_exp.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="Existing verified frico_native bundle directory",
    )
    p_exp.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Non-existent private output dir outside the repo",
    )
    p_exp.add_argument(
        "--workdir",
        "--work-dir",
        dest="work_dir",
        type=Path,
        help="Private scratch parent dir outside the repo (cleaned up immediately)",
    )
    p_exp.add_argument("--format", choices=("text", "json"), default="text")

    p_vbl = sub.add_parser(
        "verify-board-layer",
        help="Verify an exported read-only board layer against its verified native bundle",
    )
    p_vbl.add_argument(
        "export_dir",
        type=Path,
        help="Existing private board-layer export directory",
    )
    p_vbl.add_argument(
        "--bundle",
        type=Path,
        required=True,
        help="Verified frico_native bundle directory that produced the export",
    )
    p_vbl.add_argument(
        "--expected-manifest-sha256",
        type=str,
        default=None,
        help="Optional SHA-256 pin for board-layer.manifest.json",
    )
    p_vbl.add_argument(
        "--expected-image-sha256",
        type=str,
        default=None,
        help="Optional SHA-256 pin for board-layer.ext4",
    )
    p_vbl.add_argument("--format", choices=("text", "json"), default="text")
    for board_parser in (p_exp, p_vbl):
        board_parser.add_argument(
            "--pico-only",
            action="store_true",
            help="Require the verified combined image's PICO-only OpenVR driver instead of stock",
        )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "plan":
            kdir = args.kernel_dir or args.inputs_dir
            pdir = args.pkg_dir or args.inputs_dir
            res = plan_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                sha256sums_path=args.sha256sums,
            )
            _print_result(res, args.format, _render_plan_text)
            if res["all_inputs_ready"] is False:
                return 2
            return 0

        if args.command == "build":
            kdir = args.kernel_dir or args.inputs_dir
            pdir = args.pkg_dir or args.inputs_dir
            if kdir is None or pdir is None:
                raise BundleBuildError(
                    "Specify --inputs-dir or both --kernel-dir and --pkg-dir"
                )
            res = build_native_bundle(
                kernel_dir=kdir,
                pkg_dir=pdir,
                out_dir=args.output,
                sha256sums_path=args.sha256sums,
                work_dir=args.work_dir,
                base_dir=args.base_dir,
                include_manager_profile=args.include_manager_profile,
                include_standalone_session=args.include_standalone_session,
                include_wifi=args.include_wifi,
                include_audio=args.include_audio,
                assemble_rootfs=args.assemble_rootfs,
                pico_only_driver=args.pico_only_driver,
                allow_overlay_replace=args.allow_overlay_replace,
            )
            _print_result(res, args.format, _render_build_text)
            return 0

        if args.command == "compare-base":
            res = compare_bundle_to_base(
                args.bundle,
                args.base_dir,
                firmware_stage=args.firmware_stage,
                check_steam_session=args.check_steam_session,
            )
            render = (
                _render_steam_compare_text
                if args.check_steam_session
                else _render_compare_text
            )
            _print_result(res, args.format, render)
            failed = any(
                not res[key]["passed"]
                for key in ("steam_session", "firmware_stage")
                if key in res
            )
            return 2 if failed else 0

        if args.command == "verify":
            res = verify_native_bundle(args.bundle_dir)
            _print_result(res, args.format, _render_verify_text)
            return 0 if res["verified"] else 2

        if args.command == "export-board-layer":
            res = export_board_layer(
                args.bundle,
                args.output,
                pico_only=args.pico_only,
                work_dir=args.work_dir,
            )
            _print_result(
                res,
                args.format,
                lambda payload: _render_board_layer_text(payload, action="Exported"),
            )
            return 0

        if args.command == "verify-board-layer":
            res = verify_board_layer(
                args.export_dir,
                bundle=args.bundle,
                pico_only=args.pico_only,
                expected_manifest_sha256=args.expected_manifest_sha256,
                expected_image_sha256=args.expected_image_sha256,
            )
            _print_result(
                res,
                args.format,
                lambda payload: _render_board_layer_text(payload, action="Verified"),
            )
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except (
        BundleBuildError,
        BundleVerifyError,
        BaseCompareError,
        KernelVerifyError,
        PathSafetyError,
    ) as exc:
        if args.command == "compare-base" and args.check_steam_session:
            if isinstance(exc, (BundleVerifyError, KernelVerifyError)):
                print(
                    "error: Steam session comparison requires a valid, verified native bundle.",
                    file=sys.stderr,
                )
                return 2
            if not isinstance(exc, PathSafetyError):
                print(
                    "error: Steam session comparison could not inspect the offline inputs.",
                    file=sys.stderr,
                )
                return 2
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError:
        if args.command != "compare-base" or not args.check_steam_session:
            raise
        print(
            "error: Steam session comparison could not read the offline inputs.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
