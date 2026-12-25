# SPDX-License-Identifier: MIT
"""Command-line interface for Frico Linux board enablement tooling."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shlex
import sys
from typing import Any

from .audit import audit_board, audit_rust_readiness
from .catalog import load_board_catalog
from .dtb_build import DtbBuildError, build_dtb_offline
from .fdt import FdtParseError, load_devicetree
from .kbuild import KbuildError, plan_kernel_build, run_kernel_build
from .kconfig import merge_kconfigs


def _render_audit_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    inp = report["input_summary"]
    counts = report["summary_counts"]
    ev = report["evidence_levels"]
    lines.append("Frico Linux Board Enablement Audit (Target: PICO 4 / A8110 / SM8250)")
    lines.append("=" * 72)
    lines.append(f"Overall Status : {report['overall_status']}")
    lines.append(
        f"DT Evidence    : {ev['devicetree']['kind']} ({inp['devicetree_path']})"
    )
    lines.append(f"Root Model     : {inp['root_model'] or '<unspecified>'}")
    lines.append(f"Root Compat    : {', '.join(inp['root_compatibles']) or '<none>'}")
    lines.append(
        f"Identity Match : {report['abl_dtbo_safety']['identity_verified']} "
        f"(symbols={inp['symbol_count']}, nodes={inp['node_count']})"
    )
    lines.append(f"Config Evidence: {ev['config']['evidence_kind']}")
    if inp["config_sources"]:
        lines.append(f"Kernel Config  : {', '.join(inp['config_sources'])}")
        if inp["config_kernel_version"]:
            lines.append(f"Kernel Version : {inp['config_kernel_version']}")
    if not ev["config"]["is_resolved_dotconfig"]:
        lines.append(f"Config Notice  : {ev['config']['note']}")
    lines.append(
        f"Subsystems DT  : {counts['subsystems_dt_present']}/{counts['subsystems_total']} enabled"
    )
    if counts["missing_required_subsystems"]:
        lines.append(
            f"Missing Req DT : {', '.join(counts['missing_required_subsystems'])}"
        )
    if counts["disabled_required_subsystems"]:
        lines.append(
            f"Disabled Req DT: {', '.join(counts['disabled_required_subsystems'])}"
        )
    if counts["kconfig_missing_symbols"] is not None:
        lines.append(
            f"Kconfig Audit  : {counts['kconfig_missing_symbols']} missing symbol(s), "
            f"{counts['kconfig_conflicts']} conflict(s)"
        )

    if report["downstream_vendor_bindings_detected"]:
        lines.append("\n[!] Downstream Vendor Bindings Detected:")
        for hit in report["downstream_vendor_bindings_detected"]:
            lines.append(f"  - {hit['compatible']}: {hit['detail']}")

    abl_findings = report["abl_dtbo_safety"]["findings"]
    if abl_findings:
        lines.append("\nABL / DTBO Overlay Safety:")
        for f in abl_findings:
            lines.append(f"  [{f['severity'].upper()}] {f['code']}: {f['message']}")

    rsv_findings = report["reserved_memory"]["findings"]
    if rsv_findings:
        lines.append("\nReserved-Memory Audit:")
        for f in rsv_findings:
            lines.append(f"  [{f['severity'].upper()}] {f['code']}: {f['message']}")

    dtb_findings = report.get("dtb_contract_findings", [])
    if dtb_findings:
        lines.append("\nCompiled DTB Hardware Contract:")
        for f in dtb_findings:
            lines.append(f"  [{f['severity'].upper()}] {f['code']}: {f['message']}")

    lines.append("\nSubsystem Compatibility Matrix:")
    for sub in report["subsystems"]:
        kc = sub["kconfig"]
        kc_str = f" | kconfig={kc['status']}" if kc is not None else ""
        lines.append(
            f"  - {sub['id']:28s} | dt={sub['dt_status']:16s}{kc_str} | "
            f"origin={sub['driver_origin']} | rust7.2={sub['rust_72_status']}"
        )
        if kc and kc["missing"]:
            lines.append(f"      missing kconfig : {', '.join(kc['missing'])}")
        if kc and kc["conflicts"]:
            lines.append(f"      CONFLICT kconfig: {', '.join(kc['conflicts'])}")
        if sub["rust_missing_abstractions"]:
            lines.append(
                f"      missing Rust 7.2: {', '.join(sub['rust_missing_abstractions'])}"
            )

    if report["rust_readiness"] is not None:
        rr = report["rust_readiness"]
        lines.append(f"\nLinux 7.2 CONFIG_RUST Readiness: {rr['status']}")
        for b in rr["blockers"]:
            lines.append(f"  [BLOCKER] {b}")
        for m in rr["missing_evidence"]:
            lines.append(f"  [UNKNOWN] {m}")
        for w in rr["warnings"]:
            lines.append(f"  [WARN]    {w}")
        for n in rr["notes"]:
            lines.append(f"  [NOTE]    {n}")

    lines.append("\nRemaining Hardware / Policy Prerequisites:")
    for prereq in report["remaining_hardware_prerequisites"]:
        lines.append(f"  * {prereq}")

    return "\n".join(lines)


def _render_rust_text(report: dict[str, Any]) -> str:
    lines = [
        "Frico Linux 7.2 ARM64 CONFIG_RUST Readiness Audit",
        "=" * 56,
        f"Status             : {report['status']}",
        f"Config Evidence    : {report['config_evidence']['evidence_kind']}",
        f"Kernel Arch/Ver    : {report['kernel_arch'] or '<unknown>'} / {report['kernel_version'] or '<unknown>'}",
        f"CONFIG_RUST        : {report['config_rust'] or 'unset'}",
        f"HAVE_RUST / MODULES: {report['config_have_rust'] or 'unset'} / {report['config_modules'] or 'unset'}",
        f"CPU_BIG_ENDIAN     : {report['config_cpu_big_endian'] or 'unset'}",
        f"RUSTC_VERSION      : {report['config_rustc_version'] if report['config_rustc_version'] is not None else 'unset'}",
    ]
    if report["blockers"]:
        lines.append("\nBlockers (Conflicting Evidence / Violated Gates):")
        for b in report["blockers"]:
            lines.append(f"  - [BLOCKER] {b}")
    if report["missing_evidence"]:
        lines.append("\nMissing Evidence (Unknown / Unverified):")
        for m in report["missing_evidence"]:
            lines.append(f"  - [UNKNOWN] {m}")
    if report["warnings"]:
        lines.append("\nWarnings:")
        for w in report["warnings"]:
            lines.append(f"  - [WARN] {w}")
    if report["notes"]:
        lines.append("\nNotes:")
        for n in report["notes"]:
            lines.append(f"  - {n}")
    lines.append("\nPICO 4 Board Drivers vs Linux 7.2 rust/kernel/lib.rs:")
    for drv in report["pico4_board_drivers_rust_audit"]:
        lines.append(
            f"  - {drv['subsystem_id']}: {drv['rust_72_status']} "
            f"(missing: {', '.join(drv['missing_rust_abstractions'])})"
        )
    lic = report["licensing_constraints"]
    lines.append("\nLicensing & Module Policy:")
    lines.append(f"  Kernel License : {lic['kernel_license']}")
    lines.append(f"  Module SPDX    : {lic['required_rust_module_spdx']}")
    lines.append(f"  module! macro  : {lic['required_module_macro_license']}")
    lines.append(f"  Existing Mods  : {lic['existing_upstream_modules_policy']}")
    return "\n".join(lines)


def _render_build_dtb_text(payload: dict[str, Any]) -> str:
    b = payload["build"]
    fdt = b["parsed_fdt_summary"]
    lines = [
        "Frico Offline Devicetree Blob (.dtb) Build & Verification",
        "=" * 64,
        f"Source DTS     : {b['dts_path']}",
        f"Output DTB     : {b['output_dtb']}",
        f"DTB Size       : {b['dtb_size_bytes']} bytes",
        f"DTB SHA-256    : {b['dtb_sha256']}",
        f"DTC Warnings   : {b['dtc_warning_count']}",
    ]
    if fdt:
        lines.append(
            f"Parsed FDT     : v{fdt['fdt_version']}, {fdt['node_count']} nodes, "
            f"{fdt['symbol_count']} symbols, {fdt['reserved_region_count']} reserved-memory regions"
        )
        lines.append(f"Root Model     : {fdt['root_model'] or '<unspecified>'}")
        lines.append(
            f"Root Compat    : {', '.join(fdt['root_compatibles']) or '<none>'}"
        )
        lines.append(
            f"Qualcomm IDs   : msm-id={fdt['qcom_msm_id']} board-id={fdt['qcom_board_id']}"
        )
    if payload.get("audit") is not None:
        lines.append("")
        lines.append(_render_audit_text(payload["audit"]))
    return "\n".join(lines)


def _render_kbuild_text(payload: dict[str, Any]) -> str:
    plan = payload["plan"]
    lines = [
        "Frico Sandboxed ARM64 Kbuild Recipe (PICO 4 / Linux 7.2 / LLVM=1)",
        "=" * 68,
        f"Kernel Tree : {plan['kernel_tree']}",
        f"Build Dir   : {plan['build_dir']}",
        f"Base Config : {plan['base_defconfig']}",
        f"Fragments   : {', '.join(plan['fragments']) or '<none>'}",
        f"Targets     : {' '.join(plan['targets'])}",
        f"Parallelism : -j{plan['jobs']} (BTF JOBS=1)",
        f"Rust Build  : requested={plan.get('rust_requested', False)}, toolchain_configured={plan.get('rust_toolchain_configured', False)}",
        f"Mode        : {'dry-run (plan only)' if payload.get('dry_run') else 'executed'}",
    ]
    if plan.get("llvm_dir"):
        lines.append(
            f"LLVM Dir    : {plan['llvm_dir']} ({plan.get('llvm_make_var', 'LLVM=1')})"
        )
    if plan.get("rust_toolchain_dir"):
        lines.append(
            f"Rust Sysroot: {plan['rust_toolchain_dir']} -> /frico-rust ({{bin,lib}} ro)"
        )
    if plan.get("bindgen_bin"):
        lines.append(
            f"Bindgen Bin : {plan['bindgen_bin']} -> /frico-tools/bindgen (ro)"
        )
    if payload.get("rustavailable") is not None:
        ra = payload["rustavailable"]
        if ra["available"]:
            ra_str = "OK"
        else:
            ra_str = f"UNAVAILABLE (exit {ra['returncode']}, missing_bindgen={ra['missing_bindgen']})"
        lines.append(f"rustavailable: {ra_str}")
    if payload.get("rust_readiness") is not None and not (
        payload.get("artifacts") or {}
    ).get("rust_readiness"):
        rr = payload["rust_readiness"]
        lines.append(
            f"Rust Audit  : {rr['status']} (rustc={rr.get('config_rustc_version')}, blockers={len(rr['blockers'])})"
        )
    if payload.get("artifacts"):
        art = payload["artifacts"]
        if "kernel_release" in art:
            lines.append(f"Kernel Rel  : {art['kernel_release']}")
        if "resolved_config" in art:
            rcfg = art["resolved_config"]
            lines.append(
                f"Resolved Cfg: {rcfg['builtin_count']} built-ins (=y), "
                f"{rcfg['module_count']} modules (=m), CONFIG_RUST={rcfg.get('config_rust') or 'unset'}, "
                f"sha256={rcfg['sha256']}"
            )
        if "rust_readiness" in art:
            rr = art["rust_readiness"]
            lines.append(
                f"Rust Audit  : {rr['status']} (rustc={rr.get('config_rustc_version')}, blockers={len(rr['blockers'])})"
            )
        if "image" in art:
            im = art["image"]
            lines.append(
                f"ARM64 Image : {im['file_size_bytes']} B, magic={im['magic']}, "
                f"{im['endianness']} {im['page_size']}, sha256={im['sha256']}"
            )
            if im.get("banner"):
                lines.append(f"Banner      : {im['banner']}")
        if "image_gz" in art:
            gz = art["image_gz"]
            lines.append(
                f"Image.gz    : {gz['file_size_bytes']} B, sha256={gz['sha256']}"
            )
        if "dtb" in art:
            dtb = art["dtb"]
            lines.append(
                f"DTB         : {dtb['target']} ({dtb['file_size_bytes']} B, sha256={dtb['sha256']})"
            )
            lines.append(f"Board Audit : {dtb['board_audit']['overall_status']}")
        if "modules" in art:
            mods = art["modules"]
            lines.append(
                f"Modules     : {mods['verified_ko_count']}/{mods['modules_order_count']} ELF64 AArch64 .ko verified"
            )
        if "verified_ko_modules" in art:
            for ko in art["verified_ko_modules"]:
                mi = ko.get("modinfo", {})
                lines.append(
                    f"Verified .ko: {ko['path']} ({ko['file_size_bytes']} B, "
                    f"sig_marker={ko['signature_marker_present']}, "
                    f"license={mi.get('license') or '<none>'}, "
                    f"vermagic={mi.get('vermagic') or '<none>'}, sha256={ko['sha256']})"
                )
        if "elf_targets" in art:
            lines.append(
                f"ELF Targets : {len(art['elf_targets'])} AArch64 ELF object(s) verified"
            )
    elif payload.get("dry_run"):
        lines.append("\nSandbox Kconfig Command:")
        lines.append("  " + shlex.join(plan["sandbox_config_cmd"]))
        lines.append("\nSandbox Kbuild Command:")
        lines.append("  " + shlex.join(plan["sandbox_build_cmd"]))
    return "\n".join(lines)


def _render_catalog_text(cat: dict[str, Any]) -> str:
    tb = cat["target_board"]
    lines = [
        f"Target Board: {tb['name']} ({tb['model_code']} / {tb['codename']})",
        (
            f"SoC         : {tb['soc_marketing']} -> mainline {tb['soc_mainline_family']} "
            f"(msm-id={tb['qcom_msm_id']}, rev={tb['qcom_soc_rev_hex']})"
        ),
        f"PMICs       : {', '.join(tb['pmics'])} (absent: {', '.join(tb['absent_pmics'])})",
        f"Stock Ref   : {tb['stock_kernel']}",
        f"Target Base : {tb['target_kernel_series']}",
        "\nSubsystems:",
    ]
    for sub in cat["subsystems"]:
        lines.append(
            f"  - {sub['id']:28s} [{sub['criticality']:11s}] {sub['driver_origin']:18s} "
            f"rust7.2={sub['rust_72_status']}"
        )
    lines.append("\nPrimary Sources:")
    for src in cat["primary_sources"]:
        lines.append(f"  - {src['title']}: {src['url']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-board",
        description=(
            "Offline Linux board enablement builder and auditor for porting native "
            "Steam Frame OS (Linux 7.2) to standard PICO 4 (A8110 / SM8250) hardware."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser(
        "build-dtb",
        help="Offline compile a local .dts into a .dtb using cpp+dtc and verify it via frico_board's FDT parser.",
    )
    p_build.add_argument(
        "--kernel-tree",
        type=Path,
        default=None,
        help="Path to an explicitly supplied local Linux kernel source tree (e.g. overpressure/linux phoenix/7.2)",
    )
    p_build.add_argument(
        "--dts",
        type=Path,
        default=None,
        help="Path to .dts file (defaults to <kernel-tree>/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts)",
    )
    p_build.add_argument(
        "--output",
        "-o",
        type=Path,
        required=True,
        help="Output path for the compiled .dtb binary",
    )
    p_build.add_argument(
        "--include-dir",
        type=Path,
        action="append",
        default=[],
        help="Additional include directory for cpp/dtc (repeatable)",
    )
    p_build.add_argument(
        "--symbols",
        action="store_true",
        help="Pass -@ to dtc (leave OFF for PICO 4 DTB builds that embed sm8250-pico4-phoenix-dtbo-sink.dtsi)",
    )
    p_build.add_argument(
        "--audit",
        action="store_true",
        help="Immediately run full PICO 4 board compatibility audit on the compiled .dtb",
    )
    p_build.add_argument(
        "--overlay",
        type=Path,
        default=None,
        help="Optional local .dtbo/.dtso overlay to test during --audit",
    )
    p_build.add_argument(
        "--config",
        type=Path,
        action="append",
        default=[],
        help="Optional Linux .config or Kconfig fragment(s) to evaluate during --audit",
    )
    p_build.add_argument("--format", choices=("text", "json"), default="text")

    p_kbuild = sub.add_parser(
        "build-kernel",
        help="Plan (--dry-run) or run a sandboxed no-network bwrap ARM64 LLVM=1 Kbuild on a local kernel tree.",
    )
    p_kbuild.add_argument(
        "--kernel-tree",
        type=Path,
        required=True,
        help="Path to an explicitly supplied local Linux 7.2 kernel source tree",
    )
    p_kbuild.add_argument(
        "--build-dir",
        type=Path,
        required=True,
        help="Fresh private empty out-of-tree Kbuild O= directory outside source (no symlinks; keep private and untracked)",
    )
    p_kbuild.add_argument(
        "--base-config",
        type=Path,
        default=None,
        help="Base defconfig path (defaults to <kernel-tree>/arch/arm64/configs/gabe_defconfig)",
    )
    p_kbuild.add_argument(
        "--fragment",
        type=Path,
        action="append",
        default=[],
        help="Kconfig fragment(s) to merge over base config (defaults to required <kernel-tree>/arch/arm64/configs/pico4.config)",
    )
    p_kbuild.add_argument(
        "--target",
        action="append",
        default=[],
        help="Kbuild target(s) (repeatable; defaults to Image Image.gz qcom/sm8250-pico4-phoenix.dtb modules)",
    )
    p_kbuild.add_argument(
        "--jobs", "-j", type=int, default=4, help="Parallel make jobs (default: 4)"
    )
    p_kbuild.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the reproducible sandboxed bwrap+make plan without executing Kbuild",
    )
    p_kbuild.add_argument(
        "--rustavailable",
        action="store_true",
        help="Also run Kbuild rustavailable with the selected toolchain inside the no-/home sandbox",
    )
    p_kbuild.add_argument(
        "--rust-toolchain-dir",
        type=Path,
        default=None,
        help="Opt-in single Rust toolchain sysroot dir (containing bin/rustc and rust-src); narrowly ro-bound to /frico-rust/{bin,lib} (requires --bindgen)",
    )
    p_kbuild.add_argument(
        "--bindgen",
        type=Path,
        default=None,
        help="Opt-in single bindgen executable file; narrowly ro-bound to /frico-tools/bindgen (requires --rust-toolchain-dir)",
    )
    p_kbuild.add_argument(
        "--llvm-dir",
        type=Path,
        default=None,
        help="Opt-in complete system LLVM prefix under /usr (e.g. /usr/lib/llvm21); validates full LLVM bin/ toolset + libclang.so* and passes LLVM=<dir>/bin/ (replaces LLVM=1)",
    )
    p_kbuild.add_argument("--format", choices=("text", "json"), default="text")

    p_audit = sub.add_parser(
        "audit",
        help="Audit a local .dtb/.dts (+ optional .dtbo overlay and .config/fragments) against PICO 4 board requirements.",
    )
    p_audit.add_argument(
        "devicetree", type=Path, help="Path to local .dtb or .dts/.dtsi file"
    )
    p_audit.add_argument(
        "--overlay",
        type=Path,
        default=None,
        help="Optional local .dtbo or .dtso overlay to test for ABL symbol collisions & root overwrites",
    )
    p_audit.add_argument(
        "--config",
        type=Path,
        action="append",
        default=[],
        help="Local Linux .config or Kconfig fragment (repeat to merge in order)",
    )
    p_audit.add_argument("--format", choices=("text", "json"), default="text")

    p_rust = sub.add_parser(
        "rust-check",
        help="Audit a local Linux .config (+ optional fragments) for Linux 7.2 ARM64 CONFIG_RUST readiness.",
    )
    p_rust.add_argument(
        "configs",
        nargs="+",
        type=Path,
        help="Base Linux .config followed by optional Kconfig fragments",
    )
    p_rust.add_argument("--format", choices=("text", "json"), default="text")

    p_merge = sub.add_parser(
        "merge-config",
        help="Deterministically merge a base Linux .config with ordered Kconfig fragments (unresolved textual request).",
    )
    p_merge.add_argument(
        "configs", nargs="+", type=Path, help="Base .config + ordered fragments"
    )
    p_merge.add_argument(
        "--output", "-o", type=Path, default=None, help="Write merged config to file"
    )
    p_merge.add_argument("--format", choices=("kconfig", "json"), default="kconfig")

    p_cat = sub.add_parser(
        "catalog",
        help="Display the verified PICO 4 hardware, driver, firmware, and Linux 7.2 Rust catalog.",
    )
    p_cat.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "build-dtb":
            result = build_dtb_offline(
                output_dtb=args.output,
                kernel_tree=args.kernel_tree,
                dts_path=args.dts,
                extra_include_dirs=args.include_dir,
                emit_symbols=args.symbols,
            )
            audit_report: dict[str, Any] | None = None
            if args.audit or args.overlay or args.config:
                assert result.parsed_document is not None
                overlay_doc = load_devicetree(args.overlay) if args.overlay else None
                cfg = merge_kconfigs(args.config) if args.config else None
                audit_report = audit_board(
                    result.parsed_document, config=cfg, overlay_doc=overlay_doc
                )
            payload = {"build": result.to_dict(), "audit": audit_report}
            if args.format == "json":
                print(json.dumps(payload, indent=2))
            else:
                print(_render_build_dtb_text(payload))
            return 0

        if args.command == "build-kernel":
            plan = plan_kernel_build(
                kernel_tree=args.kernel_tree,
                build_dir=args.build_dir,
                base_defconfig=args.base_config,
                fragments=args.fragment or None,
                targets=args.target or None,
                jobs=args.jobs,
                rust_toolchain_dir=args.rust_toolchain_dir,
                bindgen_bin=args.bindgen,
                llvm_dir=args.llvm_dir,
            )
            if args.dry_run:
                payload: dict[str, Any] = {"dry_run": True, "plan": plan.to_dict()}
            else:
                payload = run_kernel_build(
                    plan,
                    check_rustavailable=args.rustavailable,
                    verify_outputs=True,
                )
                payload["dry_run"] = False
            if args.format == "json":
                print(json.dumps(payload, indent=2))
            else:
                print(_render_kbuild_text(payload))
            return 0

        if args.command == "audit":
            doc = load_devicetree(args.devicetree)
            overlay_doc = load_devicetree(args.overlay) if args.overlay else None
            cfg = merge_kconfigs(args.config) if args.config else None
            report = audit_board(doc, config=cfg, overlay_doc=overlay_doc)
            if args.format == "json":
                print(json.dumps(report, indent=2))
            else:
                print(_render_audit_text(report))
            return 0

        if args.command == "rust-check":
            cfg = merge_kconfigs(args.configs)
            report = audit_rust_readiness(cfg)
            if args.format == "json":
                print(json.dumps(report, indent=2))
            else:
                print(_render_rust_text(report))
            return 0

        if args.command == "merge-config":
            cfg = merge_kconfigs(args.configs)
            if args.format == "json":
                payload = {
                    "sources": cfg.sources,
                    "evidence_kind": cfg.evidence_kind,
                    "arch": cfg.arch,
                    "kernel_version": cfg.kernel_version,
                    "symbol_count": len(cfg.entries),
                    "overrides": [
                        {
                            "symbol": o.symbol,
                            "previous": o.previous,
                            "current": o.current,
                            "source": o.source,
                        }
                        for o in cfg.overrides
                    ],
                }
                rendered = json.dumps(payload, indent=2) + "\n"
            else:
                rendered = cfg.format_kconfig()

            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
            return 0

        if args.command == "catalog":
            cat = load_board_catalog()
            if args.format == "json":
                print(json.dumps(cat, indent=2))
            else:
                print(_render_catalog_text(cat))
            return 0

    except (
        FileNotFoundError,
        FdtParseError,
        DtbBuildError,
        KbuildError,
        ValueError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    return 1
