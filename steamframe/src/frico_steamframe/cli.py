# SPDX-License-Identifier: MIT
"""Command-line interface for Frico Steam Frame OS compatibility & staging tools."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .catalog import (
    REFERENCE_PROFILE,
    REMAINING_HARD_BLOCKERS,
    TARGET_PROFILE,
    UPSTREAM_CHANNELS,
)
from .elf_audit import ELFParseError, analyze_elf
from .image_audit import ImageAuditError, audit_recovery_image
from .kernel_audit import KernelAuditError, audit_kernel_config
from .overlay import OverlayStageError, stage_pico4_overlay
from .repo_audit import RepoAuditError, audit_pacman_repo
from .rootfs_audit import RootfsAuditError, audit_rootfs
from .steamos_manager import (
    SteamosManagerError,
    evaluate_profiles_against_dtb,
    stage_pico4_steamos_manager_profile,
    validate_device_config_toml,
)
from .systemd_vm import (
    ALLOWED_CPUS,
    SystemdVmError,
    build_systemd_initramfs,
    load_systemd_manifest,
    run_systemd_boot_probe,
    verify_systemd_inputs,
)


def _emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _print_list(title: str, items: list[str]) -> None:
    if not items:
        return
    print(f"\n{title}:")
    for item in items:
        print(f"  - {item}")


def _cmd_channels(args: argparse.Namespace) -> int:
    payload = {
        "target": TARGET_PROFILE,
        "reference": REFERENCE_PROFILE,
        "channels": [c.to_dict() for c in UPSTREAM_CHANNELS],
        "public_availability_note": (
            "Public HTTP accessibility does not confer redistribution permission; Frico links only "
            "official EULA/documentation pages and redistributes zero upstream binaries."
        ),
        "boot_ready": False,
        "remaining_hard_blockers": list(REMAINING_HARD_BLOCKERS),
    }
    if args.format == "json":
        _emit_json(payload)
        return 0

    print("Frico Steam Frame OS — Verified Upstream Channels (as of 2026-12-23)")
    print("=" * 72)
    for ch in UPSTREAM_CHANNELS:
        print(f"[{ch.access:11s}] {ch.name} ({ch.arch})")
        print(f"  URL:     {ch.url}")
        print(f"  License: {ch.license_class}")
        print(f"  Notes:   {ch.notes}")
    print("\nNote: Public HTTP availability != redistribution permission.")
    print("Status: boot_ready=False (offline reference catalog only)")
    return 0


def _cmd_audit_repo(args: argparse.Namespace) -> int:
    report = audit_pacman_repo(Path(args.path), include_debug=args.include_debug)
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(
            f"Steam Frame Pacman Repository Audit: {report.source} ({report.source_kind})"
        )
        print(
            f"  Packages analyzed:        {report.total_packages} (debug skipped: {report.skipped_debug_packages})"
        )
        print(f"  Non-redistributable pkgs: {report.non_redistributable_count}")
        print(f"  Incompatible arch pkgs:   {report.incompatible_arch_count}")
        print(
            f"  systemd / glibc / api:    {report.detected_systemd_version or '-'} / {report.detected_glibc_version or '-'} / {report.detected_linux_api_headers or '-'}"
        )
        print("  Dispositions:")
        for disp, count in report.counts_by_disposition.items():
            print(f"    {disp:36s}: {count}")
        print("  License metadata:")
        for lstat, count in report.counts_by_license_status.items():
            print(f"    {lstat:36s}: {count}")
        _print_list("Compatibility Gaps (Blockers)", report.compatibility_gaps)
        _print_list("Warnings", report.warnings)
        print(f"\nboot_ready={report.boot_ready}")
    return 2 if report.compatibility_gaps else 0


def _cmd_audit_image(args: argparse.Namespace) -> int:
    report = audit_recovery_image(Path(args.path))
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Steam Frame Recovery Image Audit: {report.source}")
        print(
            f"  Compressed (.bz2):        {report.compressed_bz2} (scanned {report.bytes_scanned} bytes)"
        )
        print(f"  Logical sector size:      {report.sector_size} bytes")
        print(f"  Protective MBR valid:     {report.protective_mbr_valid}")
        print(f"  GPT Header CRC32 valid:   {report.gpt_header_crc32_valid}")
        print(f"  GPT Entries CRC32 valid:  {report.gpt_entries_crc32_valid}")
        print(f"  Layout classification:    {report.layout_classification}")
        print(f"  Direct flash on PICO 4:   {report.direct_flash_supported_on_pico4}")
        print(f"  Partitions ({report.partition_count}):")
        for p in report.partitions:
            size_mib = p.size_bytes / (1024 * 1024)
            print(
                f"    [{p.index:2d}] {p.name:20s} LBAs {p.first_lba}..{p.last_lba} ({size_mib:.1f} MiB) type={p.type_guid}"
            )
        _print_list("Compatibility Gaps (Blockers)", report.compatibility_gaps)
        _print_list("Warnings", report.warnings)
        print(f"\nboot_ready={report.boot_ready}")
    return 2 if report.compatibility_gaps else 0


def _cmd_audit_kernel(args: argparse.Namespace) -> int:
    report = audit_kernel_config(Path(args.path))
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Steam Frame Userspace Kernel Config Audit: {report.source}")
        print(
            f"  Detected arch / version:  {report.detected_arch or 'unknown'} / {report.detected_version or 'unknown'}"
        )
        print(
            f"  Userspace prereqs met:    {report.userspace_prereqs_met} (failures={report.hard_failures}, warnings={report.warnings})"
        )
        print("  Checks:")
        for c in report.checks:
            print(f"    [{c.status.upper():4s}] {c.id:30s} ({c.observed})")
            print(f"           {c.detail}")
        print(
            f"\nboot_ready={report.boot_ready} (kernel config alone does not unlock bootloader or bring up PICO 4 board drivers)"
        )
    return 2 if report.hard_failures > 0 else 0


def _cmd_audit_elf(args: argparse.Namespace) -> int:
    res = analyze_elf(Path(args.path))
    payload = res.to_dict()
    payload["boot_ready"] = False
    if args.format == "json":
        _emit_json(payload)
    else:
        print(f"ELF ABI Audit: {res.path}")
        print(
            f"  Class / Endian / Machine: ELF{res.elf_class} / {res.endian} / {res.machine_name}"
        )
        print(f"  Interpreter:              {res.interp or '-'}")
        print(
            f"  4 KiB page compatible:    {res.page_4k_compatible} (load_aligns={res.load_alignments})"
        )
        print(f"  AArch64 GNU features:     {res.aarch64_features or ['none']}")
        print(f"  Max GLIBC symbol ver:     {res.max_glibc_version or '-'}")
        print(
            f"  DT_NEEDED ({len(res.needed_libs)}):           {', '.join(res.needed_libs) if res.needed_libs else '-'}"
        )
        print(f"  ABI Verdict:              {res.abi_verdict}")
        _print_list("Notes", res.notes)
    return 2 if res.abi_verdict == "incompatible" else 0


def _cmd_audit_rootfs(args: argparse.Namespace) -> int:
    report = audit_rootfs(Path(args.path), max_elf_samples=args.max_elf_samples)
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Steam Frame Rootfs Audit: {report.source}")
        print(f"  OS classification:        {report.os_classification}")
        print(
            f"  OS release:               {report.os_release.get('PRETTY_NAME', '-')}"
        )
        icd_desc = (
            ", ".join(f"{i['manifest']} ({i['status']})" for i in report.vulkan_icds)
            if report.vulkan_icds
            else "-"
        )
        oxr_desc = (
            f"{report.openxr_runtime.get('manifest', '-')} ({report.openxr_runtime.get('status', '-')})"
            if report.openxr_runtime
            else "-"
        )
        print(f"  Vulkan ICDs:              {icd_desc}")
        print(f"  OpenXR runtime:           {oxr_desc}")
        za = report.zram_audit
        zram_cfg_status = za.get(
            "config_status", "present" if report.has_zram_config else "absent"
        )
        zram_paths = (
            ", ".join(za.get("effective_config_paths", []))
            if za.get("effective_config_paths")
            else "none"
        )
        zram_gen = za.get("generator_status", "unknown")
        print(
            f"  zram config / generator:  config_present={report.has_zram_config} "
            f"(status={zram_cfg_status}, paths={zram_paths}), "
            f"generator={zram_gen} (runtime_swap_verified={za.get('runtime_swap_activation_verified', False)})"
        )
        cov = report.active_pacman_ignorepkg
        print(
            f"  Active IgnorePkg guard:   {cov['critical_deckard_pkgs_guarded']}/{cov['critical_deckard_pkgs_total']} guarded (active_conf={cov['active_pacman_conf_present']})"
        )
        if report.staged_templates_detected:
            print(
                f"  Non-active templates:     {', '.join(report.staged_templates_detected)}"
            )
        es = report.elf_summary
        print(
            f"  ELF samples ({es['sampled_count']}):        {es['verdict_counts']} (max_glibc={es['max_glibc_version'] or '-'})"
        )
        if report.rejected_symlinks:
            print(f"  Blocked escape paths:     {len(report.rejected_symlinks)}")
        _print_list("Compatibility Gaps (Blockers)", report.compatibility_gaps)
        _print_list("Warnings", report.warnings)
        print(f"\nboot_ready={report.boot_ready}")
    return 2 if report.compatibility_gaps else 0


def _cmd_stage_overlay(args: argparse.Namespace) -> int:
    manifest = stage_pico4_overlay(
        Path(args.out),
        include_unverified_templates=args.include_unverified_templates,
    )
    if args.format == "json":
        _emit_json(manifest)
    else:
        print(
            f"Staged MIT-licensed non-active template skeleton into: {manifest['output_dir']}"
        )
        print(f"  skeleton_kind={manifest['skeleton_kind']}")
        print(
            f"  contains_active_system_configs={manifest['contains_active_system_configs']}"
        )
        print(f"  contains_proprietary_blobs={manifest['contains_proprietary_blobs']}")
        print(f"  boot_ready={manifest['boot_ready']}")
        print("  Files written:")
        for f in manifest["staged_files"]:
            print(
                f"    - {f['relative_path']} ({f['size_bytes']} B, active={f['active']}, sha256={f['sha256'][:16]}...)"
            )
        print("    - manifest.json")
        print(f"\nNote: {manifest['operational_note']}")
        _print_list(
            "Remaining Hard Blockers Before Native Boot",
            manifest["remaining_hard_blockers"],
        )
    return 0


def _cmd_systemd_manifest(args: argparse.Namespace) -> int:
    manifest = load_systemd_manifest(Path(args.manifest) if args.manifest else None)
    payload = manifest.to_dict()
    if args.format == "json":
        _emit_json(payload)
    else:
        origin_label = (
            "shipped default manifest (all packages verified against overpressure packages.lock)"
            if manifest.is_shipped_default
            and all(p.overpressure_lock_match for p in manifest.packages)
            else "custom user-supplied manifest (integrity pins only; upstream origin not attested by Frico)"
        )
        print(f"Frico Steam Frame FOSS systemd Manifest: {manifest.name}")
        print(f"  Origin:   {origin_label}")
        print(f"  Kernel:   {manifest.kernel.id} ({manifest.kernel.provenance})")
        print(
            f"            size={manifest.kernel.size} sha256={manifest.kernel.sha256}"
        )
        print(f"  Packages: {len(manifest.packages)} pinned FOSS archives")
        for pkg in manifest.packages:
            print(
                f"    - {pkg.name} {pkg.version} [{pkg.repo}] sha256={pkg.sha256[:16]}..."
            )
        print(
            "  boot_ready=False (non-deployment isolated QEMU verification manifest only)"
        )
    return 0


def _cmd_verify_systemd_inputs(args: argparse.Namespace) -> int:
    manifest = load_systemd_manifest(Path(args.manifest) if args.manifest else None)
    report = verify_systemd_inputs(
        manifest,
        Path(args.inputs_dir),
        kernel_override=Path(args.kernel) if args.kernel else None,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
    )
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Steam Frame systemd Input Verification: {report.manifest_name}")
        print(f"  Passed:          {report.passed}")
        print(f"  Verified inputs: {len(report.verified_inputs)}")
        _print_list("Errors", list(report.errors))
        print("\nboot_ready=False")
    return 0 if report.passed else 2


def _cmd_build_systemd_initramfs(args: argparse.Namespace) -> int:
    out_path = Path(args.out)
    if out_path.exists() or out_path.is_symlink():
        raise SystemdVmError(
            f"Output path already exists (refusing to overwrite): {out_path}"
        )
    manifest = load_systemd_manifest(Path(args.manifest) if args.manifest else None)
    report = build_systemd_initramfs(
        manifest,
        Path(args.inputs_dir),
        out_path,
        kernel_override=Path(args.kernel) if args.kernel else None,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
    )
    if args.format == "json":
        _emit_json(report.to_dict())
    else:
        print(f"Built Steam Frame systemd initramfs: {report.output_path}")
        print(f"  Size:            {report.size} bytes")
        print(f"  SHA-256:         {report.sha256}")
        print(
            f"  Entries:         {report.entry_count} (extracted={len(report.extracted_files)}, frico_units={len(report.frico_unit_files)})"
        )
        print("  boot_ready=False")
    return 0


def _cmd_run_systemd_vm(args: argparse.Namespace) -> int:
    manifest = load_systemd_manifest(Path(args.manifest) if args.manifest else None)
    report = run_systemd_boot_probe(
        manifest,
        inputs_dir=Path(args.inputs_dir),
        kernel_override=Path(args.kernel) if args.kernel else None,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout_sec=args.timeout,
    )
    if args.format == "json":
        _emit_json(report.to_dict(include_console=args.include_console))
    else:
        print(f"Steam Frame FOSS systemd PID 1 QEMU Boot Probe: {report.manifest_name}")
        print(f"  Overall passed:  {report.overall_passed}")
        print(
            f"  QEMU exit code:  {report.qemu_exit_code} (timed_out={report.timed_out}, elapsed={report.elapsed_seconds:.2f}s)"
        )
        print(
            f"  PID 1 / version: {report.guest_fields.get('FRICO_SF_PID1_COMM', '-')} / {report.guest_fields.get('FRICO_SF_SYSTEMCTL_VERSION', '-')}"
        )
        print(
            f"  Userland / ABI:  {report.guest_fields.get('FRICO_SF_UNAME_M', '-')} / {report.guest_fields.get('FRICO_SF_GLIBC_CONF', '-')} / page={report.guest_fields.get('FRICO_SF_PAGESIZE', '-')}"
        )
        print(
            "  OK service:      "
            f"active={report.guest_fields.get('FRICO_SF_OK_ACTIVE_STATE', '-')} "
            f"sub={report.guest_fields.get('FRICO_SF_OK_SUB_STATE', '-')} "
            f"result={report.guest_fields.get('FRICO_SF_OK_RESULT', '-')} "
            f"rc={report.guest_fields.get('FRICO_SF_OK_EXIT_STATUS', '-')}"
        )
        print(
            "  Fail service:    "
            f"active={report.guest_fields.get('FRICO_SF_FAIL_ACTIVE_STATE', '-')} "
            f"sub={report.guest_fields.get('FRICO_SF_FAIL_SUB_STATE', '-')} "
            f"result={report.guest_fields.get('FRICO_SF_FAIL_RESULT', '-')} "
            f"rc={report.guest_fields.get('FRICO_SF_FAIL_EXIT_STATUS', '-')}"
        )
        _print_list("Failures", list(report.failures))
        if args.include_console:
            print("\n--- Guest Console ---")
            print(report.console_output)
        print(
            "\nboot_ready=False (isolated QEMU virt FOSS systemd PID 1 verification only)"
        )
    return 0 if report.overall_passed else 2


def _cmd_stage_steamos_manager_profile(args: argparse.Namespace) -> int:
    manifest = stage_pico4_steamos_manager_profile(Path(args.out))
    if args.format == "json":
        _emit_json(manifest)
    else:
        tgt = manifest["target_steamos_manager"]
        f0 = manifest["staged_files"][0]
        print(
            f"Staged verified identity-only steamos-manager profile into: {manifest['output_dir']}"
        )
        print(
            f"  Target package:  {tgt['package_name']} {tgt['package_version']} ({tgt['package_arch']}, {tgt['package_license']})"
        )
        print(
            f"  Profile file:    {f0['relative_path']} ({f0['size_bytes']} B, sha256={f0['sha256'][:16]}...)"
        )
        print(
            f"  Identity-only:   {manifest['identity_only']} (auto_tuning={manifest['auto_tuning']}, sysfs_controls={manifest['contains_sysfs_controls']})"
        )
        print(
            "  boot_ready=False (opt-in private image staging only; never written to host)"
        )
    return 0


def _cmd_verify_steamos_manager_dtb(args: argparse.Namespace) -> int:
    profiles = None
    if args.profile:
        profiles = []
        for raw_p in args.profile:
            p = Path(raw_p)
            try:
                txt = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise SteamosManagerError(f"Cannot read profile {p}: {exc}") from exc
            parsed = validate_device_config_toml(str(p), txt)
            if not parsed["valid_schema"]:
                raise SteamosManagerError(
                    f"Invalid steamos-manager profile {p}: {'; '.join(parsed['schema_errors'])}"
                )
            profiles.append(parsed)

    report = evaluate_profiles_against_dtb(Path(args.dtb), profiles=profiles)
    if args.format == "json":
        _emit_json(report)
    else:
        print(f"steamos-manager 26.4.1-2 DTB Match Verification: {report['dtb_path']}")
        print(f"  Root compatible:    {', '.join(report['root_compatible']) or '-'}")
        print(
            f"  Matched uniquely:   {report['matched']} (ambiguous_shadowing={report['ambiguous_shadowing']})"
        )
        print(
            f"  DeviceModel tuple:  ({report['device_model'][0]}, {report['device_model'][1]})"
        )
        print("  boot_ready=False")
    return 0 if report["matched"] else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-steamframe",
        description=(
            "Offline Valve Steam Frame OS compatibility, auditing, and MIT non-active PICO 4 template "
            "staging tool (read-only on user-supplied inputs; never executes untrusted binaries)."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_ch = sub.add_parser(
        "channels",
        help="Display verified Valve Steam Frame OS channels & license boundaries.",
    )
    p_ch.add_argument("--format", choices=("text", "json"), default="text")
    p_ch.set_defaults(func=_cmd_channels)

    p_repo = sub.add_parser(
        "audit-repo",
        help="Audit a Pacman sync DB (.db/.tar.xz/.tar.gz/.tar.zst) or local DB dir.",
    )
    p_repo.add_argument(
        "path",
        help="Path to local Pacman DB archive or /var/lib/pacman/local directory.",
    )
    p_repo.add_argument(
        "--include-debug",
        action="store_true",
        help="Include *-debug packages in report.",
    )
    p_repo.add_argument("--format", choices=("text", "json"), default="text")
    p_repo.set_defaults(func=_cmd_audit_repo)

    p_img = sub.add_parser(
        "audit-image",
        help="Audit a local Steam Frame GPT recovery .img or .img.bz2 (bounded streaming).",
    )
    p_img.add_argument("path", help="Path to local .img or .img.bz2 file.")
    p_img.add_argument("--format", choices=("text", "json"), default="text")
    p_img.set_defaults(func=_cmd_audit_image)

    p_kern = sub.add_parser(
        "audit-kernel",
        help="Audit a Linux kernel .config for Steam Frame userspace prerequisites.",
    )
    p_kern.add_argument("path", help="Path to Linux kernel .config file.")
    p_kern.add_argument("--format", choices=("text", "json"), default="text")
    p_kern.set_defaults(func=_cmd_audit_kernel)

    p_elf = sub.add_parser(
        "audit-elf",
        help="Inspect a single ELF binary for PICO 4 ARMv8.2-A 4 KiB ABI compatibility.",
    )
    p_elf.add_argument("path", help="Path to local ELF binary.")
    p_elf.add_argument("--format", choices=("text", "json"), default="text")
    p_elf.set_defaults(func=_cmd_audit_elf)

    p_rfs = sub.add_parser(
        "audit-rootfs",
        help="Audit an extracted local Steam Frame / Holo Core rootfs directory.",
    )
    p_rfs.add_argument("path", help="Path to local extracted rootfs directory.")
    p_rfs.add_argument(
        "--max-elf-samples",
        type=int,
        default=64,
        help="Maximum ELF binaries to sample (default: 64).",
    )
    p_rfs.add_argument("--format", choices=("text", "json"), default="text")
    p_rfs.set_defaults(func=_cmd_audit_rootfs)

    p_stg = sub.add_parser(
        "stage-overlay",
        help="Generate MIT-licensed, zero-blob non-active PICO 4 template skeleton into a fresh directory.",
    )
    p_stg.add_argument(
        "--out",
        required=True,
        help="Fresh non-existent directory for generated template skeleton.",
    )
    p_stg.add_argument(
        "--include-unverified-templates",
        action="store_true",
        help="Opt in to non-active unverified templates (pico-phoenix.toml.template, mesavars, zram).",
    )
    p_stg.add_argument("--format", choices=("text", "json"), default="text")
    p_stg.set_defaults(func=_cmd_stage_overlay)

    p_sm = sub.add_parser(
        "systemd-manifest",
        help="Display the pinned FOSS Steam Frame systemd 257.7-2.2 manifest and provenance.",
    )
    p_sm.add_argument("--manifest", help="Optional custom manifest JSON path.")
    p_sm.add_argument("--format", choices=("text", "json"), default="text")
    p_sm.set_defaults(func=_cmd_systemd_manifest)

    p_sv = sub.add_parser(
        "verify-systemd-inputs",
        help="Verify local FOSS Steam Frame systemd packages and ARM64 virt kernel offline.",
    )
    p_sv.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding verified FOSS packages and kernel.",
    )
    p_sv.add_argument("--manifest", help="Optional custom manifest JSON path.")
    p_sv.add_argument("--kernel", help="Optional explicit ARM64 kernel Image path.")
    p_sv.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow valid ARM64 kernel not matching pinned SHA-256.",
    )
    p_sv.add_argument("--format", choices=("text", "json"), default="text")
    p_sv.set_defaults(func=_cmd_verify_systemd_inputs)

    p_sb = sub.add_parser(
        "build-systemd-initramfs",
        help="Assemble a deterministic offline cpio.gz initramfs for Steam Frame FOSS systemd PID 1.",
    )
    p_sb.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding verified FOSS packages and kernel.",
    )
    p_sb.add_argument(
        "--out", required=True, help="Fresh output path for generated .cpio.gz archive."
    )
    p_sb.add_argument("--manifest", help="Optional custom manifest JSON path.")
    p_sb.add_argument("--kernel", help="Optional explicit ARM64 kernel Image path.")
    p_sb.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow valid ARM64 kernel not matching pinned SHA-256.",
    )
    p_sb.add_argument("--format", choices=("text", "json"), default="text")
    p_sb.set_defaults(func=_cmd_build_systemd_initramfs)

    p_sr = sub.add_parser(
        "run-systemd-vm",
        help="Boot isolated headless qemu-system-aarch64 with real FOSS Steam Frame systemd PID 1 offline.",
    )
    p_sr.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding verified FOSS packages and kernel.",
    )
    p_sr.add_argument("--manifest", help="Optional custom manifest JSON path.")
    p_sr.add_argument("--kernel", help="Optional explicit ARM64 kernel Image path.")
    p_sr.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow valid ARM64 kernel not matching pinned SHA-256.",
    )
    p_sr.add_argument(
        "--qemu-bin",
        default="qemu-system-aarch64",
        help="QEMU system binary (default: qemu-system-aarch64).",
    )
    p_sr.add_argument(
        "--cpu",
        choices=ALLOWED_CPUS,
        default="cortex-a76",
        help="QEMU ARM64 CPU model (default: cortex-a76).",
    )
    p_sr.add_argument(
        "--memory-mb",
        type=int,
        default=512,
        help="Guest RAM in MiB (256..1024, default: 512).",
    )
    p_sr.add_argument(
        "--smp", type=int, default=2, help="Guest vCPU count (1..4, default: 2)."
    )
    p_sr.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Wall-clock timeout in seconds (10..300, default: 120).",
    )
    p_sr.add_argument(
        "--include-console",
        action="store_true",
        help="Include captured guest serial console output.",
    )
    p_sr.add_argument("--format", choices=("text", "json"), default="text")
    p_sr.set_defaults(func=_cmd_run_systemd_vm)

    p_smp = sub.add_parser(
        "stage-steamos-manager-profile",
        help="Opt-in private image staging for verified minimal identity-only PICO 4 steamos-manager 26.4.1-2 profile.",
    )
    p_smp.add_argument(
        "--out",
        required=True,
        help="Fresh non-existent private directory (never host system paths).",
    )
    p_smp.add_argument("--format", choices=("text", "json"), default="text")
    p_smp.set_defaults(func=_cmd_stage_steamos_manager_profile)

    p_smd = sub.add_parser(
        "verify-steamos-manager-dtb",
        help="Verify exact steamos-manager 26.4.1-2 Devicetree compatible matching against a compiled .dtb file.",
    )
    p_smd.add_argument(
        "--dtb",
        required=True,
        help="Path to compiled Flattened Device Tree (.dtb) file.",
    )
    p_smd.add_argument(
        "--profile",
        action="append",
        help="Optional DeviceConfig .toml path(s) to evaluate (defaults to verified PICO 4 identity-only profile).",
    )
    p_smd.add_argument("--format", choices=("text", "json"), default="text")
    p_smd.set_defaults(func=_cmd_verify_steamos_manager_dtb)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        RepoAuditError,
        ImageAuditError,
        KernelAuditError,
        ELFParseError,
        RootfsAuditError,
        OverlayStageError,
        SteamosManagerError,
        SystemdVmError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
