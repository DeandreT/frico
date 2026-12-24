# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline isolated ARM64 dlopen(RTLD_NOW), HmdDriverFactory, and Monado/Basalt linkage verifier.

Reuses read-only SHA-256, ELF64 AArch64, and allowlisted `.pkg.tar.zst` extraction
helpers from sibling ``vm/frico_vm/`` without modifying ``vm/`` or duplicating an
installer/package manager.

Offline at runtime: callers supply verified local package archives matching the
pinned SHA-256 manifests. Executes target ARM64 code strictly inside a private
``bwrap --unshare-all --clearenv`` namespace where ``/usr`` contains ONLY the
verified ARM64 sysroot and host ``qemu-aarch64`` + its x86_64 host libraries are
isolated under read-only ``/_emu/`` (zero host ``/usr``, ``/home``, ``/mnt``,
hardware devices, network, SteamVR, driver ``Init()``, daemon launch, or live
tracking/camera calls).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
from typing import Any

# Support direct file loaders while sharing the same package types as normal imports.
if not __package__:
    _driver_path = str(Path(__file__).resolve().parents[1])
    if _driver_path not in sys.path:
        sys.path.insert(0, _driver_path)

from frico_xr_driver._smoke_launch import (
    _resolve_qemu_host_libs,
    build_isolated_qemu_command,
    compile_probe,
)
from frico_xr_driver._smoke_manifest import (
    ALLOWED_FOSS_SPDX_TOKENS,
    DEFAULT_GLIBC_TARGET,
    DEFAULT_MANIFEST_PATH,
    DEFAULT_OPENVR_INCLUDE_DIR,
    DEFAULT_QEMU_CPU,
    DEFAULT_SERVICE_BASALT_DELTA_PATH,
    DEFAULT_SMOKE_SRC_PATH,
    DISALLOWED_LICENSE_TOKENS,
    DISALLOWED_PKG_PREFIXES,
    DRIVER_DIR,
    HEX64_RE,
    REPO_ROOT,
    SIBLING_VM_DIR,
    SPDX_SPLIT_RE,
    DriverClosureManifest,
    DriverMemberSpec,
    DriverPackageSpec,
    DriverSmokeError,
    ServiceBasaltDeltaManifest,
    _parse_member_digests,
    _parse_package_specs,
    _validate_safe_relpath,
    _validate_sha256,
    compose_service_basalt_manifest,
    compute_integration_delta,
    compute_service_basalt_delta,
    load_manifest,
    load_service_basalt_delta,
    validate_foss_package_policy,
)
from frico_xr_driver._smoke_report import (
    _render_text,
    _validate_isolation_block,
    parse_ld_list_output,
    validate_smoke_output,
    validate_vit_smoke_output,
)
from frico_xr_driver._smoke_sysroot import (
    _FORBIDDEN_WORK_DIRS,
    VmArchiveApi,
    VmManifestApi,
    _extract_elf_build_id_bytes,
    _safe_mkdir_under_root,
    _validate_fresh_output_dir,
    collect_verified_entries,
)

__all__ = [
    "ALLOWED_FOSS_SPDX_TOKENS",
    "DEFAULT_GLIBC_TARGET",
    "DEFAULT_MANIFEST_PATH",
    "DEFAULT_OPENVR_INCLUDE_DIR",
    "DEFAULT_QEMU_CPU",
    "DEFAULT_SERVICE_BASALT_DELTA_PATH",
    "DEFAULT_SMOKE_SRC_PATH",
    "DISALLOWED_LICENSE_TOKENS",
    "DISALLOWED_PKG_PREFIXES",
    "DRIVER_DIR",
    "HEX64_RE",
    "REPO_ROOT",
    "SIBLING_VM_DIR",
    "SPDX_SPLIT_RE",
    "_FORBIDDEN_WORK_DIRS",
    "DriverClosureManifest",
    "DriverMemberSpec",
    "DriverPackageSpec",
    "DriverSmokeError",
    "ServiceBasaltDeltaManifest",
    "VmArchiveApi",
    "VmManifestApi",
    "_collect_verified_entries",
    "_extract_elf_build_id_bytes",
    "_import_vm_helpers",
    "_parse_member_digests",
    "_parse_package_specs",
    "_render_text",
    "_resolve_qemu_host_libs",
    "_safe_mkdir_under_root",
    "_validate_fresh_output_dir",
    "_validate_isolation_block",
    "_validate_safe_relpath",
    "_validate_sha256",
    "_validate_work_dir",
    "build_isolated_qemu_cmd",
    "build_parser",
    "compile_smoke_probe",
    "compose_service_basalt_manifest",
    "compute_integration_delta",
    "compute_service_basalt_delta",
    "load_manifest",
    "load_service_basalt_delta",
    "main",
    "os",
    "parse_ld_list_output",
    "run_driver_smoke",
    "run_service_basalt_linkage",
    "shutil",
    "stage_verified_sysroot",
    "stat",
    "struct",
    "subprocess",
    "validate_foss_package_policy",
    "validate_smoke_output",
    "validate_vit_smoke_output",
    "verified_driver_guest_entries",
    "verify_package_inputs",
]


def _import_vm_helpers() -> tuple[VmManifestApi, VmArchiveApi]:
    """Import read-only archive extraction & ELF/SHA helpers from sibling ``vm/``."""
    try:
        from frico_vm import initramfs as vm_initramfs
        from frico_vm import manifest as vm_manifest

        return vm_manifest, vm_initramfs
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        from frico_vm import initramfs as vm_initramfs
        from frico_vm import manifest as vm_manifest

        return vm_manifest, vm_initramfs


def _validate_work_dir(work_dir: Path, protected_paths: list[Path]) -> Path:
    return _validate_fresh_output_dir(work_dir, protected_paths, label="work_dir")


def verify_package_inputs(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> dict[str, Any]:
    """Verify every required local package archive matches manifest size and SHA-256."""
    vm_manifest, _ = _import_vm_helpers()
    resolved_dir = pkg_dir.resolve()
    if not resolved_dir.is_dir():
        raise DriverSmokeError(f"Package directory does not exist: {pkg_dir}")

    verified: list[dict[str, Any]] = []
    errors: list[str] = []

    for pkg in manifest.packages:
        candidate = resolved_dir / pkg.filename
        if candidate.is_symlink() or not candidate.is_file():
            errors.append(f"Missing or non-regular package archive: {pkg.filename}")
            continue
        actual_size, actual_sha = vm_manifest.sha256_file(candidate)
        if actual_size != pkg.size:
            errors.append(
                f"Size mismatch for {pkg.filename}: expected {pkg.size} B, got {actual_size} B"
            )
            continue
        if actual_sha != pkg.sha256:
            errors.append(
                f"SHA-256 mismatch for {pkg.filename}: expected {pkg.sha256}, got {actual_sha}"
            )
            continue
        verified.append(
            {
                "name": pkg.name,
                "filename": pkg.filename,
                "path": str(candidate),
                "size": actual_size,
                "sha256": actual_sha,
            }
        )

    return {
        "manifest_name": manifest.name,
        "pkg_dir": str(resolved_dir),
        "passed": len(errors) == 0,
        "verified_count": len(verified),
        "expected_count": len(manifest.packages),
        "verified_packages": verified,
        "errors": errors,
    }


def _collect_verified_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> tuple[list[Any], dict[str, dict[str, Any]]]:
    return collect_verified_entries(
        manifest,
        pkg_dir,
        vm_helpers=_import_vm_helpers(),
        verify_package_inputs=verify_package_inputs,
    )


def verified_driver_guest_entries(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
) -> list[Any]:
    """Return verified ``vm/frico_vm/initramfs.CpioEntry`` files for the pinned driver closure.

    Designed for direct reuse by ``vm/`` so integrated ARM64 boot images can merge and
    deduplicate byte/property-identical entries without running a second extractor or
    pulling app stubs / system-account changes.
    """
    entries, _ = _collect_verified_entries(manifest, pkg_dir)
    return entries


def stage_verified_sysroot(
    manifest: DriverClosureManifest,
    pkg_dir: Path,
    sysroot_dir: Path,
) -> dict[str, Any]:
    """Verify hashes/entries in memory first, then materialize strictly into a fresh sysroot_dir."""
    resolved_sysroot = _validate_fresh_output_dir(
        sysroot_dir,
        [pkg_dir],
        label="sysroot_dir",
    )
    entries, verified_members = _collect_verified_entries(manifest, pkg_dir)

    resolved_sysroot.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_sysroot, 0o755)

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for entry in entries:
        rel_path = Path(entry.path)
        parent_dir = _safe_mkdir_under_root(resolved_sysroot, rel_path.parent)
        dest = parent_dir / rel_path.name
        if dest.exists() or dest.is_symlink():
            raise DriverSmokeError(
                f"Unexpected pre-existing path during staging: {dest}"
            )
        if stat.S_ISLNK(entry.mode):
            os.symlink(entry.data.decode("utf-8"), dest)
        elif stat.S_ISREG(entry.mode):
            file_mode = stat.S_IMODE(entry.mode)
            fd = os.open(dest, open_flags, file_mode)
            try:
                os.fchmod(fd, file_mode)
                with os.fdopen(fd, "wb", closefd=False) as fh:
                    fh.write(entry.data)
            finally:
                os.close(fd)
        else:
            raise DriverSmokeError(f"Unsupported staged entry mode for {entry.path}")

    return {
        "sysroot_dir": str(resolved_sysroot),
        "staged_entries_count": len(entries),
        "verified_elf_members_count": len(verified_members),
        "verified_members": verified_members,
    }


def compile_smoke_probe(
    output_bin: Path,
    *,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    work_dir: Path,
    arch: str = "aarch64",
    glibc_target: str = DEFAULT_GLIBC_TARGET,
) -> Path:
    """Compile ``frico_driver_smoke.cpp`` for ARM64 (via zig c++) or native host (via c++)."""
    return compile_probe(
        output_bin,
        smoke_src=smoke_src,
        openvr_include_dir=openvr_include_dir,
        work_dir=work_dir,
        arch=arch,
        glibc_target=glibc_target,
        import_vm_helpers=_import_vm_helpers,
    )


def build_isolated_qemu_cmd(
    sysroot_dir: Path,
    target_argv: list[str],
    *,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> list[str]:
    """Construct a network-free ``bwrap`` command using only the verified guest sysroot."""
    return build_isolated_qemu_command(
        sysroot_dir,
        target_argv,
        bwrap_bin=bwrap_bin,
        qemu_bin=qemu_bin,
        qemu_cpu=qemu_cpu,
        resolve_qemu_host_libs=_resolve_qemu_host_libs,
    )


def run_driver_smoke(
    pkg_dir: Path,
    work_dir: Path,
    *,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    timeout_seconds: int = 30,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify inputs, stage isolated ARM64 sysroot, compile probe, and run sandboxed smoke test."""
    if timeout_seconds < 1 or timeout_seconds > 120:
        raise DriverSmokeError(
            f"timeout_seconds must be between 1 and 120 (got {timeout_seconds})"
        )

    manifest = load_manifest(manifest_path)
    protected = [pkg_dir, manifest_path, smoke_src]
    if openvr_include_dir.exists():
        protected.append(openvr_include_dir)
    resolved_work = _validate_work_dir(work_dir, protected)

    input_report = verify_package_inputs(manifest, pkg_dir)
    if not input_report["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - "
            + "\n  - ".join(input_report["errors"])
        )

    if dry_run:
        return {
            "dry_run": True,
            "manifest_name": manifest.name,
            "driver_path": manifest.driver_target["path"],
            "pkg_dir": str(pkg_dir.resolve()),
            "work_dir": str(resolved_work),
            "verified_packages": input_report["verified_count"],
            "integration_delta": compute_integration_delta(manifest),
        }

    resolved_work.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_work, 0o700)

    sysroot_dir = resolved_work / "sysroot"
    staging_report = stage_verified_sysroot(manifest, pkg_dir, sysroot_dir)
    probe_bin = compile_smoke_probe(
        sysroot_dir / "usr/bin/frico-driver-smoke",
        smoke_src=smoke_src,
        openvr_include_dir=openvr_include_dir,
        work_dir=resolved_work,
        arch="aarch64",
    )

    sandbox_cmd = build_isolated_qemu_cmd(
        sysroot_dir,
        ["/usr/bin/frico-driver-smoke", manifest.driver_target["path"]],
    )

    try:
        proc = subprocess.run(
            sandbox_cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError(
            f"Isolated ARM64 driver smoke timed out after {timeout_seconds}s"
        ) from exc

    probe_json: dict[str, Any] | None = None
    if proc.stdout.strip():
        try:
            probe_json = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise DriverSmokeError(
                f"Probe produced non-JSON stdout (rc={proc.returncode}): {proc.stdout[:400]!r}"
            ) from exc

    if proc.returncode != 0:
        detail = probe_json.get("error") if isinstance(probe_json, dict) else None
        raise DriverSmokeError(
            f"Isolated ARM64 driver smoke failed (rc={proc.returncode}): "
            f"{detail or proc.stderr.strip() or proc.stdout.strip()}"
        )

    if not isinstance(probe_json, dict):
        raise DriverSmokeError(
            "Isolated ARM64 driver smoke exited 0 but emitted empty stdout"
        )

    post_errors = validate_smoke_output(manifest, probe_json, allow_empty_mnt=False)
    if post_errors:
        raise DriverSmokeError(
            "Smoke postcondition validation failed:\n  - " + "\n  - ".join(post_errors)
        )

    return {
        "dry_run": False,
        "passed": True,
        "manifest_name": manifest.name,
        "work_dir": str(resolved_work),
        "probe_binary": str(probe_bin),
        "probe_binary_sha256": hashlib.sha256(probe_bin.read_bytes()).hexdigest(),
        "staging": {
            "staged_entries_count": staging_report["staged_entries_count"],
            "verified_elf_members_count": staging_report["verified_elf_members_count"],
        },
        "sandbox_isolation": {
            "unshare_all": True,
            "clearenv": True,
            "host_usr_exposed": False,
            "host_home_exposed": False,
            "emulator_prefix": "/_emu",
            "timeout_seconds": timeout_seconds,
        },
        "probe": probe_json,
    }


def run_service_basalt_linkage(
    pkg_dir: Path,
    work_dir: Path,
    *,
    base_manifest_path: Path = DEFAULT_MANIFEST_PATH,
    delta_manifest_path: Path = DEFAULT_SERVICE_BASALT_DELTA_PATH,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    timeout_seconds: int = 30,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Verify isolated ARM64 ld.so linkage for monado-service and libbasalt + Basalt RTLD_NOW VIT API."""
    if timeout_seconds < 1 or timeout_seconds > 120:
        raise DriverSmokeError(
            f"timeout_seconds must be between 1 and 120 (got {timeout_seconds})"
        )

    base_manifest = load_manifest(base_manifest_path)
    delta = load_service_basalt_delta(delta_manifest_path)
    combined = compose_service_basalt_manifest(base_manifest, delta)

    protected = [pkg_dir, base_manifest_path, delta_manifest_path, smoke_src]
    if openvr_include_dir.exists():
        protected.append(openvr_include_dir)
    resolved_work = _validate_work_dir(work_dir, protected)

    input_report = verify_package_inputs(combined, pkg_dir)
    if not input_report["passed"]:
        raise DriverSmokeError(
            "Input package verification failed:\n  - "
            + "\n  - ".join(input_report["errors"])
        )

    delta_summary = compute_service_basalt_delta(base_manifest, delta)
    if dry_run:
        return {
            "dry_run": True,
            "manifest_name": combined.name,
            "pkg_dir": str(pkg_dir.resolve()),
            "work_dir": str(resolved_work),
            "verified_packages": input_report["verified_count"],
            "service_basalt_delta": delta_summary,
        }

    resolved_work.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_work, 0o700)

    sysroot_dir = resolved_work / "sysroot"
    staging_report = stage_verified_sysroot(combined, pkg_dir, sysroot_dir)
    probe_bin = compile_smoke_probe(
        sysroot_dir / "usr/bin/frico-driver-smoke",
        smoke_src=smoke_src,
        openvr_include_dir=openvr_include_dir,
        work_dir=resolved_work,
        arch="aarch64",
    )

    ld_reports: dict[str, Any] = {}
    for key in ("monado_service", "basalt"):
        facts = delta.expected_linkage_facts[key]
        target_path = facts["path"]
        cmd = build_isolated_qemu_cmd(
            sysroot_dir,
            [
                "-E",
                "LD_WARN=yes",
                "-E",
                "LD_BIND_NOW=yes",
                "/usr/lib/ld-linux-aarch64.so.1",
                "--list",
                target_path,
            ],
        )
        try:
            proc = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise DriverSmokeError(f"ld.so --list timed out for {target_path}") from exc

        parsed = parse_ld_list_output(proc.stdout, proc.stderr)
        if (
            proc.returncode != 0
            or parsed["not_found"]
            or parsed["undefined_symbols"]
            or parsed["non_sysroot_paths"]
        ):
            raise DriverSmokeError(
                f"Isolated ARM64 linkage check failed for {target_path} (rc={proc.returncode}): "
                f"not_found={parsed['not_found']}, undefined={parsed['undefined_symbols']}, "
                f"non_sysroot={parsed['non_sysroot_paths']}, stderr={proc.stderr.strip()!r}"
            )
        missing_req = [
            so
            for so in facts.get("required_resolved_sonames", [])
            if so not in parsed["resolved"]
        ]
        if missing_req:
            raise DriverSmokeError(
                f"Required SONAMEs absent from ld.so --list for {target_path}: {missing_req}"
            )
        ld_reports[key] = {
            "path": target_path,
            "returncode": proc.returncode,
            "resolved_count": parsed["resolved_count"],
            "not_found": parsed["not_found"],
            "undefined_symbols": parsed["undefined_symbols"],
            "resolved_sample": {
                k: parsed["resolved"][k]
                for k in facts.get("required_resolved_sonames", [])
            },
        }

    # Safe RTLD_NOW + vit_api_get_version check on libbasalt.so.2.0.1 (no tracking/camera APIs)
    basalt_path = delta.expected_linkage_facts["basalt"]["path"]
    vit_cmd = build_isolated_qemu_cmd(
        sysroot_dir,
        ["/usr/bin/frico-driver-smoke", "--vit", basalt_path],
    )
    try:
        vit_proc = subprocess.run(
            vit_cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError("Basalt RTLD_NOW VIT probe timed out") from exc

    if not vit_proc.stdout.strip():
        raise DriverSmokeError(
            f"Basalt VIT probe produced empty stdout (rc={vit_proc.returncode}): {vit_proc.stderr.strip()}"
        )
    try:
        vit_json = json.loads(vit_proc.stdout)
    except json.JSONDecodeError as exc:
        raise DriverSmokeError(
            f"Basalt VIT probe produced invalid JSON: {vit_proc.stdout[:300]!r}"
        ) from exc

    if vit_proc.returncode != 0:
        raise DriverSmokeError(
            f"Basalt RTLD_NOW VIT probe failed (rc={vit_proc.returncode}): "
            f"{vit_json.get('error') or vit_proc.stderr.strip()}"
        )

    vit_errors = validate_vit_smoke_output(delta, vit_json, allow_empty_mnt=False)
    if vit_errors:
        raise DriverSmokeError(
            "Basalt VIT postcondition validation failed:\n  - "
            + "\n  - ".join(vit_errors)
        )

    return {
        "dry_run": False,
        "passed": True,
        "manifest_name": combined.name,
        "work_dir": str(resolved_work),
        "probe_binary": str(probe_bin),
        "staging": {
            "staged_entries_count": staging_report["staged_entries_count"],
            "verified_elf_members_count": staging_report["verified_elf_members_count"],
        },
        "service_launched": False,
        "tracking_api_called": False,
        "ld_list": ld_reports,
        "basalt_vit_probe": vit_json,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-xr-driver",
        description=(
            "Offline isolated ARM64 dlopen(RTLD_NOW) + HmdDriverFactory verifier for "
            "overpressure/packages PICO 4 driver_monado.so and Monado/Basalt linkage."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify-inputs",
        help="Verify local package archives against pinned SHA-256 manifest.",
    )
    p_verify.add_argument(
        "--pkg-dir",
        type=Path,
        required=True,
        help="Directory holding downloaded .pkg.tar.zst files",
    )
    p_verify.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_verify.add_argument("--format", choices=("text", "json"), default="text")

    p_delta = sub.add_parser(
        "integration-delta",
        help="Show minimal additional packages and extra members for the 31-package driver closure.",
    )
    p_delta.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_delta.add_argument("--format", choices=("text", "json"), default="text")

    p_run = sub.add_parser(
        "run",
        help="Stage verified 31-package ARM64 sysroot, compile smoke probe, and run isolated driver_monado.so test.",
    )
    p_run.add_argument(
        "--pkg-dir",
        type=Path,
        required=True,
        help="Directory holding verified .pkg.tar.zst archives",
    )
    p_run.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_run.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_run.add_argument(
        "--openvr-include-dir", type=Path, default=DEFAULT_OPENVR_INCLUDE_DIR
    )
    p_run.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Sandbox execution timeout in seconds (1-120)",
    )
    p_run.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify inputs & plan without staging/executing",
    )
    p_run.add_argument("--format", choices=("text", "json"), default="text")

    p_sb_delta = sub.add_parser(
        "service-basalt-delta",
        help="Show minimal additional packages and base members for monado-service + pico4-basalt over the 31-package driver closure.",
    )
    p_sb_delta.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_sb_delta.add_argument(
        "--delta-manifest", type=Path, default=DEFAULT_SERVICE_BASALT_DELTA_PATH
    )
    p_sb_delta.add_argument("--format", choices=("text", "json"), default="text")

    p_sb_check = sub.add_parser(
        "check-service-basalt",
        help="Verify isolated ARM64 ld.so --list linkage for monado-service + libbasalt and safe Basalt RTLD_NOW VIT API version.",
    )
    p_sb_check.add_argument(
        "--pkg-dir",
        type=Path,
        required=True,
        help="Directory holding all 39 verified .pkg.tar.zst archives",
    )
    p_sb_check.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_sb_check.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH)
    p_sb_check.add_argument(
        "--delta-manifest", type=Path, default=DEFAULT_SERVICE_BASALT_DELTA_PATH
    )
    p_sb_check.add_argument(
        "--openvr-include-dir", type=Path, default=DEFAULT_OPENVR_INCLUDE_DIR
    )
    p_sb_check.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Sandbox execution timeout in seconds (1-120)",
    )
    p_sb_check.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify all 39 inputs & plan without executing",
    )
    p_sb_check.add_argument("--format", choices=("text", "json"), default="text")

    p_sf_contract = sub.add_parser(
        "stereo-frame-contract",
        help="Show isolated ARM64 XR_KHR_vulkan_enable2 stereo frame verification contract and reused closure.",
    )
    p_sf_contract.add_argument("--format", choices=("text", "json"), default="text")

    p_sf_check = sub.add_parser(
        "check-stereo-frame",
        help="Run isolated ARM64 monado-service + Lavapipe XR_KHR_vulkan_enable2 stereo render, readback & submission checks.",
    )
    p_sf_check.add_argument(
        "--pkg-dir",
        type=Path,
        required=True,
        help="Directory holding all 51 verified .pkg.tar.zst archives",
    )
    p_sf_check.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Fresh private empty disposable work directory outside inputs (no symlinks)",
    )
    p_sf_check.add_argument(
        "--frames",
        type=int,
        default=2,
        help="Number of rendered stereo frames to submit (1-10)",
    )
    p_sf_check.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Per-case client timeout in seconds (5-300)",
    )
    p_sf_check.add_argument(
        "--socket-timeout",
        type=int,
        default=20,
        help="Service socket wait timeout in seconds (5-120)",
    )
    p_sf_check.add_argument(
        "--qemu-cpu",
        default="cortex-a76",
        help="QEMU ARM64 CPU model (default: cortex-a76)",
    )
    p_sf_check.add_argument(
        "--openxr-include-dir", type=Path, default=Path("/usr/include/openxr")
    )
    p_sf_check.add_argument(
        "--vulkan-include-dir", type=Path, default=Path("/usr/include/vulkan")
    )
    p_sf_check.add_argument(
        "--skip-headless-control",
        action="store_true",
        help="Skip preserved XR_MND_headless control case",
    )
    p_sf_check.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify all 51 inputs & plan without executing",
    )
    p_sf_check.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "verify-inputs":
            manifest = load_manifest(args.manifest)
            payload = verify_package_inputs(manifest, args.pkg_dir)
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0 if payload["passed"] else 1

        if args.command == "integration-delta":
            manifest = load_manifest(args.manifest)
            payload = compute_integration_delta(manifest)
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "run":
            payload = run_driver_smoke(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                manifest_path=args.manifest,
                openvr_include_dir=args.openvr_include_dir,
                timeout_seconds=args.timeout,
                dry_run=args.dry_run,
            )
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "service-basalt-delta":
            base_m = load_manifest(args.manifest)
            delta_m = load_service_basalt_delta(args.delta_manifest)
            payload = compute_service_basalt_delta(base_m, delta_m)
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "check-service-basalt":
            payload = run_service_basalt_linkage(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                base_manifest_path=args.manifest,
                delta_manifest_path=args.delta_manifest,
                openvr_include_dir=args.openvr_include_dir,
                timeout_seconds=args.timeout,
                dry_run=args.dry_run,
            )
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "stereo-frame-contract":
            from frico_xr_driver.stereo_frame import stereo_frame_contract

            payload = stereo_frame_contract()
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0

        if args.command == "check-stereo-frame":
            from frico_xr_driver.stereo_frame import run_stereo_frame_diagnostic

            payload = run_stereo_frame_diagnostic(
                pkg_dir=args.pkg_dir,
                work_dir=args.work_dir,
                frames=args.frames,
                timeout_seconds=args.timeout,
                socket_timeout_s=args.socket_timeout,
                qemu_cpu=args.qemu_cpu,
                openxr_include_dir=args.openxr_include_dir,
                vulkan_include_dir=args.vulkan_include_dir,
                include_headless_control=not args.skip_headless_control,
                dry_run=args.dry_run,
            )
            print(
                json.dumps(payload, indent=2)
                if args.format == "json"
                else _render_text(args.command, payload)
            )
            return 0 if payload.get("dry_run") or payload.get("passed") else 1

    except (DriverSmokeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1
