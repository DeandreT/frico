#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compact root developer entry points for Frico.

Default build/test/run commands are strictly offline and never write inside
component trees (`board/`, `steamframe/`, `system/`, `vm/`, `xr/`).

Network access occurs ONLY when the user explicitly runs `fetch-inputs` to
stage the fixed shipped manifests' pinned public FOSS inputs into a new private
directory outside the repository.
"""

from __future__ import annotations

import argparse
from importlib.util import find_spec
import json
from pathlib import Path
import shlex
import sys

# Support standalone execution and file-based imports from other components.
# Restrict the import search to the directory containing this entry point.
_tools_dir = Path(__file__).resolve().parent
_parts_dir = _tools_dir / "_frico_dev_parts"
sys.path.insert(0, str(_tools_dir))
try:
    _spec = find_spec("_frico_dev_parts")
    _expected_init = _parts_dir / "__init__.py"
    if (
        _spec is None
        or _spec.origin != str(_expected_init)
        or _parts_dir.is_symlink()
        or _expected_init.is_symlink()
    ):
        raise ImportError("Expected the checkout's local developer tooling package.")
    from _frico_dev_parts import clean_base as _clean_base
    from _frico_dev_parts import fetch as _fetch
    from _frico_dev_parts import native as _native
    from _frico_dev_parts import plan as _plan
    from _frico_dev_parts import policy as _policy
    from _frico_dev_parts import suites as _suites
    from _frico_dev_parts import vm as _vm
finally:
    sys.path.pop(0)

# Keep the existing file-based callers and CLI patch points on this entry point.
ALLOWED_FOSS_LICENSES = _policy.ALLOWED_FOSS_LICENSES
ALLOWED_INITIAL_HOSTS = _policy.ALLOWED_INITIAL_HOSTS
ALLOWED_PACKAGE_ARCHES = _policy.ALLOWED_PACKAGE_ARCHES
ALLOWED_REDIRECT_HOSTS = _policy.ALLOWED_REDIRECT_HOSTS
AUDIO_ABI_PINS_REL = _policy.AUDIO_ABI_PINS_REL
AUDIO_MISMATCH_SUBDIR = _policy.AUDIO_MISMATCH_SUBDIR
CHUNK_SIZE = _policy.CHUNK_SIZE
CLEAN_BASE_PROFILES = _policy.CLEAN_BASE_PROFILES
DevToolError = _policy.DevToolError
GAMESCOPE_DELTA_REL = _policy.GAMESCOPE_DELTA_REL
LAVAPIPE_MANIFEST_REL = _policy.LAVAPIPE_MANIFEST_REL
MAX_CHECKSUM_FILE_BYTES = _policy.MAX_CHECKSUM_FILE_BYTES
MAX_OPENXR_HEADERS_BYTES = _policy.MAX_OPENXR_HEADERS_BYTES
MAX_REDIRECTS = _policy.MAX_REDIRECTS
MAX_SINGLE_FILE_BYTES = _policy.MAX_SINGLE_FILE_BYTES
MAX_TOTAL_FETCH_BYTES = _policy.MAX_TOTAL_FETCH_BYTES
NATIVE_PINS_REL = _policy.NATIVE_PINS_REL
NETWORK_PINS_REL = _policy.NETWORK_PINS_REL
OPTIONAL_INCLUDES = _policy.OPTIONAL_INCLUDES
PICO4_RUNTIME_DELTA_REL = _policy.PICO4_RUNTIME_DELTA_REL
PYTHON_TEST_SUITES = _suites.PYTHON_TEST_SUITES
PinnedInput = _policy.PinnedInput
PythonTestSuite = _suites.PythonTestSuite
REPO_ROOT = _policy.REPO_ROOT
STEAMFRAME_SYSTEMD_MANIFEST_REL = _policy.STEAMFRAME_SYSTEMD_MANIFEST_REL
SYSTEM_BASE_CLI_REL = _policy.SYSTEM_BASE_CLI_REL
SYSTEM_BASE_MAIN_REL = _policy.SYSTEM_BASE_MAIN_REL
SYSTEM_GAMESCOPE_CLI_REL = _policy.SYSTEM_GAMESCOPE_CLI_REL
SYSTEM_GAMESCOPE_MAIN_REL = _policy.SYSTEM_GAMESCOPE_MAIN_REL
SYSTEM_SUBSET_RECIPE_REL = _policy.SYSTEM_SUBSET_RECIPE_REL
TARGET_CATALOG_REL = _policy.TARGET_CATALOG_REL
TURNIP_MANIFEST_REL = _policy.TURNIP_MANIFEST_REL
VM_MANIFEST_REL = _policy.VM_MANIFEST_REL
XR_DRIVER_MANIFEST_REL = _policy.XR_DRIVER_MANIFEST_REL
XR_DRIVER_SMOKE_REL = _policy.XR_DRIVER_SMOKE_REL
XR_MONADO_BASALT_DELTA_REL = _policy.XR_MONADO_BASALT_DELTA_REL
XR_MONADO_DIAG_REL = _policy.XR_MONADO_DIAG_REL
XR_SERVICE_DIAG_REL = _policy.XR_SERVICE_DIAG_REL
_FORBIDDEN_LICENSE_TOKENS = _policy._FORBIDDEN_LICENSE_TOKENS
_FORBIDDEN_NAME_TOKENS = _policy._FORBIDDEN_NAME_TOKENS
_LIVE_TEST_ENV_VARS_TO_STRIP = _suites._LIVE_TEST_ENV_VARS_TO_STRIP
_build_safe_opener = _fetch._build_safe_opener
_create_new_private_dest = _fetch._create_new_private_dest
_download_verified_item = _fetch._download_verified_item
_extract_openxr_headers_from_pkg = _vm._extract_openxr_headers_from_pkg
_load_fixed_json = _policy._load_fixed_json
_validate_basename = _policy._validate_basename
_validate_sha256 = _policy._validate_sha256
_validate_url = _policy._validate_url
load_staging_plan = _plan.load_staging_plan
run_clean_base_build = _clean_base.run_clean_base_build
run_clean_base_plan = _clean_base.run_clean_base_plan
run_clean_base_verify = _clean_base.run_clean_base_verify
run_native_boot = _native.run_native_boot
run_native_build = _native.run_native_build
run_native_verify = _native.run_native_verify
run_python_suites = _suites.run_python_suites
run_vm_boot = _vm.run_vm_boot
stage_inputs = _fetch.stage_inputs


def _cmd_test(args: argparse.Namespace) -> int:
    return run_python_suites(
        selected=args.suite or None,
        verbose=args.verbose,
        list_only=args.list,
    )


def _cmd_fetch_inputs(args: argparse.Namespace) -> int:
    progress_cb = (
        None
        if args.format == "json"
        else (lambda msg: print(msg, file=sys.stderr, flush=True))
    )
    result = stage_inputs(
        dest=Path(args.dest),
        kernel_profile=args.kernel_profile,
        include_xr=not args.no_xr,
        include_system_subset=args.include_system_subset,
        include_steamframe=args.steamframe,
        include_native=args.native,
        include_network_delta=args.network_delta,
        include_pico4_runtime_delta=args.pico4_runtime_delta,
        includes=args.include or None,
        timeout=args.timeout,
        dry_run=args.dry_run,
        progress_cb=progress_cb,
    )
    if args.format == "json":
        print(json.dumps(result, indent=2))
        return 0

    if result["mode"] == "dry-run":
        print(
            f"Dry-run staging plan ({result['file_count']} pinned public FOSS files):"
        )
        print(
            f"  Destination : {result['dest']} (must be a new private dir outside repo)"
        )
        for item in result["files"]:
            sz = (
                f"{item['expected_size']} B"
                if item["expected_size"]
                else f"<= {item['max_bytes']} B"
            )
            rel = item.get("relative_path", item["filename"])
            print(f"  - [{item['role']}] {rel} ({sz}, {', '.join(item['licenses'])})")
            print(f"      URL     : {item['url']}")
            print(f"      SHA-256 : {item['sha256']}")
        print("No network requests were made and no files were written.")
        return 0

    print(
        f"Staged {result['file_count']} verified public FOSS inputs ({result['total_bytes']} bytes) "
        f"into private directory: {result['dest']}"
    )
    print("No upstream files were executed, installed, or activated.")
    print("Next offline command(s):")
    if result.get("include_network_delta"):
        print(
            f"  python3 system/network/check_network.py verify-staged "
            f"--pkg-dir {result['dest']} --pkg-dir /path/to/existing-shared-inputs"
        )
        return 0
    if result.get("include_pico4_runtime_delta"):
        print(
            f"  python3 tools/frico_dev.py clean-base-plan --profile pico4-runtime "
            f"--inputs-dir /path/to/existing-shared-inputs --inputs-dir {result['dest']}"
        )
        return 0
    if (not result.get("include_native")) or result.get("include_steamframe"):
        sf_flag = " --steamframe" if result.get("include_steamframe") else ""
        print(
            f"  python3 tools/frico_dev.py vm-boot --inputs-dir {result['dest']} "
            f"--kernel-profile {result['kernel_profile']}{sf_flag}"
        )
    if result.get("include_native"):
        print(
            f"  python3 tools/frico_dev.py native-build --inputs-dir {result['dest']} "
            "--output /path/to/new-private-native-bundle"
        )
    if result.get("include_steamframe") or result.get("include_native"):
        print(
            f"  PYTHONPATH=target/src python3 -m frico_target plan "
            f"--pkg-dir {result['dest']} --sha256sums {result['dest']}/SHA256SUMS"
        )
    staged_includes = set(result.get("includes") or [])
    if (
        "xr-driver" in staged_includes
        or "xr-runtime" in staged_includes
        or "xr-service" in staged_includes
    ):
        print(
            f"  PYTHONPATH=xr/driver python3 -m frico_xr_driver verify-inputs --pkg-dir {result['dest']}"
        )
    if "xr-runtime" in staged_includes or "xr-service" in staged_includes:
        print(
            f"  PYTHONPATH=xr/driver python3 -m frico_xr_driver check-service-basalt "
            f"--pkg-dir {result['dest']} --work-dir /path/to/private-scratch"
        )
    if "xr-service" in staged_includes:
        print(
            f"  python3 xr/tools/real_monado_service_diag.py verify-inputs --inputs-dir {result['dest']} "
            "# emulation-only CPU Lavapipe; never stage in a native root"
        )
    if "turnip" in staged_includes:
        print(
            f"  make -C graphics test-arm64-guest GUEST_INPUTS_DIR={result['dest']} GUEST_PROFILE=turnip"
        )
    if "audio" in staged_includes:
        mm_hint = (
            f" --mismatch-pkg-dir {result['dest']}/{AUDIO_MISMATCH_SUBDIR}"
            if "audio-mismatch-fixtures" in staged_includes
            else ""
        )
        print(
            f"  python3 system/audio/check_audio_stack.py verify-sandbox "
            f"--pkg-dir {result['dest']}{mm_hint} --work-dir /path/to/private-scratch"
        )
    if "network" in staged_includes:
        print(
            f"  python3 system/network/check_network.py verify-staged --pkg-dir {result['dest']}"
        )
    if "pico4-runtime" in staged_includes or "gamescope" in staged_includes:
        print(
            f"  python3 tools/frico_dev.py clean-base-plan --inputs-dir {result['dest']} --profile pico4-runtime"
        )
    if "gamescope" in staged_includes:
        print(
            f"  PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope build "
            f"--inputs-dir {result['dest']} --base-dir /path/to/clean-base/base "
            "--output /path/to/new-private-gamescope-layer"
        )
    return 0


def _cmd_vm_boot(args: argparse.Namespace) -> int:
    return run_vm_boot(
        inputs_dir=Path(args.inputs_dir),
        kernel_profile=args.kernel_profile,
        steamframe=args.steamframe,
        enable_xr=not args.no_xr,
        verify_only=args.verify_only,
        output_format=args.format,
        workdir=Path(args.workdir) if args.workdir else None,
        openxr_include_dir=args.openxr_include_dir,
        zig_bin=args.zig_bin,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout=args.timeout,
        probe_mode=args.probe_mode,
        include_console=args.include_console,
        kernel_override=args.kernel,
        allow_unpinned_kernel=args.allow_unpinned_kernel,
        xr_driver_probe_bin=args.xr_driver_probe_bin,
    )


def _cmd_clean_base_plan(args: argparse.Namespace) -> int:
    return run_clean_base_plan(
        inputs_dir=[Path(p) for p in args.inputs_dir],
        profile=args.profile,
        output_format=args.format,
    )


def _cmd_clean_base_build(args: argparse.Namespace) -> int:
    return run_clean_base_build(
        inputs_dir=[Path(p) for p in args.inputs_dir],
        output_dir=Path(args.output),
        profile=args.profile,
        output_format=args.format,
    )


def _cmd_clean_base_verify(args: argparse.Namespace) -> int:
    return run_clean_base_verify(
        output_dir=Path(args.output_dir),
        output_format=args.format,
    )


def _cmd_native_build(args: argparse.Namespace) -> int:
    return run_native_build(
        inputs_dir=Path(args.inputs_dir),
        output_dir=Path(args.output),
        work_dir=Path(args.work_dir) if args.work_dir else None,
        base_dir=Path(args.base_dir) if args.base_dir else None,
        include_manager_profile=args.include_manager_profile,
        include_standalone_session=args.include_standalone_session,
        include_wifi=args.include_wifi,
        include_audio=args.include_audio,
        assemble_rootfs=args.assemble_rootfs,
        pico_only_driver=args.pico_only_driver,
        output_format=args.format,
    )


def _cmd_native_verify(args: argparse.Namespace) -> int:
    return run_native_verify(
        bundle_dir=Path(args.bundle_dir),
        output_format=args.format,
    )


def _cmd_native_boot(args: argparse.Namespace) -> int:
    return run_native_boot(
        bundle_dir=Path(args.bundle_dir),
        inputs_dir=Path(args.inputs_dir),
        ext4_image=Path(args.ext4_image) if args.ext4_image else None,
        ext4_manifest=Path(args.ext4_manifest) if args.ext4_manifest else None,
        xr_probe_bin=args.xr_probe_bin,
        xr_driver_probe_bin=args.xr_driver_probe_bin,
        ephemeral_overlay=args.ephemeral_overlay,
        verify_only=args.verify_only,
        workdir=Path(args.workdir) if args.workdir else None,
        qemu_bin=args.qemu_bin,
        cpu=args.cpu,
        memory_mb=args.memory_mb,
        smp=args.smp,
        timeout=args.timeout,
        probe_mode=args.probe_mode,
        nonce=args.nonce,
        include_console=args.include_console,
        output_format=args.format,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico_dev.py",
        description=(
            "Compact Frico root developer entry points. Offline by default; "
            "only `fetch-inputs` explicitly downloads pinned public FOSS inputs."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_test = sub.add_parser(
        "test",
        help="Run isolated offline Python unittest suites with no live input requirements",
    )
    p_test.add_argument(
        "--suite",
        action="append",
        choices=[s.name for s in PYTHON_TEST_SUITES],
        help="Run only selected offline Python suite(s) (repeatable; opt-in suites require selection)",
    )
    p_test.add_argument(
        "-v", "--verbose", action="store_true", help="Verbose unittest output"
    )
    p_test.add_argument(
        "--list", action="store_true", help="List isolated suites without running"
    )
    p_test.set_defaults(func=_cmd_test)

    p_fetch = sub.add_parser(
        "fetch-inputs",
        help="Explicit opt-in: download pinned public FOSS inputs into a new private dir outside the repo",
    )
    p_fetch.add_argument(
        "--dest",
        required=True,
        help="New private destination directory strictly outside the repository (refuses existing paths)",
    )
    p_fetch.add_argument(
        "--kernel-profile",
        choices=("phoenix-7.2-15", "default"),
        default="phoenix-7.2-15",
        help="Shipped kernel profile to stage (default: phoenix-7.2-15)",
    )
    p_fetch.add_argument(
        "--no-xr",
        action="store_true",
        help="Skip the 3 optional Holo Core OpenXR packages",
    )
    p_fetch.add_argument(
        "--native",
        action="store_true",
        help=(
            "Stage native PICO 4 release inputs only (4 phoenix/7.2-15 kernel/DTB/config/version files "
            "using phoenix-7.2-15-Image.gz alias, 12 target/ packages, and SHA256SUMS; omits QEMU/Holo "
            "test deps unless combined with --steamframe)"
        ),
    )
    p_fetch.add_argument(
        "--network-delta",
        action="store_true",
        help=(
            "Stage ONLY the 20 network delta files from system/network/network_pins.json "
            "(19 network packages + packages.lock) into a separate dir for pairing with an existing "
            "shared inputs directory without duplicate downloads"
        ),
    )
    p_fetch.add_argument(
        "--pico4-runtime-delta",
        action="store_true",
        help=(
            "Stage ONLY the 25 pico4-runtime delta packages from frico_system_base profile-inputs "
            "(zero Lavapipe/emulation packages) into a separate dir for pairing with existing shared "
            "and network directories without duplicate downloads"
        ),
    )
    p_fetch.add_argument(
        "--steamframe",
        action="store_true",
        help=(
            "Stage the integrated virtual-boot FOSS set into one flat private dir: "
            "phoenix-7.2-15 kernel, vm/ base+XR+ext4 packages, 19 Steam Frame systemd "
            "packages (omitting Debian kernel), target/ 12 curated PICO 4 packages + SHA256SUMS, "
            "and xr/ vulkan-icd-loader dependency"
        ),
    )
    p_fetch.add_argument(
        "--include",
        action="append",
        choices=OPTIONAL_INCLUDES,
        help=(
            "Optional additive component(s) on --steamframe (repeatable): "
            "'xr-driver' (26 extra driver_monado.so closure pkgs), "
            "'xr-runtime' (xr-driver + 6 incremental monado-service/pico4-basalt linkage pkgs), "
            "'xr-service' (implies xr-runtime; adds emulation-only CPU Lavapipe/LLVM closure for "
            "isolated monado-service diagnostic—Lavapipe is for emulation only), "
            "'turnip' (Steam Frame Mesa Turnip ICD + Khronos loader closure, works alone or combined), "
            "'audio' (6 matching PipeWire 1:1.6.8/WirePlumber/ALSA pkgs), "
            "'audio-mismatch-fixtures' (requires --include audio; segregates 2 incompatible 1:1.4.9-1 "
            "diagnostic fixtures under diagnostic-fixtures/audio-mismatch-1.4.9/), "
            "'network' (19 QCA6390/NetworkManager/iwd/BlueZ delta pkgs + packages.lock + 6 reused "
            "sibling pins deduplicated cleanly with --native / xr-*), "
            "'pico4-runtime' (all 110 clean-base pico4-runtime FOSS packages via frico_system_base "
            "profile-inputs; combines cleanly with --steamframe --native and excludes emulation-only Lavapipe), "
            "'gamescope' (implies pico4-runtime; adds 48 optional ARM64 Gamescope/Xwayland/SDL3/EGL-Zink delta pkgs "
            "via frico_system_gamescope layer-inputs while reusing 5 base pins and excluding Lavapipe/SteamVR)"
        ),
    )
    p_fetch.add_argument(
        "--include-system-subset",
        action="store_true",
        help="Also stage the small pinned FOSS packages for system/recipes/pico4-foss-subset.recipe.json",
    )
    p_fetch.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-request network timeout in seconds (1..300, default: 60)",
    )
    p_fetch.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate destination and print exact pinned URLs/digests without network access",
    )
    p_fetch.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_fetch.set_defaults(func=_cmd_fetch_inputs)

    p_vm = sub.add_parser(
        "vm-boot",
        help="Offline: compile xr/ probe+mock in temp scratch and verify/boot QEMU ARM64 system VM",
    )
    p_vm.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding already-supplied pinned FOSS kernel and Holo Core packages",
    )
    p_vm.add_argument(
        "--kernel-profile",
        choices=("phoenix-7.2-15", "default"),
        default="phoenix-7.2-15",
        help="Manifest kernel profile (default: phoenix-7.2-15)",
    )
    p_vm.add_argument(
        "--steamframe",
        action="store_true",
        help=(
            "Joint verified ext4 mode (--root-mode ext4 --steamframe): boot pinned phoenix-7.2-15 "
            "with Steam Frame systemd 257.7-2.2 PID 1, curated 12-package target/ overlay, and "
            "default OpenXR checks (simulation + no-runtime + real libopenxr_monado.so client ABI)"
        ),
    )
    p_vm.add_argument(
        "--no-xr", action="store_true", help="Omit OpenXR probe/loader checks"
    )
    p_vm.add_argument(
        "--xr-driver-probe-bin",
        help=(
            "Opt-in (requires --steamframe with XR enabled): path to compiled ARM64 "
            "frico-driver-smoke binary (OpenVR driver_monado.so + Basalt VIT + monado-service linkage)"
        ),
    )
    p_vm.add_argument(
        "--verify-only",
        action="store_true",
        help="Build xr/ in scratch (when XR enabled) and verify inputs without launching QEMU",
    )
    p_vm.add_argument(
        "--workdir", help="Optional parent directory outside the repo for temp scratch"
    )
    p_vm.add_argument(
        "--openxr-include-dir", help="Explicit directory containing openxr.h"
    )
    p_vm.add_argument("--zig-bin", help="Explicit zig compiler executable path")
    p_vm.add_argument("--qemu-bin", help="Explicit qemu-system-aarch64 executable path")
    p_vm.add_argument("--cpu", help="QEMU ARM64 CPU model (forwarded to frico_vm)")
    p_vm.add_argument("--memory-mb", type=int, help="Guest RAM in MiB (128..1024)")
    p_vm.add_argument("--smp", type=int, help="Guest vCPU count (1..4)")
    p_vm.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="QEMU timeout in seconds (1..120; defaults to 60 with --steamframe, 30 otherwise)",
    )
    p_vm.add_argument(
        "--probe-mode", default="normal", help="Guest probe mode (normal|force-fail)"
    )
    p_vm.add_argument(
        "--include-console",
        action="store_true",
        help="Include raw guest serial console",
    )
    p_vm.add_argument(
        "--kernel", help="Explicit local ARM64 kernel Image/Image.gz path"
    )
    p_vm.add_argument(
        "--allow-unpinned-kernel",
        action="store_true",
        help="Allow an unpinned local ARM64 kernel Image (still validates ARM64 header)",
    )
    p_vm.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_vm.set_defaults(func=_cmd_vm_boot)

    p_nb = sub.add_parser(
        "native-build",
        help="Offline: build a fresh private non-flashable native board bundle via frico_native",
    )
    p_nb.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding staged native kernel + target inputs",
    )
    p_nb.add_argument(
        "--output",
        required=True,
        help="New private output directory strictly outside the repo",
    )
    p_nb.add_argument(
        "--work-dir",
        "--workdir",
        dest="work_dir",
        help="Optional private scratch parent outside the repo",
    )
    p_nb.add_argument(
        "--base-dir", help="Optional offline prepared ARM64 base directory (read-only)"
    )
    p_nb.add_argument(
        "--include-manager-profile",
        action="store_true",
        help="Opt-in: stage identity-only steamos-manager PICO 4 profile in separate overlay",
    )
    p_nb.add_argument(
        "--include-standalone-session",
        action="store_true",
        help=(
            "Opt-in (disabled by default; no service activation): stage guarded standalone "
            "Monado+Basalt user unit after verifying kernel/DTB power and pico4-power prerequisites "
            "(offline bundle only; not hardware-ready)"
        ),
    )
    p_nb.add_argument(
        "--include-wifi",
        action="store_true",
        help=(
            "Opt-in (no service activation or stock replacement): stage separate MIT NetworkManager "
            "iwd drop-in after verifying QCA6390 kernel/DTB, pico4-base, and optional --base-dir "
            "clean-base NetworkManager+iwd prerequisites"
        ),
    )
    p_nb.add_argument(
        "--include-audio",
        action="store_true",
        help=(
            "Opt-in (requires --base-dir; no activation or stock replacement): stage separate "
            "SPA_PLUGIN_DIR ALSA override after verifying clean-base PipeWire 1:1.6.8 runtime prerequisites"
        ),
    )
    p_nb.add_argument(
        "--pico-only-driver",
        type=Path,
        help="Select the pinned PICO-only OpenVR driver in combined ext4 only",
    )
    p_nb.add_argument(
        "--assemble-rootfs",
        action="store_true",
        help="Opt-in (requires --base-dir): assemble combined private ext4 via frico_system",
    )
    p_nb.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_nb.set_defaults(func=_cmd_native_build)

    p_nv = sub.add_parser(
        "native-verify",
        help="Offline: strictly read-only verification of an existing native board bundle via frico_native",
    )
    p_nv.add_argument("bundle_dir", help="Existing frico_native bundle directory")
    p_nv.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_nv.set_defaults(func=_cmd_native_verify)

    p_nboot = sub.add_parser(
        "native-boot",
        help=(
            "Offline: boot a verified unmodified native board bundle + combined ext4 read-only in QEMU "
            "(external ephemeral initramfs, zero disk mutation, host emulation only)"
        ),
    )
    p_nboot.add_argument(
        "--bundle-dir",
        required=True,
        help="Existing verified private Frico native board bundle directory",
    )
    p_nboot.add_argument(
        "--inputs-dir",
        required=True,
        help="Directory holding pinned Holo Core busybox + glibc archives for external ephemeral initramfs only",
    )
    p_nboot.add_argument(
        "--ext4-image",
        help="Optional explicit clean native ext4 image path (requires --ext4-manifest)",
    )
    p_nboot.add_argument(
        "--ext4-manifest",
        help="Paired frico_system manifest JSON for --ext4-image",
    )
    p_nboot.add_argument(
        "--xr-probe-bin",
        help="Opt-in external ARM64 frico-xr-probe binary (staged strictly in ephemeral /run tmpfs)",
    )
    p_nboot.add_argument(
        "--xr-driver-probe-bin",
        help="Opt-in external ARM64 frico-driver-smoke binary (staged strictly in ephemeral /run tmpfs)",
    )
    p_nboot.add_argument(
        "--ephemeral-overlay",
        action="store_true",
        help=(
            "Opt-in: give only the QEMU guest an empty temporary RAM layer over the read-only disk "
            "for guest system services and an unprivileged launcher preflight (forwarded for both "
            "--verify-only and live; zero disk mutation, zero headset activity)"
        ),
    )
    p_nboot.add_argument(
        "--verify-only",
        action="store_true",
        help="Offline pre-check: verify native bundle, clean ext4, kernel pin, and bootstrap inputs without booting QEMU",
    )
    p_nboot.add_argument(
        "--workdir",
        "--work-dir",
        dest="workdir",
        help="Optional private scratch parent directory outside the repo for ephemeral bootstrap files",
    )
    p_nboot.add_argument(
        "--qemu-bin", help="Explicit qemu-system-aarch64 executable path"
    )
    p_nboot.add_argument("--cpu", help="QEMU ARM64 CPU model (forwarded to frico_vm)")
    p_nboot.add_argument("--memory-mb", type=int, help="Guest RAM in MiB (128..1024)")
    p_nboot.add_argument("--smp", type=int, help="Guest vCPU count (1..4)")
    p_nboot.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="QEMU timeout in seconds (1..120; default 60)",
    )
    p_nboot.add_argument(
        "--probe-mode",
        choices=("normal", "force-fail"),
        default="normal",
        help="Guest probe mode (normal|force-fail)",
    )
    p_nboot.add_argument(
        "--nonce", help="Explicit serial handshake nonce (forwarded to frico_vm)"
    )
    p_nboot.add_argument(
        "--include-console",
        action="store_true",
        help="Include raw guest serial console",
    )
    p_nboot.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_nboot.set_defaults(func=_cmd_native_boot)

    p_cbp = sub.add_parser(
        "clean-base-plan",
        help="Offline: read-only verification of staged FOSS inputs for frico_system_base",
    )
    p_cbp.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        help="Directory holding staged FOSS archives (repeatable to combine shared + delta dirs read-only)",
    )
    p_cbp.add_argument(
        "--profile",
        choices=CLEAN_BASE_PROFILES,
        default="minimal",
        help="Clean base profile (minimal, xr-extended, or pico4-runtime)",
    )
    p_cbp.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_cbp.set_defaults(func=_cmd_clean_base_plan)

    p_cbb = sub.add_parser(
        "clean-base-build",
        help="Offline: build a fresh private clean ARM64 base tree outside the repo via frico_system_base",
    )
    p_cbb.add_argument(
        "--inputs-dir",
        action="append",
        required=True,
        help="Directory holding staged FOSS archives (repeatable to combine shared + delta dirs read-only)",
    )
    p_cbb.add_argument(
        "--output",
        required=True,
        help="New private output directory strictly outside the repo",
    )
    p_cbb.add_argument(
        "--profile",
        choices=CLEAN_BASE_PROFILES,
        default="minimal",
        help="Clean base profile (minimal, xr-extended, or pico4-runtime)",
    )
    p_cbb.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_cbb.set_defaults(func=_cmd_clean_base_build)

    p_cbv = sub.add_parser(
        "clean-base-verify",
        help="Offline: strictly read-only verification of an existing clean ARM64 base output",
    )
    p_cbv.add_argument(
        "output_dir",
        help="Existing clean base directory containing manifest.json and base/",
    )
    p_cbv.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format"
    )
    p_cbv.set_defaults(func=_cmd_clean_base_verify)

    return parser


def _expand_extra_args(argv: list[str]) -> list[str]:
    """Expand optional `--extra-args <str>` via POSIX shlex without shell evaluation."""
    if not argv:
        return argv
    out: list[str] = []
    extra_tokens: list[str] = []
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--extra-args":
            if idx + 1 >= len(argv):
                raise DevToolError("--extra-args requires a string argument")
            raw = argv[idx + 1]
            idx += 2
            if raw.strip():
                try:
                    extra_tokens.extend(shlex.split(raw, posix=True))
                except ValueError as exc:
                    raise DevToolError(
                        f"Invalid quoting in --extra-args: {exc}"
                    ) from exc
            continue
        if tok.startswith("--extra-args="):
            raw = tok.split("=", 1)[1]
            idx += 1
            if raw.strip():
                try:
                    extra_tokens.extend(shlex.split(raw, posix=True))
                except ValueError as exc:
                    raise DevToolError(
                        f"Invalid quoting in --extra-args: {exc}"
                    ) from exc
            continue
        out.append(tok)
        idx += 1
    return out + extra_tokens


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        expanded = _expand_extra_args(raw_argv)
    except DevToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(expanded)
    try:
        return int(args.func(args))
    except DevToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
