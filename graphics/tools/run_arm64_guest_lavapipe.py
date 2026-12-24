#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 guest verifier for `frico-gfx-check-aarch64`.

Supports two pinned FOSS ARM64 graphics profiles inside a networkless,
device-isolated bubblewrap (`bwrap --unshare-all`) + `qemu-aarch64` sandbox:

  - `turnip`: Real Steam Frame / Overpressure PICO 4 Mesa Turnip Vulkan ICD
    (`deckard-mesa-linux-aarch64 26.3.0_devel+git8aa73b4b-1`) + Khronos Vulkan
    loader (`vulkan-icd-loader 1.4.328.1-1`) + exact ELF DT_NEEDED closure
    (`systemd-libs 257.7-2.2`, `libdrm 2.4.134-1`, `wayland 1.26.0-1`,
    `overpressure-libdisplay-info 0.1.1-1`, etc.) exercised with NO GPU,
    proving real ICD loading/negotiation + `vkCreateInstance` + clean 0-GPU
    enumeration (`icd_loaded_no_gpu`) vs missing library/manifest
    (`vulkan_init_failed`).
  - `lavapipe`: Pinned Holo Core preview (`mash-20251118.3`) Vulkan loader +
    Mesa lavapipe (`vulkan-swrast`, `systemd-libs 258.2-2`) proving 4320x2160
    stereo offscreen render + 9,331,200-pixel readback and software-fallback
    rejection (`fallback_software_rejected`) in hardware/gpu-only modes.

Security & offline discipline:
  - Shipped repository manifests only (no user manifest override).
  - Offline execution requires an existing real `--inputs-dir` (read-only;
    never downloads or writes into an existing user cache).
  - Refuses symlink paths, non-basename filenames, unsafe tar members, and
    non-FOSS packages.
  - Network access occurs ONLY via explicit opt-in `--fetch-only --dest <NEW>`
    (creating a brand-new private 0700 directory outside the repository) or
    `--fetch-ephemeral` (temporary 0700 scratch cleaned unconditionally on
    exit), reusing root `tools/frico_dev.py`'s bounded HTTPS fetch helpers
    read-only (size caps enforced before and during streaming transfer).
  - Explicit subprocess deadlines on every build, extraction, and emulation
    invocation; zero `assert` statements so `PYTHONOPTIMIZE=1` cannot skip checks.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from importlib.util import find_spec
import math
import os
from pathlib import Path
import sys
import tempfile

# Keep direct and file-based imports (including isolated Python) local to this script.
_tools = Path(__file__).resolve().parent
_package = _tools / "_guest_graphics"
sys.path.insert(0, str(_tools))
try:
    _spec = find_spec("_guest_graphics")
    _init = _package / "__init__.py"
    if (
        _spec is None
        or _spec.origin != str(_init)
        or _package.is_symlink()
        or _init.is_symlink()
    ):
        raise ImportError("Expected the checkout's local graphics verifier package.")
    from _guest_graphics.common import (
        DEFAULT_BUILD_TIMEOUT,
        DEFAULT_EXTRACT_TIMEOUT,
        DEFAULT_FETCH_TIMEOUT,
        DEFAULT_FIXTURES,
        DEFAULT_PROBE_TIMEOUT,
        DEFAULT_RENDER_TIMEOUT,
        REPO_ROOT,
        find_host_ldso,
        reject_symlink_components,
        require,
        require_tool,
    )
    from _guest_graphics.inputs import (
        MAX_COMPRESSED_BYTES,
        deduplicate_plan,
        fetch_pinned_plan,
        load_frico_dev_readonly,
        snapshot_offline_inputs,
    )
    from _guest_graphics.profiles import run_lavapipe_profile, run_turnip_profile
    from _guest_graphics.sandbox import build_arm64_binary
finally:
    sys.path.pop(0)

__all__ = [
    "MAX_COMPRESSED_BYTES",
    "deduplicate_plan",
    "load_frico_dev_readonly",
    "main",
    "require",
]


class Options(argparse.Namespace):
    profile: str
    inputs_dir: Path | None
    fetch_only: bool
    dest: Path | None
    fetch_ephemeral: bool
    lp_threads: int
    fetch_timeout: float
    probe_timeout: float
    render_timeout: float
    print_sample_json: bool


def parse_args(argv: list[str]) -> Options:
    ap = argparse.ArgumentParser(
        description=(
            "Offline-first isolated ARM64 bwrap + qemu-aarch64 verifier for "
            "frico-gfx-check-aarch64 using shipped Turnip and/or lavapipe FOSS pins."
        )
    )
    ap.add_argument(
        "--profile",
        choices=("turnip", "lavapipe", "all"),
        default="all",
        help="Shipped ARM64 graphics profile to fetch/verify (default: all)",
    )
    ap.add_argument(
        "--inputs-dir",
        "--pkg-cache",
        dest="inputs_dir",
        type=Path,
        default=None,
        help="Existing real directory containing verified pinned packages (strictly read-only offline run)",
    )
    ap.add_argument(
        "--fetch-only",
        action="store_true",
        help="Explicit opt-in: bounded HTTPS download of shipped pins into a NEW private --dest outside the repo",
    )
    ap.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="New private destination directory outside the repo (required with --fetch-only)",
    )
    ap.add_argument(
        "--fetch-ephemeral",
        action="store_true",
        help="Explicit opt-in: bounded HTTPS download into a private temporary scratch under ${TMPDIR:-/tmp}, verify, and delete on exit",
    )
    ap.add_argument(
        "--lp-threads",
        type=int,
        default=2,
        help="LP_NUM_THREADS for guest lavapipe execution (1..16, default: 2)",
    )
    ap.add_argument(
        "--fetch-timeout",
        type=float,
        default=DEFAULT_FETCH_TIMEOUT,
        help="Per-file HTTPS fetch timeout in seconds (default: 60)",
    )
    ap.add_argument(
        "--probe-timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT,
        help="Per-probe bwrap+qemu-aarch64 timeout in seconds (default: 60)",
    )
    ap.add_argument(
        "--render-timeout",
        type=float,
        default=DEFAULT_RENDER_TIMEOUT,
        help="Per-render lavapipe bwrap+qemu-aarch64 timeout in seconds (default: 240)",
    )
    ap.add_argument(
        "--print-sample-json",
        action="store_true",
        help="Print sample JSON output from primary guest probe(s)",
    )
    return ap.parse_args(argv, namespace=Options())


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    # Validate numeric bounds & strict mode separation
    if args.lp_threads < 1 or args.lp_threads > 16:
        raise RuntimeError("--lp-threads must be between 1 and 16")
    for name, val, lo, hi in (
        ("--fetch-timeout", args.fetch_timeout, 1.0, 300.0),
        ("--probe-timeout", args.probe_timeout, 5.0, 300.0),
        ("--render-timeout", args.render_timeout, 10.0, 600.0),
    ):
        if not math.isfinite(val) or val < lo or val > hi:
            raise RuntimeError(
                f"{name} must be a finite number between {lo} and {hi} seconds"
            )

    mode_count = sum(
        bool(x)
        for x in (args.inputs_dir is not None, args.fetch_only, args.fetch_ephemeral)
    )
    if mode_count == 0:
        raise RuntimeError(
            "Offline execution requires --inputs-dir <EXISTING_DIR>. "
            "To explicitly download shipped FOSS pins over HTTPS, use either "
            "--fetch-only --dest <NEW_PRIVATE_DIR> or --fetch-ephemeral."
        )
    if mode_count > 1:
        raise RuntimeError(
            "Specify exactly one of --inputs-dir (offline), --fetch-only --dest <NEW_DIR>, or --fetch-ephemeral"
        )
    if args.dest is not None and not args.fetch_only:
        raise RuntimeError("--dest is valid only with --fetch-only")
    if args.fetch_only and args.dest is None:
        raise RuntimeError("--fetch-only requires --dest <NEW_PRIVATE_DIR>")

    frico_dev = load_frico_dev_readonly(REPO_ROOT)
    profiles = ["turnip", "lavapipe"] if args.profile == "all" else [args.profile]
    loaded, unique_plan, total_declared = deduplicate_plan(frico_dev, profiles)

    # Mode 1: Explicit bounded fetch into a brand-new private directory outside the repo
    if args.fetch_only and args.dest is not None:
        reject_symlink_components(args.dest, "--dest")
        dest_dir, created_dirs = frico_dev._create_new_private_dest(
            args.dest, REPO_ROOT
        )
        print(
            f"=== Fetching {len(unique_plan)} deduplicated pinned FOSS ARM64 archives "
            f"({total_declared / (1024 * 1024):.2f} MiB <= 350.00 MiB) into {dest_dir} ==="
        )
        try:
            fetched_bytes = fetch_pinned_plan(
                frico_dev, unique_plan, dest_dir, timeout=args.fetch_timeout
            )
        except Exception:
            for created in reversed(created_dirs):
                try:
                    os.rmdir(created)
                except OSError:
                    pass
            raise
        print(
            f"PASS: Staged {len(unique_plan)} verified FOSS archives "
            f"({fetched_bytes / (1024 * 1024):.2f} MiB) in {dest_dir}. "
            f"Run offline verification with --inputs-dir {dest_dir} --profile {args.profile}."
        )
        return 0

    # Modes 2 & 3: Offline execution (using existing --inputs-dir or ephemeral private scratch)
    bwrap = require_tool("bwrap")
    qemu = require_tool("qemu-aarch64")
    host_ldso = find_host_ldso()
    reject_symlink_components(DEFAULT_FIXTURES, "fixtures directory")

    scratch_parent = reject_symlink_components(
        Path(os.environ.get("TMPDIR") or tempfile.gettempdir()),
        "TMPDIR",
    )
    scratch_parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(
            prefix="frico-arm64-guest.", dir=str(scratch_parent)
        ) as td,
        ExitStack() as snapshots,
    ):
        scratch = Path(td)
        os.chmod(scratch, 0o700)

        if args.fetch_ephemeral:
            pkg_dir, _created = frico_dev._create_new_private_dest(
                scratch / "ephemeral_pkgs", REPO_ROOT
            )
            print(
                f"=== Fetching {len(unique_plan)} deduplicated pinned FOSS ARM64 archives "
                f"({total_declared / (1024 * 1024):.2f} MiB <= 350.00 MiB) into ephemeral scratch ==="
            )
            fetch_pinned_plan(
                frico_dev, unique_plan, pkg_dir, timeout=args.fetch_timeout
            )
            active_inputs_dir = pkg_dir
        else:
            active_inputs_dir = args.inputs_dir
            if active_inputs_dir is None:
                raise RuntimeError("CHECK FAILED: missing --inputs-dir")

        verified_bytes, archives = snapshots.enter_context(
            snapshot_offline_inputs(active_inputs_dir, unique_plan, scratch)
        )
        print(
            f"PASS: Verified {len(unique_plan)} pinned FOSS ARM64 archives offline "
            f"({verified_bytes / (1024 * 1024):.2f} MiB <= 350.00 MiB, read-only)"
        )

        print("=== Building Linux ARM64 frico-gfx-check-aarch64 ===")
        arm64_bin = scratch / "frico-gfx-check-aarch64"
        build_arm64_binary(arm64_bin, scratch, timeout=DEFAULT_BUILD_TIMEOUT)

        if "turnip" in profiles:
            t_manifest, t_items = loaded["turnip"]
            run_turnip_profile(
                manifest=t_manifest,
                items=t_items,
                archives=archives,
                arm64_bin=arm64_bin,
                scratch=scratch,
                bwrap=bwrap,
                qemu=qemu,
                host_ldso=host_ldso,
                probe_timeout=args.probe_timeout,
                extract_timeout=DEFAULT_EXTRACT_TIMEOUT,
                print_sample_json=args.print_sample_json,
            )

        if "lavapipe" in profiles:
            l_manifest, l_items = loaded["lavapipe"]
            run_lavapipe_profile(
                manifest=l_manifest,
                items=l_items,
                archives=archives,
                arm64_bin=arm64_bin,
                scratch=scratch,
                bwrap=bwrap,
                qemu=qemu,
                host_ldso=host_ldso,
                lp_threads=args.lp_threads,
                probe_timeout=args.probe_timeout,
                render_timeout=args.render_timeout,
                extract_timeout=DEFAULT_EXTRACT_TIMEOUT,
                print_sample_json=args.print_sample_json,
            )

    print(
        f"=== ALL ARM64 GUEST VERIFICATION CHECKS PASSED (profile={args.profile}, "
        "all temporary staging cleaned) ==="
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
        sys.stdout.flush()
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
