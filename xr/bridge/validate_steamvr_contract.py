#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Validate SteamVR / overpressure PICO 4 runtime contracts and local staging trees.

Checks coherence of the upstream released pico4-monado + pico4-session (+ optional
pico4-basalt) SteamVR/OpenXR runtime files against the real PICO 4 driver contract:
  - openvrpaths.vrpath (requires /usr/share/steamvr-monado registration + /opt/steamvr runtime)
  - steamvr.vrsettings (forcedDriver=monado, driver_monado enabled, Frame hardware drivers disabled)
  - driver.vrdrivermanifest & openxr_monado.json
  - pico4_controller_profile.json (requires all essential PICO 4 controller inputs/poses/haptic)
  - pico4_vrcompositor_bindings.json & pico4_vrlink_bindings.json (including chords)
  - pico4_hmd_profile.json & pico4_hmd_vrcompositor_bindings.json
  - frame-controller-remapping.json
  - Local staging tree ELF64 AArch64 ABI check + stage-only user config materialization
    for Frico's system/ integration (never writes to host configuration; not a package manager).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tempfile
from typing import Any

# The session inspector also loads this entry point directly by file path.
_bridge_dir = str(Path(__file__).resolve().parent)
if _bridge_dir not in sys.path:
    sys.path.insert(0, _bridge_dir)

from _frico_steamvr_fixtures import run_contract_self_test
from _frico_steamvr_schema import (
    ALLOWED_DRIVER_NON_POSE_SOURCES,
    CONFLICTING_FRAME_DRIVERS,
    EXPECTED_DRIVER_ROOT,
    EXPECTED_REMAPPING_SYMLINK_TARGET,
    EXPECTED_STEAMVR_RUNTIME,
    REQUIRED_CONTROLLER_SOURCES,
    REQUIRED_HMD_SOURCES,
    _is_safe_abs_posix_path,
    _strip_user_prefix,
    validate_bindings,
    validate_controller_profile,
    validate_driver_manifest,
    validate_hmd_profile,
    validate_openvrpaths,
    validate_openxr_manifest,
    validate_remapping,
    validate_remapping_collection,
    validate_steamvr_settings,
)
from _frico_steamvr_stage import (
    _FORBIDDEN_STAGE_ANCESTORS,
    _FORBIDDEN_STAGE_ROOTS,
    _MAX_CONFIG_BYTES,
    _load_json_safe,
    _preflight_fresh_target,
    _read_json_nofollow,
    _read_regular_fd_bounded,
    _validate_private_stage_root,
    _validate_rel_parts,
    _write_fresh_json_nofollow,
    inspect_elf_aarch64_so,
)

__all__ = [
    "ALLOWED_DRIVER_NON_POSE_SOURCES",
    "CONFLICTING_FRAME_DRIVERS",
    "EXPECTED_DRIVER_ROOT",
    "EXPECTED_REMAPPING_SYMLINK_TARGET",
    "EXPECTED_STEAMVR_RUNTIME",
    "REQUIRED_CONTROLLER_SOURCES",
    "REQUIRED_HMD_SOURCES",
    "_FORBIDDEN_STAGE_ANCESTORS",
    "_FORBIDDEN_STAGE_ROOTS",
    "_MAX_CONFIG_BYTES",
    "_is_safe_abs_posix_path",
    "_load_json_safe",
    "_preflight_fresh_target",
    "_read_json_nofollow",
    "_read_regular_fd_bounded",
    "_strip_user_prefix",
    "_validate_private_stage_root",
    "_validate_rel_parts",
    "_write_fresh_json_nofollow",
    "inspect_elf_aarch64_so",
    "main",
    "os",
    "run_self_test",
    "shutil",
    "stage_steamvr_user_config",
    "stat",
    "struct",
    "tempfile",
    "validate_bindings",
    "validate_controller_profile",
    "validate_driver_manifest",
    "validate_hmd_profile",
    "validate_openvrpaths",
    "validate_openxr_manifest",
    "validate_remapping",
    "validate_remapping_collection",
    "validate_staged_root",
    "validate_steamvr_settings",
]


def stage_steamvr_user_config(
    stage_root: Path, user_home_rel: str = "home/steamos"
) -> dict[str, str]:
    """Write fresh validated pico4-session user configs into a fresh private user tree.

    Fail-closed safety guarantees:
      - Rejects host root (/), system trees, live user $HOME, and symlinked stage_root.
      - Reads and strictly validates usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}
        without following symlinks before performing any destination checks or writes.
      - Refuses any symlink or non-directory ancestor under stage_root (including under
        .config or .local) and refuses any pre-existing destination file (valid, malformed,
        or dangling symlink) so existing owner data is never modified or overwritten.
      - Creates fresh destination files exclusively via O_CREAT | O_EXCL | O_NOFOLLOW (0644).
    """
    root_resolved = _validate_private_stage_root(stage_root)
    home_parts = _validate_rel_parts(user_home_rel, "user_home_rel")

    dst_vrpath_parts = home_parts + (".config", "openvr", "openvrpaths.vrpath")
    dst_vrsettings_parts = home_parts + (
        ".local",
        "share",
        "Steam",
        "config",
        "steamvr.vrsettings",
    )

    try:
        root_fd = os.open(root_resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(
            f"unable to open stage_root safely ({root_resolved}): {exc}"
        ) from exc

    try:
        # 1. Read and validate both source configs before touching any destination path.
        vrpath_doc, errs = _read_json_nofollow(
            root_fd,
            ("usr", "share", "pico4", "openvrpaths.vrpath"),
            "openvrpaths.vrpath",
        )
        if not errs:
            errs.extend(validate_openvrpaths(vrpath_doc, require_user_dirs=True))

        vrsettings_doc, s_errs = _read_json_nofollow(
            root_fd,
            ("usr", "share", "pico4", "steamvr.vrsettings"),
            "steamvr.vrsettings",
        )
        if not s_errs:
            s_errs.extend(
                validate_steamvr_settings(vrsettings_doc, require_runtime_flags=True)
            )
        errs.extend(s_errs)
        if errs:
            raise ValueError(
                "refusing to stage invalid SteamVR configs: " + "; ".join(errs)
            )

        assert isinstance(vrpath_doc, dict)
        assert isinstance(vrsettings_doc, dict)

        # 2. Preflight BOTH destinations completely before creating ANY directory or file.
        _preflight_fresh_target(root_fd, dst_vrpath_parts)
        _preflight_fresh_target(root_fd, dst_vrsettings_parts)

        # 3. Write fresh configs exclusively (never overwrites or follows symlinks).
        _write_fresh_json_nofollow(root_fd, dst_vrpath_parts, vrpath_doc)
        _write_fresh_json_nofollow(root_fd, dst_vrsettings_parts, vrsettings_doc)
    finally:
        os.close(root_fd)

    return {
        "openvrpaths": str(root_resolved.joinpath(*dst_vrpath_parts)),
        "steamvr_vrsettings": str(root_resolved.joinpath(*dst_vrsettings_parts)),
    }


def validate_staged_root(stage_root: Path) -> tuple[list[str], dict[str, Any]]:
    """Validate an already-unpacked local staging tree containing pico4-monado + pico4-session."""
    root = stage_root.resolve()
    errors: list[str] = []
    notes: dict[str, Any] = {
        "stage_root": str(root),
        "optional_basalt_present": False,
        "external_dependencies": [
            "Valve deckard-steamvr-rel (/opt/steamvr, incl. default_pico_controller_remapping.json)",
            "Owner-only stock calibration (/usr/share/qcom/pico4/calibration/*) & DSP/GPU firmware",
            "Target ARM64 shared libs: opencv 4.12 (libopencv_core/imgcodecs.so.412), vulkan-icd-loader, libusb, libudev, systemd-libs, libdrm, wayland",
        ],
    }

    driver_so = root / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    openxr_so = root / "usr/lib/libopenxr_monado.so"
    errors.extend(inspect_elf_aarch64_so(driver_so))
    errors.extend(inspect_elf_aarch64_so(openxr_so))

    drv_manifest, e = _load_json_safe(
        root / "usr/share/steamvr-monado/driver.vrdrivermanifest",
        "driver.vrdrivermanifest",
    )
    errors.extend(e or validate_driver_manifest(drv_manifest))

    oxr_manifest, e = _load_json_safe(
        root / "usr/share/openxr/1/openxr_monado.json", "openxr_monado.json"
    )
    errors.extend(e or validate_openxr_manifest(oxr_manifest))

    active_oxr = root / "etc/openxr/1/active_runtime.json"
    if not active_oxr.is_symlink():
        errors.append(
            "etc/openxr/1/active_runtime.json: expected symlink to /usr/share/openxr/1/openxr_monado.json"
        )
    elif os.readlink(active_oxr) != "/usr/share/openxr/1/openxr_monado.json":
        errors.append(
            f"etc/openxr/1/active_runtime.json: unexpected symlink target {os.readlink(active_oxr)!r}"
        )

    remap_link = (
        root
        / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json"
    )
    if not remap_link.is_symlink():
        errors.append(
            "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json: expected symlink"
        )
    elif os.readlink(remap_link) != EXPECTED_REMAPPING_SYMLINK_TARGET:
        errors.append(
            f"default_pico_controller_remapping.json: expected target {EXPECTED_REMAPPING_SYMLINK_TARGET!r}, "
            f"got {os.readlink(remap_link)!r}"
        )

    # Ensure no proprietary stock render models leaked into the open staging tree.
    rendermodels = root / "usr/share/steamvr-monado/resources/rendermodels"
    if rendermodels.exists() and any(rendermodels.glob("pico4_controller_*")):
        errors.append(
            "proprietary stock controller render models must not be bundled in open stage"
        )

    vrpath_doc, e = _load_json_safe(
        root / "usr/share/pico4/openvrpaths.vrpath", "openvrpaths.vrpath"
    )
    errors.extend(e or validate_openvrpaths(vrpath_doc, require_user_dirs=True))

    vrsettings_doc, e = _load_json_safe(
        root / "usr/share/pico4/steamvr.vrsettings", "steamvr.vrsettings"
    )
    errors.extend(
        e or validate_steamvr_settings(vrsettings_doc, require_runtime_flags=True)
    )

    ctrl_prof, e = _load_json_safe(
        root / "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
        "pico4_controller_profile.json",
    )
    errors.extend(e or validate_controller_profile(ctrl_prof))

    if ctrl_prof is not None and not e:
        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = _load_json_safe(
                root / "usr/share/steamvr-monado/resources/input" / bname, bname
            )
            errors.extend(be or validate_bindings(ctrl_prof, bdoc, label=bname))

        remap_doc, re_errs = _load_json_safe(
            root / "usr/share/pico4/frame-controller-remapping.json",
            "frame-controller-remapping.json",
        )
        errors.extend(re_errs or validate_remapping(ctrl_prof, remap_doc))

    hmd_prof, e = _load_json_safe(
        root / "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
        "pico4_hmd_profile.json",
    )
    errors.extend(e or validate_hmd_profile(hmd_prof))
    if hmd_prof is not None and not e:
        hmd_bind, hbe = _load_json_safe(
            root
            / "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
            "pico4_hmd_vrcompositor_bindings.json",
        )
        errors.extend(
            hbe
            or validate_bindings(
                hmd_prof, hmd_bind, label="pico4_hmd_vrcompositor_bindings"
            )
        )

    basalt_so = root / "usr/lib/libbasalt.so.2.0.1"
    if basalt_so.exists():
        notes["optional_basalt_present"] = True
        errors.extend(inspect_elf_aarch64_so(basalt_so))
        if not (root / "usr/share/pico4-basalt/pico4-vio.json").is_file():
            errors.append(
                "pico4-basalt present but usr/share/pico4-basalt/pico4-vio.json missing"
            )

    return errors, notes


def run_self_test(fixture_dir: Path | None = None) -> int:
    return run_contract_self_test(
        fixture_dir, stage_steamvr_user_config=stage_steamvr_user_config
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate SteamVR / overpressure PICO 4 driver contracts and local staging trees."
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run built-in strict regression tests"
    )
    parser.add_argument(
        "--fixture-dir",
        type=Path,
        help="Optional directory of pinned 2026.12.6 JSON files to verify in --self-test",
    )
    parser.add_argument(
        "--stage-root",
        type=Path,
        help="Validate an offline staging tree unpacked from pico4-monado + pico4-session",
    )
    parser.add_argument(
        "--stage-user-config",
        action="store_true",
        help="With --stage-root, also stage ~/.config/openvr and steamvr.vrsettings inside the stage tree only",
    )
    parser.add_argument(
        "--user-home-rel",
        default="home/steamos",
        help="Relative user home inside --stage-root",
    )
    parser.add_argument("--openvrpaths", type=Path, help="Path to openvrpaths.vrpath")
    parser.add_argument("--vrsettings", type=Path, help="Path to steamvr.vrsettings")
    parser.add_argument(
        "--profile", type=Path, help="Path to pico4_controller_profile.json"
    )
    parser.add_argument(
        "--bindings", type=Path, help="Path to pico4_vrcompositor_bindings.json"
    )
    parser.add_argument(
        "--remapping", type=Path, help="Path to frame-controller-remapping.json"
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test(args.fixture_dir)

    if args.stage_root is not None:
        errors, notes = validate_staged_root(args.stage_root)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        if args.stage_user_config:
            try:
                staged_paths = stage_steamvr_user_config(
                    args.stage_root, args.user_home_rel
                )
                notes["staged_user_config"] = staged_paths
            except (ValueError, OSError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
        print(json.dumps({"status": "ok", **notes}, indent=2))
        return 0

    errors: list[str] = []
    profile_doc: Any | None = None

    if args.openvrpaths:
        doc, e = _load_json_safe(args.openvrpaths, "openvrpaths.vrpath")
        errors.extend(e or validate_openvrpaths(doc, require_user_dirs=True))
    if args.vrsettings:
        doc, e = _load_json_safe(args.vrsettings, "steamvr.vrsettings")
        errors.extend(e or validate_steamvr_settings(doc, require_runtime_flags=True))
    if args.profile:
        profile_doc, e = _load_json_safe(args.profile, "controller_profile")
        errors.extend(e or validate_controller_profile(profile_doc))
    if args.bindings:
        if profile_doc is None:
            errors.append("--bindings requires --profile")
        else:
            bdoc, e = _load_json_safe(args.bindings, "bindings")
            errors.extend(e or validate_bindings(profile_doc, bdoc))
    if args.remapping:
        if profile_doc is None:
            errors.append("--remapping requires --profile")
        else:
            rdoc, e = _load_json_safe(args.remapping, "remapping")
            errors.extend(e or validate_remapping(profile_doc, rdoc))

    if not any(
        (args.openvrpaths, args.vrsettings, args.profile, args.bindings, args.remapping)
    ):
        parser.error(
            "specify --self-test, --stage-root, or at least one config file path"
        )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(
        "PASS: all supplied SteamVR/PICO 4 contract files are valid and mutually consistent"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
