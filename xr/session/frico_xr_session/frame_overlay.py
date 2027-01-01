# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build a private Steam Frame login layer for the exported PICO board."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
from typing import cast

from ._login_0511 import LAUNCHER, reject_unprotected
from ._paths import SessionAuditError, TwoLayerRoot, read_json_vpath
from ._steamvr import DRIVER_MONADO_PATH, REMAP_DEST_PATH, REMAP_LINK_PATH
from ._volume import volume_files
from .handoff import (
    STEAM_RECOVERY_ARGS_REL,
    STEAM_USER_ENV_DROPIN_REL,
    recovery_steam_args,
    render_inert_steam_env_dropin,
    render_inert_steamvr_env_dropin,
)
from .inspector import _load_steamvr_contract_module, _validate_fresh_seed_dir

UNITS = "usr/lib/systemd/user"
LOGIN = f"{UNITS}/gamescope-session.service.d/60-pico4-seed.conf"
LOGS = f"{UNITS}/steamvr-logs.service.d/60-pico4-seed.conf"
ENV = f"{UNITS}/steamvr.service.d/60-pico4-env.conf"

# SteamVR follows Gamescope and runs steamvr_first_init before vrstartup.
# Its no-clobber copy would otherwise install the Deckard driver registry.
SEED = b"""[Service]
ExecStartPre=/usr/bin/mkdir -p %h/.config/openvr %h/.local/share/Steam/config %h/.local/share/Steam/logs
ExecStartPre=/usr/bin/cp --update=none -T /usr/share/pico4/steamvr.vrsettings %h/.local/share/Steam/config/steamvr.vrsettings
ExecStartPre=/usr/bin/cp --update=none -T /usr/share/pico4/openvrpaths.vrpath %h/.config/openvr/openvrpaths.vrpath
"""


def build(
    base: Path,
    pico: Path,
    output: Path,
    *,
    frame_recovery_steam_client_env: bool = False,
    steam_volume_only: bool = False,
    steam_volume_profile: str = "0.3.0",
) -> None:
    if not steam_volume_only and steam_volume_profile != "0.3.0":
        raise SessionAuditError("Volume profile requires volume-only selection")
    if steam_volume_only and frame_recovery_steam_client_env:
        raise SessionAuditError("Select only one Steam client option")
    root = TwoLayerRoot(base, pico, strict=True)
    if steam_volume_profile != "0.5.11":
        reject_unprotected(root)
    dest = _validate_fresh_seed_dir(output, protected_roots=[base, pico])
    contract = _load_steamvr_contract_module()
    if root.lstat_link_raw(REMAP_LINK_PATH) != (
        "target_overlay",
        contract.EXPECTED_REMAPPING_SYMLINK_TARGET,
        "symlink",
    ):
        raise SessionAuditError("Missing PICO driver remapping link")
    for path in (
        DRIVER_MONADO_PATH,
        f"{UNITS}/gamescope-session.service.d/50-pico4.conf",
    ):
        if root.lstat_link_raw(path) != ("target_overlay", None, "file"):
            raise SessionAuditError(f"Missing PICO board file: {path}")
    for path in (LOGIN, LOGS, ENV):
        if root.lstat_link_raw(path)[2] != "missing":
            raise SessionAuditError(f"Conflicting session hook: {path}")

    def document(path: str) -> dict[str, object]:
        doc, errors = read_json_vpath(root, path, path)
        if errors or not isinstance(doc, dict):
            raise SessionAuditError(f"Invalid session JSON: {path}")
        # JSON object keys are always strings.
        return cast(dict[str, object], doc)

    paths = document("usr/share/pico4/openvrpaths.vrpath")
    settings = document("usr/share/pico4/steamvr.vrsettings")
    if (
        contract.validate_openvrpaths(paths, require_user_dirs=True)
        or paths.get("config") != ["/home/steamos/.local/share/Steam/config"]
        or paths.get("log") != ["/home/steamos/.local/share/Steam/logs"]
        or contract.validate_steamvr_settings(settings, require_runtime_flags=True)
    ):
        raise SessionAuditError("Invalid PICO login templates")

    profile = document(
        "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json"
    )
    frame = document("usr/share/pico4/frame-controller-remapping.json")
    defaults = document(REMAP_DEST_PATH)
    layouts = defaults.get("layouts")
    if (
        contract.validate_controller_profile(profile)
        or contract.validate_remapping(profile, frame)
        or defaults.get("to_controller_type") != "pico_controller"
        or not isinstance(layouts, list)
        or not layouts
    ):
        raise SessionAuditError("Invalid PICO controller inputs")
    existing = [
        item
        for item in layouts
        if isinstance(item, dict)
        and item.get("from_controller_type") == "frame_controller"
    ]
    if not existing:
        layouts.append(frame)
    elif existing != [frame]:
        raise SessionAuditError("Conflicting Frame controller layout")
    result = contract.validate_remapping_collection(profile, defaults)
    if not result["valid_schema"] or not result["frame_controller_valid"]:
        raise SessionAuditError("Invalid merged PICO controller layouts")

    client: list[tuple[str, bytes]] = []
    if steam_volume_only:
        client = volume_files(root, steam_volume_profile)
    elif frame_recovery_steam_client_env:
        # Use the image's user-unit directory even before SteamOS creates home.
        directory = "etc/systemd/user/steam.service.d"
        args = recovery_steam_args(root)
        client = [
            (
                f"{directory}/{Path(STEAM_USER_ENV_DROPIN_REL).name}",
                render_inert_steam_env_dropin(separate_args=True),
            ),
            (f"{directory}/{Path(STEAM_RECOVERY_ARGS_REL).name}", args),
        ]

    dest.mkdir(mode=0o700)
    try:
        for name, data in (
            (REMAP_DEST_PATH, (json.dumps(defaults, indent=2) + "\n").encode()),
            (ENV, render_inert_steamvr_env_dropin()),
            (LOGIN, SEED),
            # The log reader resolves OpenVR paths at startup. Its stock
            # Before=steamvr.service still puts it ahead of vrstartup.
            (LOGS, b"[Unit]\nAfter=gamescope-session.service\n"),
            *client,
        ):
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            for parent in path.parents:
                if parent == dest:
                    break
                parent.chmod(0o755)
            path.write_bytes(data)
            path.chmod(0o755 if name == LAUNCHER else 0o644)
    except BaseException:
        shutil.rmtree(dest)
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--pico-overlay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    client = parser.add_mutually_exclusive_group()
    client.add_argument(
        "--steam-volume-only",
        nargs="?",
        const="0.3.0",
        choices=("0.3.0", "0.5.11"),
        help="Request Steam volume handling; 0.5.11 also protects installed games at login (default: 0.3.0)",
    )
    client.add_argument(
        "--frame-recovery-steam-client-env",
        action="store_true",
        help="Stage PICO Steam client settings for the reviewed Frame recovery image",
    )
    args = parser.parse_args()
    try:
        build(
            args.base_root,
            args.pico_overlay,
            args.output,
            frame_recovery_steam_client_env=args.frame_recovery_steam_client_env,
            steam_volume_only=args.steam_volume_only is not None,
            steam_volume_profile=args.steam_volume_only or "0.3.0",
        )
    except (OSError, SessionAuditError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
