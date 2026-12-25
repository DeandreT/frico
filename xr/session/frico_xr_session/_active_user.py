# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Private seed and effective SteamVR user-config handoff checks."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
from typing import Any, TypedDict

from ._paths import _UNSAFE_PATH_STATUSES as _UNSAFE_STATUSES
from ._paths import (
    TwoLayerRoot,
    _inspect_seed_entry_nofollow,
    _inspect_vpath_entry,
    _is_within_vdir,
    _read_regular_nofollow,
)
from ._steamvr import SteamVRContract
from ._systemd_env import (
    _KNOWN_STEAMVR_DROPIN_NAMES,
    BASALT_SO_PATH,
    BASALT_VIO_CONFIG_PATH,
    PACKAGED_DECKARD_MESAVARS_ENV,
    PACKAGED_DECKARD_MESAVARS_PATH,
    PACKAGED_MESAVARS_PIN,
    RECOMMENDED_STEAMVR_PACING_ENV,
    RECOMMENDED_STEAMVR_USER_ENV,
    STEAMVR_USER_ENV_DROPIN_REL,
    SWAPCHAIN_LAYER_DISABLE_ENV,
    apply_systemd_env_ops,
    parse_systemd_env_dropin,
    summarize_packaged_env,
    verify_base_vendor_unit_file,
    verify_pinned_base_file,
)
from ._user_units import (
    _effective_staged_dropins,
    _exec_start_status,
    _read_effective_user_unit,
    _read_staged_unit_file,
)

_TRUTHY_SLAM_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on", "y"})
_FALSY_ENV_VALUES: frozenset[str] = frozenset({"", "0", "false", "no", "off", "n"})


_STEAM_LINK_REL_TARGET = "../.local/share/Steam"


def _display_dropin_path(vdir: str, filename: str, custom_index: dict[str, int]) -> str:
    if filename in _KNOWN_STEAMVR_DROPIN_NAMES:
        return f"/{vdir}/{filename}"
    idx = custom_index.setdefault(filename, len(custom_index) + 1)
    return f"/{vdir}/<custom-dropin-{idx}.conf>"


class ActiveUserReport(TypedDict):
    status: str
    source_mode: str
    user_home_rel: str
    mixed_base_and_seed: bool
    observed_sources: list[str]
    ready_for_owner_bringup: bool
    blocking: bool
    openvrpaths: dict[str, Any]
    steamvr_vrsettings: dict[str, Any]
    steam_logs_dir: dict[str, Any]
    steam_symlinks: dict[str, dict[str, Any]]
    steamvr_env_dropins: dict[str, Any]
    errors: list[dict[str, str]]


def _validate_steamvr_env_dropins(
    root: TwoLayerRoot,
    home_root: TwoLayerRoot,
    *,
    normalize_vpath: Callable[[str], str],
    user_config_dir: Path | None,
    home_rel: str,
    max_text_bytes: int,
    owner_steamvr_present: bool,
    verified_basalt_so_vpath: str | None,
    verified_vio_config_vpath: str | None,
    foss_warnings: list[dict[str, str]],
) -> dict[str, Any]:
    """Audit base ``steamvr.service`` + ``steamvr.service.d/*.conf`` with exact systemd env/unset semantics."""
    discovered_files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    observed_sources: set[str] = set()
    unsafe_hit = False
    user_seed_dropin_seen = False
    all_env_ops: list[tuple[str, ...]] = []
    all_unset_ops: list[tuple[str, ...]] = []
    env_file_vars: tuple[tuple[str, str], ...] = ()
    exec_start: list[str] = []
    custom_dropin_idx: dict[str, int] = {}

    # 1. Check base steamvr.service unit (home > etc > usr/lib); private seed must never supply/mask unit files
    user_unit_vpath = f"{home_rel}/.config/systemd/user/steamvr.service"
    if user_config_dir is not None:
        seed_unit_kind, _ = _inspect_seed_entry_nofollow(
            user_config_dir, user_unit_vpath
        )
        if seed_unit_kind != "absent":
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            code = (
                "user_seed_symlinked_parent"
                if seed_unit_kind == "symlinked_parent"
                else "user_seed_unit_override_forbidden"
            )
            errors.append(
                {
                    "code": code,
                    "message": f"/{user_unit_vpath}: private user-config seed must not define or mask steamvr.service ({seed_unit_kind}).",
                }
            )

    winning_unit, text = _read_effective_user_unit(
        root, "steamvr.service", home_rel, max_text_bytes
    )
    if winning_unit is not None:
        observed_sources.add(winning_unit["layer"] or "base_root")
        path = winning_unit["path"]
        if text is None:
            status = winning_unit["status"]
            unsafe_hit |= status in _UNSAFE_STATUSES
            errors.append(
                {"code": f"steamvr_service_{status}", "message": f"{path}: {status}"}
            )
        else:
            vendor_base_unit = (
                winning_unit["tier"] == "system_lib"
                and winning_unit["layer"] == "base_root"
                and verify_base_vendor_unit_file(
                    root, "usr/lib/systemd/user/steamvr.service", max_text_bytes
                )
                == "ok"
            )
            parsed_u = parse_systemd_env_dropin(
                text, allow_packaged_mesavars_env_file=vendor_base_unit
            )
            winning_unit["unsupported_features"] = parsed_u["unsupported_features"]
            if parsed_u["unsupported_features"]:
                winning_unit["status"] = "unsupported_override"
                errors.append(
                    {
                        "code": "steamvr_env_unsupported_override",
                        "message": f"{path}: unsupported or ambiguous systemd environment syntax ("
                        + ", ".join(parsed_u["unsupported_features"])
                        + ").",
                    }
                )
            if parsed_u["packaged_env_file"] == PACKAGED_DECKARD_MESAVARS_PATH:
                mv_status = verify_pinned_base_file(root, PACKAGED_MESAVARS_PIN)
                winning_unit["packaged_env_file"] = {
                    "path": PACKAGED_DECKARD_MESAVARS_PATH,
                    "status": mv_status,
                }
                if mv_status == "matched" and not parsed_u["unsupported_features"]:
                    env_file_vars = PACKAGED_DECKARD_MESAVARS_ENV
                elif mv_status != "matched":
                    unsafe_hit |= mv_status in _UNSAFE_STATUSES
                    if winning_unit["status"] == "ok":
                        winning_unit["status"] = (
                            mv_status
                            if mv_status in _UNSAFE_STATUSES
                            else f"packaged_env_file_{mv_status}"
                        )
                    errors.append(
                        {
                            "code": f"steamvr_packaged_env_file_{mv_status}",
                            "message": (
                                f"{path}: pinned packaged EnvironmentFile "
                                f"{PACKAGED_DECKARD_MESAVARS_PATH} invalid ({mv_status})."
                            ),
                        }
                    )
            all_env_ops.extend(parsed_u["env_ops"])
            all_unset_ops.extend(parsed_u["unset_ops"])
            exec_start.extend(parsed_u["exec_start"])

    # 2. Collect steamvr.service.d/*.conf drop-ins (higher tier masks same filename; seed checked strictly nofollow)
    user_dropin_vdir = f"{home_rel}/.config/systemd/user/steamvr.service.d"
    seed_dropin_names: set[str] = set()
    if user_config_dir is not None:
        sd_kind, sd_host = _inspect_seed_entry_nofollow(
            user_config_dir, user_dropin_vdir
        )
        if sd_kind in (
            "symlinked_parent",
            "symlink",
            "non_dir_parent",
            "file",
            "special",
        ):
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            errors.append(
                {
                    "code": "user_seed_symlinked_parent"
                    if "symlink" in sd_kind
                    else "user_seed_dropin_dir_invalid",
                    "message": f"/{user_dropin_vdir}: unsafe or invalid directory in private user-config seed ({sd_kind}).",
                }
            )
        elif sd_kind == "dir" and sd_host is not None:
            dir_fd = root._open_layer_dirfd_nofollow(user_config_dir, user_dropin_vdir)
            if dir_fd is not None:
                try:
                    for name in os.listdir(dir_fd):
                        if name.endswith(".conf"):
                            seed_dropin_names.add(name)
                finally:
                    os.close(dir_fd)

    by_filename, invalid_dirs = _effective_staged_dropins(
        root, "steamvr.service", home_rel
    )
    for vdir, status in invalid_dirs:
        if status in _UNSAFE_STATUSES:
            unsafe_hit = True
            errors.append(
                {
                    "code": f"steamvr_env_dropin_dir_{status}",
                    "message": f"/{vdir}: unsafe symlink ({status})",
                }
            )
        else:
            errors.append(
                {
                    "code": "steamvr_env_dropin_dir_not_dir",
                    "message": f"/{vdir}: expected directory, got {status}",
                }
            )
    for name in seed_dropin_names:
        by_filename[name] = ("user_home", user_dropin_vdir, "user_config_dir")

    # 3. Inspect every effective drop-in in lexicographical filename order
    for name in sorted(by_filename):
        tier_name, vdir, orig_prov = by_filename[name]
        vpath = f"{vdir}/{name}"
        disp_path = _display_dropin_path(vdir, name, custom_dropin_idx)
        observed_sources.add(orig_prov)

        is_from_user_seed = orig_prov == "user_config_dir"
        if is_from_user_seed:
            assert user_config_dir is not None
            user_seed_dropin_seen = True
            skind, shost = _inspect_seed_entry_nofollow(user_config_dir, vpath)
            if skind == "symlink" or skind == "symlinked_parent":
                unsafe_hit = True
                discovered_files.append(
                    {
                        "path": disp_path,
                        "tier": tier_name,
                        "layer": "user_config_dir",
                        "status": "user_seed_dropin_symlink",
                    }
                )
                errors.append(
                    {
                        "code": "user_seed_dropin_symlink",
                        "message": f"{disp_path}: symlinks are disallowed for private user-config seed drop-ins.",
                    }
                )
                continue
            if skind != "file" or shost is None:
                st_code = "directory_decoy" if skind == "dir" else skind
                discovered_files.append(
                    {
                        "path": disp_path,
                        "tier": tier_name,
                        "layer": "user_config_dir",
                        "status": st_code,
                    }
                )
                errors.append(
                    {
                        "code": f"steamvr_env_dropin_{st_code}",
                        "message": f"{disp_path}: {st_code}",
                    }
                )
                continue
            raw, rerr = _read_regular_nofollow(shost, max_text_bytes)
            if raw is None:
                discovered_files.append(
                    {
                        "path": disp_path,
                        "tier": tier_name,
                        "layer": "user_config_dir",
                        "status": "unreadable",
                    }
                )
                errors.append(
                    {
                        "code": "steamvr_env_dropin_unreadable",
                        "message": f"{disp_path}: {rerr or 'unreadable'}",
                    }
                )
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = "\x00"
            if "\x00" in text:
                unsafe_hit = True
                errors.append(
                    {
                        "code": "user_steamvr_dropin_not_inert_env_only",
                        "message": f"{disp_path}: invalid text",
                    }
                )
                continue
        else:
            st_code, _, text = _read_staged_unit_file(root, vpath, max_text_bytes)
            if text is None:
                discovered_files.append(
                    {
                        "path": disp_path,
                        "tier": tier_name,
                        "layer": orig_prov,
                        "status": st_code,
                    }
                )
                if st_code != "masked":
                    unsafe_hit |= st_code in _UNSAFE_STATUSES
                    errors.append(
                        {
                            "code": f"steamvr_env_dropin_{st_code}",
                            "message": f"{disp_path}: {st_code}",
                        }
                    )
                continue
        parsed = parse_systemd_env_dropin(
            text, require_inert_env_only=is_from_user_seed
        )
        file_status = "ok"
        if not parsed["inert_env_only"]:
            file_status = "forbidden_directive"
        elif parsed["unsupported_features"]:
            file_status = "unsupported_override"
        file_rec: dict[str, Any] = {
            "path": disp_path,
            "tier": tier_name,
            "layer": orig_prov,
            "status": file_status,
            "defined_key_count": len(parsed["env"]),
            "recognized_keys": sorted(
                k
                for k in parsed["env"]
                if k in RECOMMENDED_STEAMVR_USER_ENV or k == SWAPCHAIN_LAYER_DISABLE_ENV
            ),
            "inert_env_only": parsed["inert_env_only"],
        }
        if not parsed["inert_env_only"]:
            unsafe_hit = True
            file_rec["violations"] = parsed["violations"]
            errors.append(
                {
                    "code": "user_steamvr_dropin_not_inert_env_only",
                    "message": f"{disp_path}: private seed drop-in must be strictly environment-only ("
                    + "; ".join(parsed["violations"])
                    + ")",
                }
            )
        elif parsed["unsupported_features"]:
            file_rec["unsupported_features"] = parsed["unsupported_features"]
            errors.append(
                {
                    "code": "steamvr_env_unsupported_override",
                    "message": f"{disp_path}: unsupported or ambiguous systemd environment syntax ("
                    + ", ".join(parsed["unsupported_features"])
                    + ").",
                }
            )
        discovered_files.append(file_rec)
        all_env_ops.extend(parsed["env_ops"])
        all_unset_ops.extend(parsed["unset_ops"])
        exec_start.extend(parsed["exec_start"])

    merged_env = apply_systemd_env_ops(
        all_env_ops, all_unset_ops, env_file_vars=env_file_vars
    )
    launch_status = winning_unit["status"] if winning_unit is not None else "missing"
    if launch_status == "ok":
        launch_status = _exec_start_status(root, exec_start)

    # 4. Evaluate merged Basalt + PICO 4 pacing environment (respecting pico4_slam.c defaults & canonical targets)
    env_errors: list[dict[str, str]] = []
    effective_basalt_summary: dict[str, str] = {}
    has_any_unit_or_dropin = bool(discovered_files) or winning_unit is not None

    if not has_any_unit_or_dropin and not errors:
        if not owner_steamvr_present and user_config_dir is None:
            return {
                "status": "absent_not_required_for_foss_stage",
                "user_seed_dropin_observed": False,
                "winning_unit": None,
                "launch_status": launch_status,
                "files": [],
                "effective_basalt_env": {},
                "effective_pacing_env": {},
                "effective_packaged_env": {},
                "observed_sources": [],
                "errors": [],
                "unsafe": False,
                "ready_for_owner_bringup": False,
            }
        env_errors.append(
            {
                "code": "active_steamvr_basalt_env_missing",
                "message": (
                    f"No steamvr.service.d/*.conf environment drop-in configures PICO4_SLAM_BACKEND=basalt "
                    f"(expected e.g. /{home_rel}/{STEAMVR_USER_ENV_DROPIN_REL}); without it, "
                    "driver_monado.so defaults to omitted proprietary stock SLAM (pico4-slamd)."
                ),
            }
        )
    else:
        backend = merged_env.get("PICO4_SLAM_BACKEND")
        if backend is None:
            env_errors.append(
                {
                    "code": "active_steamvr_basalt_env_missing",
                    "message": "Effective steamvr.service environment omits PICO4_SLAM_BACKEND=basalt.",
                }
            )
        elif backend != "basalt":
            effective_basalt_summary["PICO4_SLAM_BACKEND"] = "<overridden>"
            env_errors.append(
                {
                    "code": "active_steamvr_slam_backend_overridden",
                    "message": "Effective steamvr.service environment overrides PICO4_SLAM_BACKEND away from 'basalt'.",
                }
            )
        else:
            effective_basalt_summary["PICO4_SLAM_BACKEND"] = "basalt"

        # pico4_slam.c:82 default PICO4_SLAM=true (valid when omitted, never disabled/invalid)
        slam_flag = merged_env.get("PICO4_SLAM")
        if slam_flag is None:
            effective_basalt_summary["PICO4_SLAM"] = "<default:true>"
        else:
            norm_slam = slam_flag.strip().lower()
            if norm_slam in _TRUTHY_SLAM_VALUES:
                effective_basalt_summary["PICO4_SLAM"] = (
                    "1" if slam_flag == "1" else "<truthy>"
                )
            elif norm_slam in _FALSY_ENV_VALUES:
                effective_basalt_summary["PICO4_SLAM"] = "<disabled>"
                env_errors.append(
                    {
                        "code": "active_steamvr_slam_disabled",
                        "message": "Effective steamvr.service environment disables 6DoF SLAM via PICO4_SLAM.",
                    }
                )
            else:
                effective_basalt_summary["PICO4_SLAM"] = "<invalid>"
                env_errors.append(
                    {
                        "code": "active_steamvr_slam_invalid",
                        "message": "Effective steamvr.service environment sets an invalid PICO4_SLAM boolean value.",
                    }
                )

        # Pin VIT_SYSTEM_LIBRARY_PATH (required) and PICO4_SLAM_VIO_CONFIG (optional: pico4_slam.c:140 default)
        # to the exact canonical verified targets from inspect_basalt_slam()
        for env_key, default_vpath, canonical_expected, allow_omitted in (
            (
                "VIT_SYSTEM_LIBRARY_PATH",
                BASALT_SO_PATH,
                verified_basalt_so_vpath,
                False,
            ),
            (
                "PICO4_SLAM_VIO_CONFIG",
                BASALT_VIO_CONFIG_PATH,
                verified_vio_config_vpath,
                True,
            ),
        ):
            raw_val = merged_env.get(env_key)
            if raw_val is None:
                if allow_omitted:
                    if canonical_expected is not None:
                        effective_basalt_summary[env_key] = (
                            f"<default:/{default_vpath}>"
                        )
                    else:
                        env_errors.append(
                            {
                                "code": f"active_steamvr_{env_key.lower()}_unverified",
                                "message": f"Default /{default_vpath} for {env_key} failed FOSS verification.",
                            }
                        )
                else:
                    env_errors.append(
                        {
                            "code": "active_steamvr_basalt_env_missing",
                            "message": f"Effective steamvr.service environment omits {env_key}=/{default_vpath}.",
                        }
                    )
                continue
            if (
                not raw_val
                or not raw_val.startswith("/")
                or "\x00" in raw_val
                or "\\" in raw_val
                or ".." in raw_val.split("/")
            ):
                unsafe_hit = True
                effective_basalt_summary[env_key] = "<unsafe>"
                env_errors.append(
                    {
                        "code": f"active_steamvr_{env_key.lower()}_unsafe",
                        "message": f"Effective steamvr.service {env_key} is not a safe absolute path.",
                    }
                )
                continue
            norm_val = normalize_vpath(raw_val)
            tlk = root.resolve(norm_val)
            if tlk.status in _UNSAFE_STATUSES:
                unsafe_hit = True
                effective_basalt_summary[env_key] = "<unsafe>"
                env_errors.append(
                    {
                        "code": f"active_steamvr_{env_key.lower()}_{tlk.status}",
                        "message": f"Effective steamvr.service {env_key} resolves via unsafe symlink ({tlk.status}).",
                    }
                )
            elif tlk.status != "file" or tlk.resolved_vpath is None:
                effective_basalt_summary[env_key] = "<missing>"
                env_errors.append(
                    {
                        "code": f"active_steamvr_{env_key.lower()}_missing",
                        "message": f"Effective steamvr.service {env_key} target is absent ({tlk.status}).",
                    }
                )
            elif canonical_expected is None or tlk.resolved_vpath != canonical_expected:
                effective_basalt_summary[env_key] = "<mismatched>"
                env_errors.append(
                    {
                        "code": f"active_steamvr_{env_key.lower()}_mismatch",
                        "message": f"Effective steamvr.service {env_key} does not canonically resolve to the verified /{default_vpath} target.",
                    }
                )
            else:
                effective_basalt_summary[env_key] = (
                    f"/{default_vpath}"
                    if raw_val == f"/{default_vpath}"
                    else "<equivalent-link>"
                )

        missing_pacing = [
            k for k in RECOMMENDED_STEAMVR_PACING_ENV if k not in merged_env
        ]
        if missing_pacing:
            foss_warnings.append(
                {
                    "code": "steamvr_pacing_env_incomplete",
                    "message": "Effective steamvr.service environment omits reviewed PICO 4 pacing variable(s): "
                    + ", ".join(missing_pacing),
                }
            )
        disable_sc = merged_env.get(SWAPCHAIN_LAYER_DISABLE_ENV, "").strip().lower()
        if disable_sc and disable_sc not in _FALSY_ENV_VALUES:
            foss_warnings.append(
                {
                    "code": "swapchain_usage_layer_disabled_by_env",
                    "message": f"Effective steamvr.service environment sets {SWAPCHAIN_LAYER_DISABLE_ENV}, disabling the PICO 4 swapchain layer.",
                }
            )

    if owner_steamvr_present:
        if launch_status == "missing":
            errors.append(
                {
                    "code": "steamvr_service_missing",
                    "message": "No staged steamvr.service in the supported user-unit paths.",
                }
            )
        elif (
            winning_unit is not None
            and winning_unit["status"] == "ok"
            and launch_status != "ok"
        ):
            errors.append(
                {
                    "code": f"steamvr_service_{launch_status}",
                    "message": f"Effective steamvr.service: {launch_status}.",
                }
            )
    all_errors = [*errors, *env_errors]
    status = (
        all_errors[0]["code"]
        if all_errors
        else ("ok" if has_any_unit_or_dropin else "missing")
    )
    return {
        "status": status,
        "user_seed_dropin_observed": user_seed_dropin_seen,
        "winning_unit": winning_unit,
        "launch_status": launch_status,
        "files": discovered_files,
        "effective_basalt_env": effective_basalt_summary,
        "effective_pacing_env": {
            k: (
                merged_env[k]
                if merged_env[k] == RECOMMENDED_STEAMVR_PACING_ENV[k]
                else "<custom>"
            )
            for k in RECOMMENDED_STEAMVR_PACING_ENV
            if k in merged_env
        },
        "effective_packaged_env": (
            summarize_packaged_env(merged_env) if env_file_vars and not errors else {}
        ),
        "observed_sources": sorted(observed_sources),
        "errors": all_errors,
        "unsafe": unsafe_hit,
        "ready_for_owner_bringup": status == "ok",
    }


def inspect_active_user_handoff(
    root: TwoLayerRoot,
    home_root: TwoLayerRoot,
    *,
    normalize_vpath: Callable[[str], str],
    contract: SteamVRContract,
    user_config_dir: Path | None,
    home_rel: str,
    max_text_bytes: int,
    owner_steamvr_present: bool,
    verified_basalt_so_vpath: str | None,
    verified_vio_config_vpath: str | None,
    owner_gaps: list[dict[str, str]],
    foss_errors: list[dict[str, str]],
    foss_warnings: list[dict[str, str]],
) -> ActiveUserReport:
    """Validate active effective SteamVR user config separately from ``/usr/share/pico4/*`` templates."""
    vrpath_vpath = f"{home_rel}/.config/openvr/openvrpaths.vrpath"
    default_cfg_dir_vpath = f"{home_rel}/.local/share/Steam/config"
    default_log_dir_vpath = f"{home_rel}/.local/share/Steam/logs"
    default_vrset_vpath = f"{default_cfg_dir_vpath}/steamvr.vrsettings"

    dropin_report = _validate_steamvr_env_dropins(
        root,
        home_root,
        normalize_vpath=normalize_vpath,
        user_config_dir=user_config_dir,
        home_rel=home_rel,
        max_text_bytes=max_text_bytes,
        owner_steamvr_present=owner_steamvr_present,
        verified_basalt_so_vpath=verified_basalt_so_vpath,
        verified_vio_config_vpath=verified_vio_config_vpath,
        foss_warnings=foss_warnings,
    )

    vrpath_entry = _inspect_vpath_entry(home_root, vrpath_vpath)
    default_vrset_entry = _inspect_vpath_entry(home_root, default_vrset_vpath)
    default_log_entry = _inspect_vpath_entry(home_root, default_log_dir_vpath)
    default_log_outside_home = default_log_entry[
        "resolved"
    ].status == "dir" and not _is_within_vdir(
        default_log_entry["resolved"].resolved_vpath or "", home_rel
    )
    steam_entries = {
        nm: _inspect_vpath_entry(home_root, f"{home_rel}/.steam/{nm}")
        for nm in ("steam", "root")
    }
    any_user_artifact = (
        vrpath_entry["present"]
        or default_vrset_entry["present"]
        or default_log_entry["unsafe"]
        or default_log_outside_home
        or any(se["present"] for se in steam_entries.values())
        or dropin_report["winning_unit"] is not None
        or bool(dropin_report["files"])
        or bool(dropin_report["errors"])
    )

    if not owner_steamvr_present and user_config_dir is None and not any_user_artifact:
        return {
            "status": "absent_not_required_for_foss_stage",
            "source_mode": "base_root_only",
            "user_home_rel": home_rel,
            "mixed_base_and_seed": False,
            "observed_sources": [],
            "ready_for_owner_bringup": False,
            "blocking": False,
            "openvrpaths": {"path": f"/{vrpath_vpath}", "status": "missing"},
            "steamvr_vrsettings": {
                "path": f"/{default_vrset_vpath}",
                "status": "missing",
                "config_dir_overridden": False,
            },
            "steam_logs_dir": {
                "path": f"/{default_log_dir_vpath}",
                "status": "missing",
            },
            "steam_symlinks": {},
            "steamvr_env_dropins": dropin_report,
            "errors": [],
        }

    active_errors: list[dict[str, str]] = []
    observed_sources: set[str] = set(dropin_report.get("observed_sources") or [])
    unsafe_hit = bool(dropin_report.get("unsafe"))

    def _read_active_file(
        vpath: str, disp_path: str, code_prefix: str
    ) -> tuple[bytes | None, str | None, str]:
        nonlocal unsafe_hit
        if user_config_dir is not None:
            skind, shost = _inspect_seed_entry_nofollow(user_config_dir, vpath)
            if skind == "symlinked_parent":
                unsafe_hit = True
                observed_sources.add("user_config_dir")
                active_errors.append(
                    {
                        "code": "user_seed_symlinked_parent",
                        "message": f"{disp_path}: symlinked parent disallowed in private user-config seed.",
                    }
                )
                return None, "user_config_dir", "user_seed_symlinked_parent"
            if skind == "symlink":
                unsafe_hit = True
                observed_sources.add("user_config_dir")
                active_errors.append(
                    {
                        "code": f"{code_prefix}_seed_symlink",
                        "message": f"{disp_path}: symlink disallowed for config file in private user-config seed.",
                    }
                )
                return None, "user_config_dir", "user_seed_config_symlink"
            if skind == "file" and shost is not None:
                observed_sources.add("user_config_dir")
                data, _ = _read_regular_nofollow(shost, max_text_bytes)
                if data is None:
                    active_errors.append(
                        {
                            "code": f"{code_prefix}_unreadable",
                            "message": f"{disp_path}: unreadable",
                        }
                    )
                    return None, "user_config_dir", "unreadable"
                return data, "user_config_dir", "file"
            if skind not in ("absent",):
                st_c = "directory_decoy" if skind == "dir" else skind
                observed_sources.add("user_config_dir")
                active_errors.append(
                    {"code": f"{code_prefix}_{st_c}", "message": f"{disp_path}: {st_c}"}
                )
                return None, "user_config_dir", st_c

        entry = _inspect_vpath_entry(root, vpath)
        if entry["present"]:
            observed_sources.add(
                entry["raw_layer"] or entry["resolved"].layer or "base_root"
            )
        data, lk, _ = root.read_bytes(vpath, max_bytes=max_text_bytes)
        if data is None:
            st_c = "directory_decoy" if lk.status == "dir" else lk.status
            if st_c in _UNSAFE_STATUSES:
                unsafe_hit = True
            active_errors.append(
                {"code": f"{code_prefix}_{st_c}", "message": f"{disp_path}: {st_c}"}
            )
            return None, entry["raw_layer"] or lk.layer, st_c
        return data, entry["raw_layer"] or lk.layer, "file"

    # 1. Active openvrpaths.vrpath
    effective_cfg_dir_vpath = default_cfg_dir_vpath
    effective_log_dir_vpath = default_log_dir_vpath
    config_dir_overridden = False
    vrpath_raw, vrpath_src, vrpath_st = _read_active_file(
        vrpath_vpath, f"/{vrpath_vpath}", "active_openvrpaths"
    )
    vrpath_report: dict[str, Any] = {
        "path": f"/{vrpath_vpath}",
        "status": vrpath_st,
        "layer": vrpath_src,
    }
    vrpath_ok = False
    if vrpath_raw is not None:
        try:
            vrpath_doc = json.loads(vrpath_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            vrpath_report["status"] = "malformed_json"
            active_errors.append(
                {
                    "code": "active_openvrpaths_malformed_json",
                    "message": f"Active /{vrpath_vpath} contains malformed JSON.",
                }
            )
        else:
            vp_errs = contract.validate_openvrpaths(vrpath_doc, require_user_dirs=True)
            if vp_errs:
                vrpath_report["status"] = "invalid"
                vrpath_report["contract_errors"] = vp_errs
                active_errors.append(
                    {
                        "code": "active_openvrpaths_invalid",
                        "message": f"Active /{vrpath_vpath}: " + "; ".join(vp_errs),
                    }
                )
            else:
                cfg_norm = normalize_vpath(vrpath_doc["config"][0])
                log_norm = normalize_vpath(vrpath_doc["log"][0])
                home_prefix = home_rel + "/"
                if not cfg_norm.startswith(home_prefix):
                    unsafe_hit = True
                    vrpath_report["status"] = "config_path_outside_user_home"
                    active_errors.append(
                        {
                            "code": "active_openvrpaths_config_outside_home",
                            "message": f"Active /{vrpath_vpath} config path escapes /{home_rel}/.",
                        }
                    )
                elif not log_norm.startswith(home_prefix):
                    unsafe_hit = True
                    vrpath_report["status"] = "log_path_outside_user_home"
                    active_errors.append(
                        {
                            "code": "active_openvrpaths_log_outside_home",
                            "message": f"Active /{vrpath_vpath} log path escapes /{home_rel}/.",
                        }
                    )
                else:
                    effective_cfg_dir_vpath = cfg_norm
                    effective_log_dir_vpath = log_norm
                    config_dir_overridden = (
                        effective_cfg_dir_vpath != default_cfg_dir_vpath
                    )
                    vrpath_report.update(
                        status="ok",
                        effective_config_dir_is_default=not config_dir_overridden,
                        effective_log_dir_is_default=(
                            effective_log_dir_vpath == default_log_dir_vpath
                        ),
                    )
                    vrpath_ok = True

    # 2. Effective active steamvr.vrsettings (following openvrpaths config[0])
    effective_vrset_vpath = f"{effective_cfg_dir_vpath}/steamvr.vrsettings"
    vrset_disp_path = (
        f"/{effective_vrset_vpath}"
        if not config_dir_overridden
        else f"/{home_rel}/<overridden-config>/steamvr.vrsettings"
    )
    vrset_raw, vrset_src, vrset_st = _read_active_file(
        effective_vrset_vpath, vrset_disp_path, "active_steamvr_settings"
    )
    vrset_report: dict[str, Any] = {
        "path": vrset_disp_path,
        "status": vrset_st,
        "layer": vrset_src,
        "config_dir_overridden": config_dir_overridden,
    }
    vrset_ok = False
    if vrset_raw is not None:
        try:
            vrset_doc = json.loads(vrset_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            vrset_report["status"] = "malformed_json"
            active_errors.append(
                {
                    "code": "active_steamvr_settings_malformed_json",
                    "message": f"Active effective SteamVR settings ({vrset_disp_path}) contains malformed JSON.",
                }
            )
        else:
            vs_errs = contract.validate_steamvr_settings(
                vrset_doc, require_runtime_flags=True
            )
            if vs_errs:
                vrset_report["status"] = (
                    "overridden_invalid" if config_dir_overridden else "invalid"
                )
                vrset_report["contract_errors"] = vs_errs
                active_errors.append(
                    {
                        "code": "active_steamvr_settings_invalid",
                        "message": f"Active effective SteamVR settings ({vrset_disp_path}): "
                        + "; ".join(vs_errs),
                    }
                )
            else:
                vrset_report["status"] = "ok"
                vrset_ok = True

    # 3. Effective Steam logs directory
    log_display_path = (
        f"/{default_log_dir_vpath}"
        if effective_log_dir_vpath == default_log_dir_vpath
        else f"/{home_rel}/<overridden-log-dir>"
    )
    seed_log_kind = (
        _inspect_seed_entry_nofollow(user_config_dir, effective_log_dir_vpath)[0]
        if user_config_dir is not None
        else "absent"
    )
    if seed_log_kind == "symlinked_parent":
        unsafe_hit = True
        observed_sources.add("user_config_dir")
        log_report: dict[str, Any] = {
            "path": log_display_path,
            "status": "user_seed_symlinked_parent",
            "layer": "user_config_dir",
        }
        active_errors.append(
            {
                "code": "user_seed_symlinked_parent",
                "message": f"{log_display_path}: symlinked parent disallowed in private user-config seed.",
            }
        )
    elif seed_log_kind == "symlink":
        unsafe_hit = True
        observed_sources.add("user_config_dir")
        log_report = {
            "path": log_display_path,
            "status": "user_seed_logs_symlink",
            "layer": "user_config_dir",
        }
        active_errors.append(
            {
                "code": "active_steam_logs_seed_symlink",
                "message": f"{log_display_path}: symlink disallowed for Steam logs directory in private user-config seed.",
            }
        )
    elif seed_log_kind in ("file", "special", "non_dir_parent"):
        observed_sources.add("user_config_dir")
        log_report = {
            "path": log_display_path,
            "status": seed_log_kind,
            "layer": "user_config_dir",
        }
        active_errors.append(
            {
                "code": "active_steam_logs_not_dir",
                "message": f"Active Steam logs path {log_display_path} is not a directory ({seed_log_kind}).",
            }
        )
    else:
        log_lk = home_root.resolve(effective_log_dir_vpath)
        log_report = {
            "path": log_display_path,
            "status": log_lk.status,
            "layer": log_lk.layer,
        }
        if log_lk.layer:
            observed_sources.add(log_lk.layer)
        if log_lk.status in _UNSAFE_STATUSES:
            unsafe_hit = True
            active_errors.append(
                {
                    "code": f"active_steam_logs_{log_lk.status}",
                    "message": f"Active Steam logs path {log_display_path}: unsafe symlink ({log_lk.status})",
                }
            )
        elif log_lk.status == "missing":
            foss_warnings.append(
                {
                    "code": "active_steam_logs_dir_missing",
                    "message": f"Steam logs directory {log_display_path} is absent (expected by openvrpaths.vrpath).",
                }
            )
        elif log_lk.status != "dir":
            active_errors.append(
                {
                    "code": "active_steam_logs_not_dir",
                    "message": f"Active Steam logs path {log_display_path} is not a directory ({log_lk.status}).",
                }
            )
        elif log_lk.resolved_vpath is None or not _is_within_vdir(
            log_lk.resolved_vpath, home_rel
        ):
            unsafe_hit = True
            log_report["status"] = "outside_user_home"
            active_errors.append(
                {
                    "code": "active_steam_logs_outside_home",
                    "message": f"Active Steam logs path {log_display_path} resolves outside /{home_rel}/.",
                }
            )

    # 4. .steam/{steam,root} symlinks
    expected_steam_dir_vpath = f"{home_rel}/.local/share/Steam"
    steam_symlinks_report: dict[str, dict[str, Any]] = {}
    missing_steam_links: list[str] = []
    for link_name in ("steam", "root"):
        lvpath = f"{home_rel}/.steam/{link_name}"
        if (
            user_config_dir is not None
            and _inspect_seed_entry_nofollow(user_config_dir, lvpath)[0]
            == "symlinked_parent"
        ):
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": "user_seed_symlinked_parent",
                "layer": "user_config_dir",
            }
            active_errors.append(
                {
                    "code": "user_seed_symlinked_parent",
                    "message": f"/{lvpath}: symlinked parent disallowed in private user-config seed.",
                }
            )
            continue
        s_entry = _inspect_vpath_entry(home_root, lvpath)
        raw_layer = s_entry["raw_layer"]
        raw_tgt = s_entry["raw_target"]
        raw_kind = s_entry["raw_kind"]
        res = s_entry["resolved"]
        if raw_layer:
            observed_sources.add(raw_layer)
        if res.layer:
            observed_sources.add(res.layer)
        if s_entry["unsafe"]:
            unsafe_hit = True
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": s_entry["status"],
                "layer": raw_layer,
            }
            active_errors.append(
                {
                    "code": f"active_steam_symlink_{link_name}_{s_entry['status']}",
                    "message": f"/{lvpath}: unsafe symlink ({s_entry['status']})",
                }
            )
        elif not s_entry["present"]:
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": "missing",
            }
            missing_steam_links.append(f"/{lvpath}")
        elif s_entry["parent_status"] != "dir":
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": f"parent_{s_entry['parent_status']}",
                "layer": raw_layer,
            }
            active_errors.append(
                {
                    "code": f"active_steam_symlink_{link_name}_parent_{s_entry['parent_status']}",
                    "message": f"/{lvpath}: parent directory invalid ({s_entry['parent_status']}).",
                }
            )
        elif raw_kind != "symlink":
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": f"not_symlink_{raw_kind}",
                "layer": raw_layer,
            }
            active_errors.append(
                {
                    "code": f"active_steam_symlink_{link_name}_not_symlink",
                    "message": f"/{lvpath} should be a symlink to {_STEAM_LINK_REL_TARGET} (got {raw_kind}).",
                }
            )
        elif res.status != "dir" or res.resolved_vpath != expected_steam_dir_vpath:
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": "unexpected_target",
                "layer": raw_layer,
            }
            active_errors.append(
                {
                    "code": f"active_steam_symlink_{link_name}_unexpected_target",
                    "message": f"/{lvpath} does not resolve to /{expected_steam_dir_vpath} (status={res.status}).",
                }
            )
        else:
            steam_symlinks_report[link_name] = {
                "path": f"/{lvpath}",
                "status": "ok",
                "layer": raw_layer,
                "is_relative": raw_tgt is not None and not raw_tgt.startswith("/"),
            }
    if missing_steam_links:
        foss_warnings.append(
            {
                "code": "active_steam_symlinks_missing",
                "message": "Steam compatibility symlink(s) absent (recommended -> ../.local/share/Steam): "
                + ", ".join(missing_steam_links),
            }
        )

    mixed_base_and_seed = (
        user_config_dir is not None
        and "user_config_dir" in observed_sources
        and any(s != "user_config_dir" for s in observed_sources)
    )
    if mixed_base_and_seed:
        foss_warnings.append(
            {
                "code": "active_user_config_mixed_base_and_seed",
                "message": "Active user SteamVR evaluation combined base/system unit or home files with --user-config-dir ("
                + ", ".join(sorted(observed_sources))
                + ").",
            }
        )

    all_active_errors = [*active_errors, *dropin_report["errors"]]
    ready = (
        vrpath_ok
        and vrset_ok
        and not all_active_errors
        and dropin_report["ready_for_owner_bringup"]
    )

    if ready:
        overall_user_status = "ok"
    elif unsafe_hit:
        overall_user_status = "unsafe"
    elif (
        not vrpath_ok
        and vrpath_report["status"] == "missing"
        and not vrset_ok
        and vrset_report["status"] == "missing"
    ):
        overall_user_status = "missing"
    elif config_dir_overridden and not vrset_ok:
        overall_user_status = "overridden_invalid"
    elif vrpath_ok and vrset_ok and not dropin_report["ready_for_owner_bringup"]:
        overall_user_status = dropin_report["status"]
    else:
        overall_user_status = "invalid"

    blocking = False
    if not ready:
        if unsafe_hit:
            blocking = True
            foss_errors.extend(all_active_errors)
        elif owner_steamvr_present or user_config_dir is not None:
            blocking = True
            owner_gaps.extend(all_active_errors)
        else:
            owner_gaps.extend(all_active_errors)
            foss_warnings.extend(all_active_errors)

    return {
        "status": overall_user_status,
        "source_mode": "user_config_dir_overlay"
        if user_config_dir is not None
        else "base_root_only",
        "user_home_rel": home_rel,
        "mixed_base_and_seed": mixed_base_and_seed,
        "observed_sources": sorted(observed_sources),
        "ready_for_owner_bringup": ready,
        "blocking": blocking,
        "openvrpaths": vrpath_report,
        "steamvr_vrsettings": vrset_report,
        "steam_logs_dir": log_report,
        "steam_symlinks": steam_symlinks_report,
        "steamvr_env_dropins": dropin_report,
        "errors": all_active_errors,
    }
