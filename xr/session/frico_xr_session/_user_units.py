# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Effective staged systemd user-unit and drop-in lookup."""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import TypedDict

from ._paths import _UNSAFE_PATH_STATUSES as _UNSAFE_STATUSES
from ._paths import TwoLayerRoot, _inspect_seed_entry_nofollow, _inspect_vpath_entry
from ._systemd_env import (
    EXPECTED_GAMESCOPE_DROPIN_ENV,
    PACKAGED_DECKARD_MESAVARS_ENV,
    PACKAGED_DECKARD_MESAVARS_PATH,
    PACKAGED_GAMESCOPE_SERVICE_PIN,
    PACKAGED_GAMESCOPE_SUPPORT_PINS,
    PACKAGED_GAMESCOPE_TARGET_PIN,
    _tokenize_systemd_env_rhs,
    apply_systemd_env_ops,
    parse_systemd_env_dropin,
    summarize_packaged_env,
    verify_pinned_base_file,
)


class _UnitLocation(TypedDict):
    path: str
    tier: str
    layer: str | None
    status: str


class PackagedEnvFileReport(TypedDict, total=False):
    path: str
    status: str
    target_status: str
    support_files: dict[str, str]


class EffectiveUnit(_UnitLocation, total=False):
    unsupported_features: list[str]
    packaged_env_file: PackagedEnvFileReport


class GamescopeLaunch(TypedDict):
    status: str
    unsafe: bool
    service: EffectiveUnit | None
    target: EffectiveUnit | None
    effective_packaged_env: dict[str, str]


def _user_unit_dirs(home_rel: str) -> tuple[tuple[str, str], ...]:
    return (
        ("system_lib", "usr/lib/systemd/user"),
        ("system_etc", "etc/systemd/user"),
        ("user_home", f"{home_rel}/.config/systemd/user"),
    )


def _read_staged_unit_file(
    root: TwoLayerRoot, vpath: str, max_text_bytes: int
) -> tuple[str, str | None, str | None]:
    entry = _inspect_vpath_entry(root, vpath)
    layer = entry["raw_layer"] or entry["resolved"].layer
    if not entry["present"]:
        return "missing", layer, None
    if entry["unsafe"]:
        return entry["status"], layer, None
    if entry["is_devnull_mask"]:
        return "masked", layer, None
    if entry["parent_status"] != "dir":
        return "non_directory_parent", layer, None
    raw, lookup, _ = root.read_bytes(vpath, max_bytes=max_text_bytes)
    if raw is None:
        status = {"dir": "directory_decoy", "file": "unreadable"}.get(
            lookup.status, lookup.status
        )
        return status, layer, None
    if not raw:
        return "masked", layer, None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "malformed", layer, None
    if "\x00" in text:
        return "malformed", layer, None
    return "ok", layer, text


def _read_effective_user_unit(
    root: TwoLayerRoot, unit: str, home_rel: str, max_text_bytes: int
) -> tuple[EffectiveUnit | None, str | None]:
    for tier, directory in reversed(_user_unit_dirs(home_rel)):
        vpath = f"{directory}/{unit}"
        status, layer, text = _read_staged_unit_file(root, vpath, max_text_bytes)
        if status != "missing":
            return {
                "path": f"/{vpath}",
                "tier": tier,
                "layer": layer,
                "status": status,
            }, text
    return None, None


def _effective_staged_dropins(
    root: TwoLayerRoot, unit: str, home_rel: str
) -> tuple[dict[str, tuple[str, str, str]], list[tuple[str, str]]]:
    by_filename: dict[str, tuple[str, str, str]] = {}
    invalid_dirs: list[tuple[str, str]] = []
    for tier, directory in _user_unit_dirs(home_rel):
        vdir = f"{directory}/{unit}.d"
        lookup = root.resolve(vdir)
        if lookup.status == "dir":
            for name in root.list_merged_dir(vdir):
                if name.endswith(".conf"):
                    layer, _, _ = root.lstat_link_raw(
                        f"{lookup.resolved_vpath or vdir}/{name}"
                    )
                    by_filename[name] = (
                        tier,
                        vdir,
                        layer or lookup.layer or "base_root",
                    )
        elif lookup.status != "missing":
            invalid_dirs.append((vdir, lookup.status))
    return by_filename, invalid_dirs


def _exec_start_status(root: TwoLayerRoot, assignments: list[str]) -> str:
    """Check effective direct ExecStart entries without running or disclosing their commands."""
    commands: list[str] = []
    for rhs in assignments:
        if rhs:
            commands.append(rhs)
        else:
            commands.clear()
    if not commands:
        return "missing_exec_start"
    for command in commands:
        # The first item must be statically resolvable; argument expansion and wrappers
        # are outside this offline check.
        invocation = command.lstrip("-@:+!")
        tokens, error = _tokenize_systemd_env_rhs(invocation)
        quoted_empty = invocation.startswith(('"" ', "'' ")) or invocation in (
            '""',
            "''",
        )
        if error or not tokens or quoted_empty or ";" in tokens:
            return "invalid_exec_start"
        executable = tokens[0]
        if any(c in executable for c in "\\$%|;") or any(
            p in (".", "..") for p in executable.split("/")
        ):
            return "invalid_exec_start"
        if executable.startswith("/"):
            candidates = (executable,)
        elif "/" not in executable:
            candidates = tuple(
                f"{d}/{executable}"
                for d in ("/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin")
            )
        else:
            return "invalid_exec_start"
        for candidate in candidates:
            lookup = root.resolve(candidate)
            if lookup.status == "missing":
                continue
            if lookup.status != "file" or lookup.host_path is None:
                return "unusable_exec_start"
            try:
                st = os.lstat(lookup.host_path)
            except OSError:
                return "unusable_exec_start"
            if (
                not stat.S_ISREG(st.st_mode)
                or not (st.st_mode & 0o111)
                or not st.st_size
            ):
                return "unusable_exec_start"
            break
        else:
            return "unusable_exec_start"
    return "ok"


_EXTRA_HIGH_PRECEDENCE_USER_UNIT_DIRS: tuple[str, ...] = (
    "etc/xdg/systemd/user",
    "usr/local/lib/systemd/user",
)


def _verify_packaged_gamescope_target(
    root: TwoLayerRoot,
    target: EffectiveUnit | None,
    *,
    home_rel: str,
    max_text_bytes: int,
) -> tuple[str, list[str]]:
    """Require the exact effective vendor base ``gamescope-session.target`` for packaged Gamescope."""
    target_failures: list[str] = []

    # Reject masks/overrides in additional higher-precedence systemd user-unit tiers.
    for extra_dir in _EXTRA_HIGH_PRECEDENCE_USER_UNIT_DIRS:
        extra_status, _, _ = _read_staged_unit_file(
            root, f"{extra_dir}/gamescope-session.target", max_text_bytes
        )
        if extra_status in _UNSAFE_STATUSES:
            target_failures.append(extra_status)
        elif extra_status == "masked":
            target_failures.append("packaged_target_masked")
        elif extra_status == "ok":
            target_failures.append("packaged_target_overridden")
        elif extra_status != "missing":
            target_failures.append(f"packaged_target_{extra_status}")

    if target is None:
        target_failures.append("packaged_target_missing")
    elif target["status"] in _UNSAFE_STATUSES:
        target_failures.append(target["status"])
    elif target["status"] == "masked":
        target_failures.append("packaged_target_masked")
    elif target["status"] != "ok":
        target_failures.append(f"packaged_target_{target['status']}")
    elif target["tier"] != "system_lib":
        target_failures.append("packaged_target_overridden")
    elif target["layer"] != "base_root":
        target_failures.append("packaged_target_shadowed")
    else:
        pin_status = verify_pinned_base_file(root, PACKAGED_GAMESCOPE_TARGET_PIN)
        if pin_status != "matched":
            target_failures.append(
                pin_status
                if pin_status in _UNSAFE_STATUSES
                else f"packaged_target_{pin_status}"
            )

    # Reject invalid or active competing drop-ins on the target (unit-specific and broad).
    for dropin_unit in ("gamescope-session.target", "gamescope-.target", "target"):
        dropins, invalid_dirs = _effective_staged_dropins(root, dropin_unit, home_rel)
        for _, dir_status in invalid_dirs:
            target_failures.append(
                dir_status
                if dir_status in _UNSAFE_STATUSES
                else f"packaged_target_dropin_{dir_status}"
            )
        for name in sorted(dropins):
            _, vdir, _ = dropins[name]
            file_status, _, _ = _read_staged_unit_file(
                root, f"{vdir}/{name}", max_text_bytes
            )
            if file_status in _UNSAFE_STATUSES:
                target_failures.append(file_status)
            elif file_status == "ok":
                target_failures.append("packaged_target_dropin_conflict")
            elif file_status != "masked":
                target_failures.append(f"packaged_target_dropin_{file_status}")
        for extra_dir in _EXTRA_HIGH_PRECEDENCE_USER_UNIT_DIRS:
            vdir = f"{extra_dir}/{dropin_unit}.d"
            lookup = root.resolve(vdir)
            if lookup.status in _UNSAFE_STATUSES:
                target_failures.append(lookup.status)
            elif lookup.status == "dir":
                for name in root.list_merged_dir(vdir):
                    if not name.endswith(".conf"):
                        continue
                    file_status, _, _ = _read_staged_unit_file(
                        root, f"{vdir}/{name}", max_text_bytes
                    )
                    if file_status in _UNSAFE_STATUSES:
                        target_failures.append(file_status)
                    elif file_status == "ok":
                        target_failures.append("packaged_target_dropin_conflict")
                    elif file_status != "masked":
                        target_failures.append(f"packaged_target_dropin_{file_status}")
            elif lookup.status != "missing":
                target_failures.append(f"packaged_target_dropin_{lookup.status}")

    return ("matched" if not target_failures else target_failures[0]), target_failures


def inspect_gamescope_launch_units(
    root: TwoLayerRoot,
    *,
    home_rel: str,
    user_config_dir: Path | None,
    max_text_bytes: int,
) -> GamescopeLaunch:
    unit = "gamescope-session.service"
    service, text = _read_effective_user_unit(root, unit, home_rel, max_text_bytes)
    target, _ = _read_effective_user_unit(
        root, "gamescope-session.target", home_rel, max_text_bytes
    )
    status = service["status"] if service else "missing"
    packaged_unit_matched = (
        service is not None
        and text is not None
        and service["tier"] == "system_lib"
        and service["layer"] == "base_root"
        and verify_pinned_base_file(root, PACKAGED_GAMESCOPE_SERVICE_PIN) == "matched"
    )
    parsed = (
        parse_systemd_env_dropin(
            text, allow_packaged_mesavars_env_file=packaged_unit_matched
        )
        if text is not None
        else None
    )
    commands = list(parsed["exec_start"]) if parsed is not None else []
    all_env_ops = list(parsed["env_ops"]) if parsed is not None else []
    all_unset_ops = list(parsed["unset_ops"]) if parsed is not None else []
    unsupported = bool(parsed and parsed["unsupported_features"])
    packaged_env_file = parsed["packaged_env_file"] if parsed is not None else None
    dropins, invalid_dirs = _effective_staged_dropins(root, unit, home_rel)
    failures = [dir_status for _, dir_status in invalid_dirs]
    packaged_env_file_vars: tuple[tuple[str, str], ...] = ()
    if packaged_env_file is not None:
        support_statuses: dict[str, str] = {}
        support_failures: list[str] = []
        for pin in PACKAGED_GAMESCOPE_SUPPORT_PINS:
            pin_status = verify_pinned_base_file(root, pin)
            support_statuses[f"/{pin.vpath}"] = pin_status
            if pin_status != "matched":
                support_failures.append(pin_status)
                failures.append(
                    pin_status
                    if pin_status in _UNSAFE_STATUSES
                    else f"packaged_support_{pin_status}"
                )
        target_status, target_failures = _verify_packaged_gamescope_target(
            root,
            target,
            home_rel=home_rel,
            max_text_bytes=max_text_bytes,
        )
        failures.extend(target_failures)
        if not support_failures and not target_failures and not unsupported:
            packaged_env_file_vars = PACKAGED_DECKARD_MESAVARS_ENV
        if service is not None:
            service["packaged_env_file"] = {
                "path": PACKAGED_DECKARD_MESAVARS_PATH,
                "status": (
                    "matched"
                    if not support_failures and not target_failures
                    else (
                        support_failures[0] if support_failures else target_failures[0]
                    )
                ),
                "target_status": target_status,
                "support_files": support_statuses,
            }
    for name in sorted(dropins):
        _, vdir, _ = dropins[name]
        file_status, _, dropin = _read_staged_unit_file(
            root, f"{vdir}/{name}", max_text_bytes
        )
        if dropin is None:
            if file_status != "masked":
                failures.append(file_status)
            continue
        parsed_dropin = parse_systemd_env_dropin(dropin)
        unsupported |= bool(parsed_dropin["unsupported_features"])
        all_env_ops.extend(parsed_dropin["env_ops"])
        all_unset_ops.extend(parsed_dropin["unset_ops"])
        commands.extend(parsed_dropin["exec_start"])

    merged_env = apply_systemd_env_ops(
        all_env_ops, all_unset_ops, env_file_vars=packaged_env_file_vars
    )
    unsafe_status = next(
        (failure for failure in (status, *failures) if failure in _UNSAFE_STATUSES),
        None,
    )
    if user_config_dir is not None:
        home_user_dir = f"{home_rel}/.config/systemd/user"
        home_unit = f"{home_user_dir}/{unit}"
        seed_paths: tuple[str, ...] = (home_unit, home_unit + ".d")
        if packaged_env_file is not None:
            seed_paths = (
                *seed_paths,
                f"{home_user_dir}/gamescope-session.target",
                f"{home_user_dir}/gamescope-session.target.d",
                f"{home_user_dir}/gamescope-.target.d",
                f"{home_user_dir}/target.d",
            )
        if any(
            _inspect_seed_entry_nofollow(user_config_dir, path)[0] != "absent"
            for path in seed_paths
        ):
            status = "seed_override_forbidden"
    if unsafe_status is not None:
        status = unsafe_status
    elif status == "ok":
        if failures:
            status = failures[0]
        elif unsupported:
            status = "unsupported_override"
        else:
            status = _exec_start_status(root, commands)
            if status == "ok" and any(
                merged_env.get(key) != val
                for key, val in EXPECTED_GAMESCOPE_DROPIN_ENV.items()
            ):
                status = "env_mismatch"
    return {
        "status": status,
        "unsafe": unsafe_status is not None,
        "service": service,
        "target": target,
        "effective_packaged_env": (
            summarize_packaged_env(merged_env)
            if packaged_env_file_vars and not unsupported and status == "ok"
            else {}
        ),
    }
