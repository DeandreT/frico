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
from ._systemd_env import _tokenize_systemd_env_rhs, parse_systemd_env_dropin


class _UnitLocation(TypedDict):
    path: str
    tier: str
    layer: str | None
    status: str


class EffectiveUnit(_UnitLocation, total=False):
    unsupported_features: list[str]


class GamescopeLaunch(TypedDict):
    status: str
    unsafe: bool
    service: EffectiveUnit | None
    target: EffectiveUnit | None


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
    parsed = parse_systemd_env_dropin(text) if text is not None else None
    commands = parsed["exec_start"] if parsed is not None else []
    unsupported = bool(parsed and parsed["unsupported_features"])
    dropins, invalid_dirs = _effective_staged_dropins(root, unit, home_rel)
    failures = [dir_status for _, dir_status in invalid_dirs]
    for name in sorted(dropins):
        _, vdir, _ = dropins[name]
        file_status, _, dropin = _read_staged_unit_file(
            root, f"{vdir}/{name}", max_text_bytes
        )
        if dropin is None:
            if file_status != "masked":
                failures.append(file_status)
            continue
        parsed = parse_systemd_env_dropin(dropin)
        unsupported |= bool(parsed["unsupported_features"])
        commands.extend(parsed["exec_start"])

    unsafe_status = next(
        (failure for failure in (status, *failures) if failure in _UNSAFE_STATUSES),
        None,
    )
    if user_config_dir is not None:
        home_unit = f"{home_rel}/.config/systemd/user/{unit}"
        if any(
            _inspect_seed_entry_nofollow(user_config_dir, path)[0] != "absent"
            for path in (home_unit, home_unit + ".d")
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
    return {
        "status": status,
        "unsafe": unsafe_status is not None,
        "service": service,
        "target": target,
    }
