# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""PICO 4 SteamVR handoff audit checks and inert systemd environment drop-in helpers.

Reuses ``TwoLayerRoot`` from ``inspector.py`` rather than duplicating virtual root
traversal, and provides a single shared systemd ``[Service]`` environment parser.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable

BASALT_SO_PATH = "usr/lib/libbasalt.so"
BASALT_VIO_CONFIG_PATH = "usr/share/pico4-basalt/pico4-vio.json"
REQUIRED_BASALT_VIT_EXPORTS: tuple[str, ...] = (
    "vit_api_get_version",
    "vit_tracker_create",
    "vit_tracker_destroy",
    "vit_tracker_start",
    "vit_tracker_stop",
    "vit_tracker_get_supported_extensions",
    "vit_tracker_push_imu_sample",
    "vit_tracker_push_img_sample",
    "vit_tracker_pop_pose",
)

SWAPCHAIN_LAYER_JSON_PATH = "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
SWAPCHAIN_LAYER_SO_PATH = "usr/lib/libVkLayer_PICO4_swapchain_usage.so"
SWAPCHAIN_LAYER_NAME = "VK_LAYER_PICO4_swapchain_usage"
SWAPCHAIN_LAYER_DISABLE_ENV = "PICO4_SWAPCHAIN_USAGE_DISABLE"
DEFAULT_VK_LAYER_NEGOTIATE_EXPORT = "vkNegotiateLoaderLayerInterfaceVersion"
_VULKAN_LAYER_FORMAT_VERSION_RE = re.compile(r"^1\.\d+\.\d+$")

DRM_MASTER_HELPER_PATH = "usr/bin/displays_turn_off_drm_master"
MONADO_WRAPPER_PATH = "usr/libexec/pico4/monado-service"

OPENXR_HIGHER_PRECEDENCE_PATHS: tuple[str, ...] = (
    "etc/xdg/openxr/1/active_runtime.aarch64.json",
    "etc/xdg/openxr/1/active_runtime.json",
    "etc/openxr/1/active_runtime.aarch64.json",
)
OPENXR_IMPLICIT_LAYER_DIRS: tuple[str, ...] = (
    "etc/xdg/openxr/1/api_layers/implicit.d",
    "etc/openxr/1/api_layers/implicit.d",
    "usr/share/openxr/1/api_layers/implicit.d",
)
OPENXR_EXPLICIT_LAYER_DIRS: tuple[str, ...] = (
    "etc/xdg/openxr/1/api_layers/explicit.d",
    "etc/openxr/1/api_layers/explicit.d",
    "usr/share/openxr/1/api_layers/explicit.d",
)
CONFLICTING_OPENXR_FDM_LAYER = "XrApiLayer_VALVE_fdm_injection.json"

STEAMVR_USER_ENV_DROPIN_FILENAME = "60-pico4-env.conf"
STEAMVR_USER_ENV_DROPIN_REL = f".config/systemd/user/steamvr.service.d/{STEAMVR_USER_ENV_DROPIN_FILENAME}"

RECOMMENDED_STEAMVR_PACING_ENV: dict[str, str] = {
    "XRT_COMPOSITOR_SCALE_PERCENTAGE": "100",
    "PICO4_FRAMES_AHEAD": "1",
    "PICO4_VSYNC_LEAD_US": "5000",
    "PICO4_LAZY_DEPTH_CLEAR": "1",
    "SDL_VIDEO_ALLOW_SCREENSAVER": "1",
}
REQUIRED_STEAMVR_BASALT_ENV: dict[str, str] = {
    "PICO4_SLAM": "1",
    "PICO4_SLAM_BACKEND": "basalt",
    "PICO4_SLAM_VIO_CONFIG": f"/{BASALT_VIO_CONFIG_PATH}",
    "VIT_SYSTEM_LIBRARY_PATH": f"/{BASALT_SO_PATH}",
}
RECOMMENDED_STEAMVR_USER_ENV: dict[str, str] = {
    **RECOMMENDED_STEAMVR_PACING_ENV,
    **REQUIRED_STEAMVR_BASALT_ENV,
}

_TRUTHY_SLAM_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on", "y"})
_FALSY_ENV_VALUES: frozenset[str] = frozenset({"", "0", "false", "no", "off", "n"})
_UNSAFE_STATUSES: frozenset[str] = frozenset({"escaping_symlink", "symlink_loop", "unsafe_path"})
_STEAM_LINK_REL_TARGET = "../.local/share/Steam"
_EXPECTED_MONADO_OPENXR_VPATH = "usr/share/openxr/1/openxr_monado.json"
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Allowlists for privacy-safe reporting (never echo custom owner filenames/sections/directives)
_KNOWN_STEAMVR_DROPIN_NAMES: frozenset[str] = frozenset({"50-pico4.conf", STEAMVR_USER_ENV_DROPIN_FILENAME})
_SAFE_SYSTEMD_SECTIONS: frozenset[str] = frozenset(
    {"[Unit]", "[Service]", "[Install]", "[Socket]", "[Timer]", "[Mount]", "[Path]"}
)
_SAFE_NON_ENV_REPORTED_KEYS: frozenset[str] = frozenset(
    {
        "Type",
        "ExecStart",
        "ExecStartPre",
        "ExecStartPost",
        "ExecStop",
        "ExecStopPost",
        "ExecReload",
        "ExecCondition",
        "Restart",
        "RestartMode",
        "RestartSec",
        "RestartPreventExitStatus",
        "RuntimeDirectory",
        "StateDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "ConfigurationDirectory",
        "TimeoutStartSec",
        "TimeoutStopSec",
        "TimeoutAbortSec",
        "Slice",
        "OOMScoreAdjust",
        "KillMode",
        "KillSignal",
        "SendSIGKILL",
        "FinalKillSignal",
        "WorkingDirectory",
        "StandardOutput",
        "StandardError",
        "SyslogIdentifier",
        "LimitNOFILE",
        "LimitMEMLOCK",
        "LimitCORE",
        "LimitRTPRIO",
        "NotifyAccess",
        "RemainAfterExit",
        "SuccessExitStatus",
        "PrivateTmp",
        "NoNewPrivileges",
        "ProtectSystem",
        "ProtectHome",
        "DeviceAllow",
        "SupplementaryGroups",
        "Nice",
        "IOSchedulingClass",
        "IOSchedulingPriority",
        "CPUSchedulingPolicy",
        "CPUSchedulingPriority",
        "MemoryHigh",
        "MemoryMax",
        "TasksMax",
        "BusName",
        "FileDescriptorName",
        "StartLimitBurst",
        "StartLimitIntervalSec",
        "User",
        "Group",
        "AmbientCapabilities",
        "CapabilityBoundingSet",
    }
)
_UNSUPPORTED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "EnvironmentFile",
        "PassEnvironment",
        "ImportCredential",
        "LoadCredential",
        "LoadCredentialEncrypted",
        "SetCredential",
        "SetCredentialEncrypted",
        "PAMName",
    }
)
_SAFE_REPORTED_KEYS: frozenset[str] = (
    _SAFE_NON_ENV_REPORTED_KEYS
    | _UNSUPPORTED_ENV_KEYS
    | frozenset({"Environment", "UnsetEnvironment", "WantedBy", "RequiredBy", "Also", "Alias"})
)


def _safe_section_label(section: str) -> str:
    return section if section in _SAFE_SYSTEMD_SECTIONS else "<custom-section>"


def _safe_directive_label(key: str) -> str:
    return key if key in _SAFE_REPORTED_KEYS else "<custom-directive>"


def _display_dropin_path(vdir: str, filename: str, custom_index: dict[str, int]) -> str:
    if filename in _KNOWN_STEAMVR_DROPIN_NAMES:
        return f"/{vdir}/{filename}"
    idx = custom_index.setdefault(filename, len(custom_index) + 1)
    return f"/{vdir}/<custom-dropin-{idx}.conf>"


def _tokenize_systemd_env_rhs(rhs: str) -> tuple[list[str], str | None]:
    tokens: list[str] = []
    cur: list[str] = []
    in_quote: str | None = None
    i = 0
    n = len(rhs)
    while i < n:
        ch = rhs[i]
        if in_quote is not None:
            if ch == "\\" and in_quote == '"' and i + 1 < n:
                cur.append(rhs[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
                i += 1
                continue
            cur.append(ch)
            i += 1
        else:
            if ch in ('"', "'"):
                in_quote = ch
                i += 1
                continue
            if ch.isspace():
                if cur:
                    tokens.append("".join(cur))
                    cur = []
                i += 1
                continue
            cur.append(ch)
            i += 1
    if in_quote is not None:
        return [], "unterminated quote"
    if cur:
        tokens.append("".join(cur))
    return tokens, None


def apply_systemd_env_ops(
    env_ops: list[tuple[str, ...]],
    unset_ops: list[tuple[str, ...]],
) -> dict[str, str]:
    """Apply ordered ``Environment=`` assignments, then final accumulated ``UnsetEnvironment=`` specs."""
    assigned: dict[str, str] = {}
    for op in env_ops:
        if op[0] == "clear":
            assigned.clear()
        elif op[0] == "set":
            assigned[op[1]] = op[2]

    final_unsets: list[tuple[str, ...]] = []
    for op in unset_ops:
        if op[0] == "clear":
            final_unsets.clear()
        else:
            final_unsets.append(op)

    effective = dict(assigned)
    for spec in final_unsets:
        if spec[0] == "key":
            effective.pop(spec[1], None)
        elif spec[0] == "exact":
            if effective.get(spec[1]) == spec[2]:
                effective.pop(spec[1], None)
    return effective


def _iter_systemd_logical_lines(text: str) -> list[tuple[int, str, bool]]:
    """Join physical lines using ``systemd.syntax(7)`` continuation rules.

    Returns ``(start_line_no, logical_line, had_continuation)`` tuples:
    - Comment lines (starting with ``#`` or ``;``) are skipped, including inside continuations.
    - A blank (empty or whitespace-only) line terminates any active continuation.
    - A trailing ``\\`` is replaced by a single space before concatenating the next line.
    """
    logical: list[tuple[int, str, bool]] = []
    buf: list[str] = []
    start_line = 0
    in_cont = False

    def _flush() -> None:
        nonlocal buf, start_line, in_cont
        if buf:
            logical.append((start_line, "".join(buf), True))
        buf = []
        start_line = 0
        in_cont = False

    for line_no, raw_ln in enumerate(text.split("\n"), start=1):
        line = raw_ln.rstrip("\r")
        stripped = line.strip()
        if in_cont:
            if stripped.startswith(("#", ";")):
                continue
            if not stripped:
                _flush()
                continue
            if line.endswith("\\"):
                buf.append(line[:-1] + " ")
            else:
                buf.append(line)
                _flush()
            continue

        if not stripped or stripped.startswith(("#", ";")):
            continue
        if line.endswith("\\"):
            start_line = line_no
            buf = [line[:-1] + " "]
            in_cont = True
        else:
            logical.append((line_no, line, False))

    if in_cont:
        _flush()
    return logical


def parse_systemd_env_dropin(
    text: str,
    *,
    require_inert_env_only: bool = False,
) -> dict[str, Any]:
    """Parse systemd ``[Service]`` environment directives and collect ``ExecStart=`` assignments.

    Accurately separates ``Environment=`` assignments/resets from ``UnsetEnvironment=``
    (empty reset, key-only, and exact ``KEY=VALUE``), follows standard ``systemd.syntax(7)``
    continuations (skipping comment lines and ending continuations on blank lines), ignores
    unrelated ``[Service]`` keys in system units/non-seed drop-ins, fails
    closed on malformed env input or unresolved environment/credential overrides without
    echoing custom names/values, and enforces a strict single-line ``[Service]`` +
    ``Environment=KEY=VALUE`` allowlist when ``require_inert_env_only=True``.
    """
    env_ops: list[tuple[str, ...]] = []
    unset_ops: list[tuple[str, ...]] = []
    exec_start: list[str] = []
    violations: list[str] = []
    unsupported: list[str] = []
    current_section: str | None = None

    def _add_unsupported(tag: str) -> None:
        if tag not in unsupported:
            unsupported.append(tag)

    for line_no, logical_ln, had_continuation in _iter_systemd_logical_lines(text):
        stripped = logical_ln.strip()
        if not stripped:
            continue

        if require_inert_env_only and had_continuation:
            violations.append(f"line {line_no}: line continuation disallowed in inert drop-in")
            continue

        if stripped.startswith("["):
            if not stripped.endswith("]"):
                if require_inert_env_only:
                    violations.append(f"line {line_no}: malformed section header")
                else:
                    _add_unsupported("malformed_section_header")
                continue
            current_section = stripped
            if require_inert_env_only and current_section != "[Service]":
                violations.append(f"line {line_no}: disallowed systemd section {_safe_section_label(current_section)}")
            continue

        if "=" not in stripped:
            if require_inert_env_only:
                violations.append(f"line {line_no}: malformed non-assignment line")
            elif current_section == "[Service]":
                _add_unsupported("malformed_service_line")
            continue

        key, rhs = stripped.split("=", 1)
        key = key.strip()
        rhs = rhs.strip()

        if not key:
            if require_inert_env_only:
                violations.append(f"line {line_no}: malformed assignment missing directive name")
            elif current_section == "[Service]":
                _add_unsupported("malformed_service_line")
            continue

        if require_inert_env_only:
            if current_section != "[Service]":
                violations.append(f"line {line_no}: directive {_safe_directive_label(key)} outside [Service]")
                continue
            if key != "Environment":
                violations.append(f"line {line_no}: disallowed directive {_safe_directive_label(key)}")
                continue
            if not rhs:
                violations.append(f"line {line_no}: empty Environment= reset disallowed in inert drop-in")
                continue

        if current_section != "[Service]":
            continue

        if key == "Environment":
            if not rhs:
                env_ops.append(("clear",))
                continue
            tokens, tok_err = _tokenize_systemd_env_rhs(rhs)
            if tok_err:
                if require_inert_env_only:
                    violations.append(f"line {line_no}: malformed Environment= ({tok_err})")
                else:
                    _add_unsupported("malformed_environment_line")
                continue
            for item in tokens:
                if "=" not in item:
                    if require_inert_env_only:
                        violations.append(f"line {line_no}: Environment token missing '='")
                    else:
                        _add_unsupported("malformed_environment_line")
                    continue
                ek, ev = item.split("=", 1)
                if not _ENV_VAR_NAME_RE.match(ek):
                    if require_inert_env_only:
                        violations.append(f"line {line_no}: invalid environment variable name")
                    else:
                        _add_unsupported("malformed_environment_line")
                    continue
                env_ops.append(("set", ek, ev))
        elif key == "UnsetEnvironment":
            if not rhs:
                unset_ops.append(("clear",))
                continue
            tokens, tok_err = _tokenize_systemd_env_rhs(rhs)
            if tok_err:
                _add_unsupported("malformed_unset_environment_line")
                continue
            for item in tokens:
                if "=" in item:
                    ek, ev = item.split("=", 1)
                    if not _ENV_VAR_NAME_RE.match(ek):
                        _add_unsupported("malformed_unset_environment_line")
                        continue
                    unset_ops.append(("exact", ek, ev))
                else:
                    if not _ENV_VAR_NAME_RE.match(item):
                        _add_unsupported("malformed_unset_environment_line")
                        continue
                    unset_ops.append(("key", item))
        elif key in _UNSUPPORTED_ENV_KEYS or "environment" in key.lower() or "credential" in key.lower():
            lbl = _safe_directive_label(key)
            _add_unsupported(f"unsupported_directive_{lbl}" if lbl != "<custom-directive>" else "unsupported_env_directive")
        elif key == "ExecStart":
            exec_start.append(rhs)

    effective = apply_systemd_env_ops(env_ops, unset_ops)
    if require_inert_env_only and not effective and not violations:
        violations.append("inert environment drop-in defines no Environment= entries")

    return {
        "env_ops": env_ops,
        "unset_ops": unset_ops,
        "exec_start": exec_start,
        "env": effective,
        "inert_env_only": len(violations) == 0,
        "violations": violations,
        "unsupported_features": unsupported,
    }


def render_inert_steamvr_env_dropin() -> bytes:
    """Render the explicit inert environment-only user drop-in selecting Basalt 6DoF + PICO 4 pacing."""
    lines = [
        "# Frico PICO 4 inert user environment drop-in for owner-supplied steamvr.service.",
        "# Strictly environment-only: no command, activation, or privilege directives.",
        "# Selects FOSS Basalt 6DoF VIO (overriding driver_monado's stock pico4-slamd default)",
        "# and sets reviewed PICO 4 SteamVR compositor pacing defaults.",
        "[Service]",
        *(f"Environment={k}={v}" for k, v in RECOMMENDED_STEAMVR_USER_ENV.items()),
    ]
    text = "\n".join(lines) + "\n"
    parsed = parse_systemd_env_dropin(text, require_inert_env_only=True)
    if not parsed["inert_env_only"] or parsed["env"] != RECOMMENDED_STEAMVR_USER_ENV:
        raise ValueError("internal error: generated inert steamvr env drop-in failed validation")
    return text.encode("utf-8")


def _is_within_vdir(vpath: str, base_vdir: str) -> bool:
    """Return True iff ``vpath`` equals ``base_vdir`` or is inside it on a path component boundary."""
    v = vpath.strip("/")
    b = base_vdir.strip("/")
    return v == b or v.startswith(b + "/")


def _inspect_vpath_entry(root_obj: Any, vpath: str) -> dict[str, Any]:
    """Inspect ``vpath`` via confined parent resolution + raw final lstat + confined full resolution.

    Detects unsafe symlinked ancestors, preserves raw final symlink targets (e.g. systemd
    ``-> /dev/null`` masks and relative ``.steam/{steam,root}`` links) even beneath a
    redirected parent directory, and flags chained ``/dev/null`` masks.
    """
    norm = vpath.strip("/")
    parent_status = "dir"
    if "/" in norm:
        parent_vpath, leaf = norm.rsplit("/", 1)
        parent_lk = root_obj.resolve(parent_vpath)
        parent_status = parent_lk.status
        if parent_lk.status in _UNSAFE_STATUSES:
            return {
                "present": True,
                "unsafe": True,
                "is_devnull_mask": False,
                "status": parent_lk.status,
                "raw_layer": parent_lk.layer,
                "raw_target": None,
                "raw_kind": parent_lk.status,
                "resolved": parent_lk,
                "parent_status": parent_status,
            }
        if parent_lk.status == "missing":
            return {
                "present": False,
                "unsafe": False,
                "is_devnull_mask": False,
                "status": "missing",
                "raw_layer": None,
                "raw_target": None,
                "raw_kind": "missing",
                "resolved": root_obj.resolve(norm),
                "parent_status": "missing",
            }
        if parent_lk.status != "dir" or parent_lk.resolved_vpath is None:
            res = root_obj.resolve(norm)
            is_unsafe = res.status in _UNSAFE_STATUSES or parent_lk.status in _UNSAFE_STATUSES
            return {
                "present": True,
                "unsafe": is_unsafe,
                "is_devnull_mask": False,
                "status": res.status if res.status != "missing" else parent_lk.status,
                "raw_layer": parent_lk.layer,
                "raw_target": None,
                "raw_kind": parent_lk.status,
                "resolved": res,
                "parent_status": parent_status,
            }
        target_vpath = f"{parent_lk.resolved_vpath}/{leaf}" if parent_lk.resolved_vpath else leaf
    else:
        target_vpath = norm

    raw_layer, raw_target, raw_kind = root_obj.lstat_link_raw(target_vpath)
    res = root_obj.resolve(norm)
    is_unsafe = res.status in _UNSAFE_STATUSES
    is_devnull_mask = (raw_kind == "symlink" and raw_target == "/dev/null") or (
        res.status == "unresolved_symlink"
        and bool(res.symlink_chain)
        and res.symlink_chain[-1][1] == "/dev/null"
    )
    if raw_kind == "missing":
        present = res.status != "missing"
        return {
            "present": present,
            "unsafe": is_unsafe,
            "is_devnull_mask": is_devnull_mask,
            "status": res.status,
            "raw_layer": raw_layer or res.layer,
            "raw_target": None,
            "raw_kind": raw_kind if not present else res.status,
            "resolved": res,
            "parent_status": parent_status,
        }
    return {
        "present": True,
        "unsafe": is_unsafe,
        "is_devnull_mask": is_devnull_mask,
        "status": res.status,
        "raw_layer": raw_layer,
        "raw_target": raw_target,
        "raw_kind": raw_kind,
        "resolved": res,
        "parent_status": parent_status,
    }


def _inspect_seed_entry_nofollow(user_config_dir: Path, vpath: str) -> tuple[str, Path | None]:
    """Directly inspect ``vpath`` inside ``user_config_dir`` component-by-component without following symlinks.

    Returns ``(kind, host_path)`` where ``kind`` is one of:
    ``'absent' | 'symlinked_parent' | 'non_dir_parent' | 'symlink' | 'file' | 'dir' | 'special'``.
    """
    parts = [p for p in vpath.strip("/").split("/") if p]
    cur = user_config_dir
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "special", None
        if idx < len(parts) - 1:
            if stat.S_ISLNK(st.st_mode):
                return "symlinked_parent", None
            if not stat.S_ISDIR(st.st_mode):
                return "non_dir_parent", None
        else:
            if stat.S_ISLNK(st.st_mode):
                return "symlink", cur
            if stat.S_ISREG(st.st_mode):
                return "file", cur
            if stat.S_ISDIR(st.st_mode):
                return "dir", cur
            return "special", cur
    return "dir", user_config_dir


def _read_regular_nofollow(path: Path, max_bytes: int) -> tuple[bytes | None, str | None]:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > max_bytes:
            return None, "exceeds bounded read limit"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "exceeds bounded read limit"
            chunks.append(chunk)
        return b"".join(chunks), None
    except OSError:
        return None, "unreadable"
    finally:
        if fd >= 0:
            os.close(fd)


def inspect_basalt_slam(
    root: Any,
    *,
    inspect_binary_entry: Callable[..., dict[str, Any]],
    check_direct_dt_needed: Callable[..., tuple[dict[str, dict[str, Any]], list[str]]],
    read_json_vpath: Callable[[str, str], tuple[Any | None, list[str]]],
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Verify FOSS ``pico4-basalt`` AArch64 DSO, 9 VIT exports, direct ``DT_NEEDED``, and ``pico4-vio.json``."""
    so_lk = root.resolve(BASALT_SO_PATH)
    so_info = inspect_binary_entry(
        root,
        BASALT_SO_PATH,
        expect_shared_object=True,
        parse_dynamic=True,
        check_exports=REQUIRED_BASALT_VIT_EXPORTS,
    )
    basalt_deps: dict[str, dict[str, Any]] = {}
    so_ok = False
    canonical_so_vpath: str | None = None

    if so_info["status"] != "ok_aarch64":
        detail = None if so_info["status"] in _UNSAFE_STATUSES else (so_info.get("detail") or so_info["status"])
        foss_errors.append({"code": f"basalt_so_{so_info['status']}", "message": f"/{BASALT_SO_PATH}: {detail or so_info['status']}"})
    else:
        resolved_vpath = str(so_info.get("resolved_vpath") or f"/{BASALT_SO_PATH}").lstrip("/")
        base_name = resolved_vpath.rsplit("/", 1)[-1]
        if not resolved_vpath.startswith(("usr/lib/", "lib/")) or not (
            base_name == "libbasalt.so" or base_name.startswith("libbasalt.so.")
        ):
            so_info = {**so_info, "status": "unexpected_target", "detail": f"/{BASALT_SO_PATH} resolved outside /usr/lib/libbasalt.so*"}
            foss_errors.append({"code": "basalt_so_unexpected_target", "message": so_info["detail"]})
        elif so_info.get("missing_exports"):
            missing = list(so_info["missing_exports"])
            so_info = {**so_info, "status": "missing_vit_exports", "detail": "missing VIT exports: " + ", ".join(missing)}
            foss_errors.append({"code": "basalt_missing_vit_exports", "message": f"/{BASALT_SO_PATH} {so_info['detail']}"})
        else:
            basalt_deps, bad_deps = check_direct_dt_needed("libbasalt.so", resolved_vpath, so_info, "basalt_dep")
            if not bad_deps:
                so_ok = True
                canonical_so_vpath = resolved_vpath
            else:
                so_info = {**so_info, "status": "dep_blocked", "detail": "direct DT_NEEDED dependency missing or incompatible"}

    vio_lk = root.resolve(BASALT_VIO_CONFIG_PATH)
    vio_st = "directory_decoy" if vio_lk.status == "dir" else vio_lk.status
    vio_report: dict[str, Any] = {"path": f"/{BASALT_VIO_CONFIG_PATH}", "status": vio_st, "layer": vio_lk.layer}
    vio_ok = False
    canonical_vio_vpath: str | None = None
    if vio_lk.status != "file" or vio_lk.resolved_vpath is None:
        foss_errors.append({"code": f"basalt_vio_config_{vio_st}", "message": f"/{BASALT_VIO_CONFIG_PATH}: {vio_st}"})
    else:
        vio_doc, vio_errs = read_json_vpath(BASALT_VIO_CONFIG_PATH, "pico4-vio.json")
        if vio_errs or not isinstance(vio_doc, dict) or not vio_doc:
            vio_report["status"] = "malformed_json"
            vio_report["detail"] = "; ".join(vio_errs) if vio_errs else "pico4-vio.json must be a non-empty JSON object"
            foss_errors.append({"code": "basalt_vio_config_malformed_json", "message": f"/{BASALT_VIO_CONFIG_PATH}: {vio_report['detail']}"})
        else:
            vio_report["status"] = "ok"
            vio_report["resolved_vpath"] = f"/{vio_lk.resolved_vpath}"
            vio_report["key_count"] = len(vio_doc)
            vio_ok = True
            canonical_vio_vpath = vio_lk.resolved_vpath

    overall = "ok_aarch64" if (so_ok and vio_ok) else (so_info["status"] if not so_ok else vio_report["status"])
    return {
        "status": overall,
        "library": {k: v for k, v in so_info.items() if k != "_raw_bytes_checked"},
        "symlink_chain": [list(p) for p in so_lk.symlink_chain],
        "dependencies": basalt_deps,
        "vio_config": vio_report,
        "_canonical_so_vpath": canonical_so_vpath,
        "_canonical_vio_vpath": canonical_vio_vpath,
    }


def inspect_swapchain_usage_layer(
    root: Any,
    *,
    inspect_binary_entry: Callable[..., dict[str, Any]],
    find_library_in_root: Callable[..., Any],
    validate_icd_library_path: Callable[[Any], tuple[str, str]],
    check_direct_dt_needed: Callable[..., tuple[dict[str, dict[str, Any]], list[str]]],
    read_json_vpath: Callable[[str, str], tuple[Any | None, list[str]]],
    foss_errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Verify ``VkLayer_PICO4_swapchain_usage.json`` manifest, AArch64 DSO, negotiate export, and deps."""
    man_lk = root.resolve(SWAPCHAIN_LAYER_JSON_PATH)
    man_st = "directory_decoy" if man_lk.status == "dir" else man_lk.status
    manifest_report: dict[str, Any] = {"path": f"/{SWAPCHAIN_LAYER_JSON_PATH}", "status": man_st, "layer": man_lk.layer}
    lib_report: dict[str, Any] = {"path": f"/{SWAPCHAIN_LAYER_SO_PATH}", "status": "not_checked"}
    deps_report: dict[str, dict[str, Any]] = {}

    def _fail(st: str, code: str, msg: str) -> dict[str, Any]:
        foss_errors.append({"code": code, "message": msg})
        return {"status": st, "manifest": manifest_report, "library": lib_report, "dependencies": deps_report}

    if man_lk.status != "file":
        return _fail(man_st, f"swapchain_layer_manifest_{man_st}", f"/{SWAPCHAIN_LAYER_JSON_PATH}: {man_st}")

    doc, jerrs = read_json_vpath(SWAPCHAIN_LAYER_JSON_PATH, "VkLayer_PICO4_swapchain_usage.json")
    if jerrs or not isinstance(doc, dict):
        manifest_report["status"] = "malformed_json"
        manifest_report["detail"] = "; ".join(jerrs) or "root JSON must be an object"
        return _fail("malformed_json", "swapchain_layer_manifest_malformed_json", f"/{SWAPCHAIN_LAYER_JSON_PATH}: {manifest_report['detail']}")

    ffv = doc.get("file_format_version")
    layer_obj = doc.get("layer")
    man_errors: list[str] = []
    if not isinstance(ffv, str) or not _VULKAN_LAYER_FORMAT_VERSION_RE.match(ffv):
        man_errors.append("invalid or missing file_format_version (expected 1.x.y)")
    if not isinstance(layer_obj, dict):
        man_errors.append("missing or non-object 'layer' section")
        layer_obj = {}
    else:
        if layer_obj.get("name") != SWAPCHAIN_LAYER_NAME:
            man_errors.append(f"layer.name must be {SWAPCHAIN_LAYER_NAME!r}")
        if layer_obj.get("type") != "GLOBAL":
            man_errors.append("layer.type must be 'GLOBAL'")
        dis_env = layer_obj.get("disable_environment")
        if not isinstance(dis_env, dict) or not isinstance(dis_env.get(SWAPCHAIN_LAYER_DISABLE_ENV), str) or not str(dis_env.get(SWAPCHAIN_LAYER_DISABLE_ENV)).strip():
            man_errors.append(f"layer.disable_environment must define {SWAPCHAIN_LAYER_DISABLE_ENV}")

    # Default Vulkan loader negotiate export when layer.functions omits vkNegotiateLoaderLayerInterfaceVersion
    negotiate_sym = DEFAULT_VK_LAYER_NEGOTIATE_EXPORT
    funcs = layer_obj.get("functions")
    if funcs is not None:
        if not isinstance(funcs, dict) or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in funcs.items()):
            man_errors.append("layer.functions must map non-empty strings to non-empty strings")
        elif DEFAULT_VK_LAYER_NEGOTIATE_EXPORT in funcs:
            negotiate_sym = str(funcs[DEFAULT_VK_LAYER_NEGOTIATE_EXPORT])

    pkind, norm_or_reason = validate_icd_library_path(layer_obj.get("library_path"))
    if pkind == "unsafe":
        manifest_report["status"] = "unsafe_path"
        manifest_report["detail"] = "unsafe layer.library_path"
        return _fail("unsafe_path", "swapchain_layer_unsafe_path", f"/{SWAPCHAIN_LAYER_JSON_PATH}: unsafe layer.library_path")
    if pkind == "malformed":
        man_errors.append("missing or empty layer.library_path")

    if man_errors:
        manifest_report["status"] = "malformed_json"
        manifest_report["detail"] = "; ".join(man_errors)
        return _fail("malformed_json", "swapchain_layer_manifest_malformed_json", f"/{SWAPCHAIN_LAYER_JSON_PATH}: {manifest_report['detail']}")

    manifest_report.update(
        status="ok",
        file_format_version=ffv,
        layer_name=layer_obj.get("name"),
        library_path=str(layer_obj.get("library_path")),
        negotiate_export=negotiate_sym,
    )

    if pkind == "ok_abs":
        lib_elf = inspect_binary_entry(root, norm_or_reason, expect_shared_object=True, parse_dynamic=True, check_exports=(negotiate_sym,))
    else:
        lk = find_library_in_root(root, norm_or_reason)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = inspect_binary_entry(root, lk.resolved_vpath, expect_shared_object=True, parse_dynamic=True, check_exports=(negotiate_sym,))
        else:
            st_code = "directory_decoy" if lk.status == "dir" else lk.status
            lib_elf = {"path": f"/{lk.requested}", "status": st_code, "detail": None if st_code in _UNSAFE_STATUSES else lk.detail}

    lib_report = {k: v for k, v in lib_elf.items() if k != "_raw_bytes_checked"}
    if lib_elf["status"] != "ok_aarch64":
        st_code = lib_elf["status"]
        detail = None if st_code in _UNSAFE_STATUSES else (lib_elf.get("detail") or st_code)
        return _fail(st_code, f"swapchain_layer_so_{st_code}", f"{lib_elf.get('path', '/' + SWAPCHAIN_LAYER_SO_PATH)}: {detail or st_code}")

    if lib_elf.get("missing_exports"):
        lib_report["status"] = "missing_negotiate_export"
        lib_report["detail"] = "missing required Vulkan layer negotiate export: " + ", ".join(lib_elf["missing_exports"])
        return _fail("missing_negotiate_export", "swapchain_layer_missing_negotiate_export", f"{lib_report['path']}: {lib_report['detail']}")

    resolved_so_vpath = str(lib_elf.get("resolved_vpath") or SWAPCHAIN_LAYER_SO_PATH).lstrip("/")
    deps_report, bad_deps = check_direct_dt_needed("libVkLayer_PICO4_swapchain_usage.so", resolved_so_vpath, lib_elf, "swapchain_layer_dep")
    if bad_deps:
        lib_report["status"] = "dep_blocked"
        return {"status": "dep_blocked", "manifest": manifest_report, "library": lib_report, "dependencies": deps_report}

    return {"status": "ok_aarch64", "manifest": manifest_report, "library": lib_report, "dependencies": deps_report}


def inspect_required_executables(
    root: Any,
    *,
    max_text_bytes: int,
    foss_errors: list[dict[str, str]],
) -> dict[str, dict[str, Any]]:
    """Verify required PICO 4 session helper scripts/wrappers exist, stay in-root, and are executable."""
    results: dict[str, dict[str, Any]] = {}
    for key, vpath in (("displays_turn_off_drm_master", DRM_MASTER_HELPER_PATH), ("monado_service_wrapper", MONADO_WRAPPER_PATH)):
        lk = root.resolve(vpath)
        if lk.status != "file":
            st_code = "directory_decoy" if lk.status == "dir" else lk.status
            entry: dict[str, Any] = {"path": f"/{vpath}", "status": st_code, "layer": lk.layer}
            if st_code not in _UNSAFE_STATUSES and lk.detail:
                entry["detail"] = lk.detail
            results[key] = entry
            foss_errors.append({"code": f"required_exec_{key}_{st_code}", "message": f"/{vpath}: {st_code}"})
            continue
        data, st_mode, _, err = root.read_bytes_with_mode(vpath, max_bytes=max_text_bytes)
        if data is None or st_mode is None:
            results[key] = {"path": f"/{vpath}", "status": "unreadable", "layer": lk.layer, "detail": err}
            foss_errors.append({"code": f"required_exec_{key}_unreadable", "message": f"/{vpath}: {err or 'unreadable'}"})
            continue
        mode_str = oct(stat.S_IMODE(st_mode))
        if (st_mode & 0o111) == 0:
            results[key] = {"path": f"/{vpath}", "status": "not_executable", "layer": lk.layer, "resolved_vpath": f"/{lk.resolved_vpath}", "mode": mode_str}
            foss_errors.append({"code": f"required_exec_{key}_not_executable", "message": f"/{vpath}: mode {mode_str} lacks execute bits"})
        elif len(data) == 0:
            results[key] = {"path": f"/{vpath}", "status": "empty_file", "layer": lk.layer, "resolved_vpath": f"/{lk.resolved_vpath}", "mode": mode_str}
            foss_errors.append({"code": f"required_exec_{key}_empty_file", "message": f"/{vpath}: executable helper is empty (0 bytes)"})
        else:
            results[key] = {
                "path": f"/{vpath}",
                "status": "ok_executable",
                "layer": lk.layer,
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "mode": mode_str,
                "size_bytes": len(data),
            }
    return results


def inspect_openxr_and_layer_conflicts(
    root: Any,
    *,
    foss_errors: list[dict[str, str]],
    foss_warnings: list[dict[str, str]],
) -> dict[str, Any]:
    """Conservatively audit OpenXR active-runtime shadowing and Steam Frame FDM foveation layer conflicts."""
    shadowing: list[dict[str, Any]] = []
    monado_higher_prec: list[str] = []
    unsafe_openxr_paths: list[str] = []

    for vpath in OPENXR_HIGHER_PRECEDENCE_PATHS:
        layer, _, kind = root.lstat_link_raw(vpath)
        if kind == "missing":
            continue
        res = root.resolve(vpath)
        if res.status in _UNSAFE_STATUSES:
            unsafe_openxr_paths.append(f"/{vpath}")
            foss_errors.append({"code": f"openxr_shadow_{res.status}", "message": f"/{vpath}: unsafe symlink ({res.status})"})
        elif res.status == "file" and res.resolved_vpath == _EXPECTED_MONADO_OPENXR_VPATH:
            monado_higher_prec.append(f"/{vpath}")
        else:
            shadowing.append(
                {
                    "path": f"/{vpath}",
                    "layer": layer,
                    "kind": kind,
                    "resolved_status": res.status,
                    "resolved_vpath": f"/{res.resolved_vpath}" if res.resolved_vpath else None,
                }
            )
    if shadowing:
        foss_warnings.append(
            {
                "code": "openxr_active_runtime_shadowed",
                "message": "Higher-precedence OpenXR active_runtime manifest(s) shadow /etc/openxr/1/active_runtime.json: "
                + ", ".join(item["path"] for item in shadowing),
            }
        )

    implicit_fdm_hits: list[str] = []
    explicit_fdm_hits: list[str] = []
    for is_implicit, search_dirs in ((True, OPENXR_IMPLICIT_LAYER_DIRS), (False, OPENXR_EXPLICIT_LAYER_DIRS)):
        for d in search_dirs:
            dlk = root.resolve(d)
            if dlk.status in _UNSAFE_STATUSES:
                unsafe_openxr_paths.append(f"/{d}")
                foss_errors.append({"code": f"openxr_api_layer_dir_{dlk.status}", "message": f"/{d}: unsafe symlink ({dlk.status})"})
                continue
            if dlk.status != "dir" or CONFLICTING_OPENXR_FDM_LAYER not in root.list_merged_dir(d):
                continue
            layer_vpath = f"{d}/{CONFLICTING_OPENXR_FDM_LAYER}"
            llk = root.resolve(layer_vpath)
            if llk.status in _UNSAFE_STATUSES:
                unsafe_openxr_paths.append(f"/{layer_vpath}")
                foss_errors.append({"code": f"openxr_api_layer_{llk.status}", "message": f"/{layer_vpath}: unsafe symlink ({llk.status})"})
                continue
            (implicit_fdm_hits if is_implicit else explicit_fdm_hits).append(f"/{layer_vpath}")

    if implicit_fdm_hits:
        foss_errors.append(
            {
                "code": "steam_frame_fdm_implicit_layer_conflict",
                "message": "Conflicting Valve Steam Frame eye-tracking implicit OpenXR layer present "
                "(standard PICO 4 has no eye tracking and pico4-swapchain-usage conflicts with it): "
                + ", ".join(implicit_fdm_hits),
            }
        )
    if explicit_fdm_hits:
        foss_warnings.append(
            {
                "code": "steam_frame_fdm_explicit_layer_present",
                "message": "Valve Steam Frame explicit OpenXR foveation layer present (not auto-loaded, "
                "but unsupported on standard PICO 4): " + ", ".join(explicit_fdm_hits),
            }
        )
    return {
        "higher_precedence_openxr_shadowing": shadowing,
        "higher_precedence_openxr_monado": monado_higher_prec,
        "steam_frame_fdm_implicit_layers": implicit_fdm_hits,
        "steam_frame_fdm_explicit_layers": explicit_fdm_hits,
        "unsafe_openxr_paths": unsafe_openxr_paths,
    }


def _user_unit_dirs(home_rel: str) -> tuple[tuple[str, str], ...]:
    return (
        ("system_lib", "usr/lib/systemd/user"),
        ("system_etc", "etc/systemd/user"),
        ("user_home", f"{home_rel}/.config/systemd/user"),
    )


def _read_staged_unit_file(root: Any, vpath: str, max_text_bytes: int) -> tuple[str, str | None, str | None]:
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
        status = {"dir": "directory_decoy", "file": "unreadable"}.get(lookup.status, lookup.status)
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
    root: Any, unit: str, home_rel: str, max_text_bytes: int
) -> tuple[dict[str, Any] | None, str | None]:
    for tier, directory in reversed(_user_unit_dirs(home_rel)):
        vpath = f"{directory}/{unit}"
        status, layer, text = _read_staged_unit_file(root, vpath, max_text_bytes)
        if status != "missing":
            return {"path": f"/{vpath}", "tier": tier, "layer": layer, "status": status}, text
    return None, None


def _effective_staged_dropins(
    root: Any, unit: str, home_rel: str
) -> tuple[dict[str, tuple[str, str, str]], list[tuple[str, str]]]:
    by_filename: dict[str, tuple[str, str, str]] = {}
    invalid_dirs: list[tuple[str, str]] = []
    for tier, directory in _user_unit_dirs(home_rel):
        vdir = f"{directory}/{unit}.d"
        lookup = root.resolve(vdir)
        if lookup.status == "dir":
            for name in root.list_merged_dir(vdir):
                if name.endswith(".conf"):
                    layer, _, _ = root.lstat_link_raw(f"{lookup.resolved_vpath or vdir}/{name}")
                    by_filename[name] = (tier, vdir, layer or lookup.layer or "base_root")
        elif lookup.status != "missing":
            invalid_dirs.append((vdir, lookup.status))
    return by_filename, invalid_dirs


def _exec_start_status(root: Any, assignments: list[str]) -> str:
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
        quoted_empty = invocation.startswith(('"" ', "'' ")) or invocation in ('""', "''")
        if error or not tokens or quoted_empty or ";" in tokens:
            return "invalid_exec_start"
        executable = tokens[0]
        if any(c in executable for c in "\\$%|;") or any(p in (".", "..") for p in executable.split("/")):
            return "invalid_exec_start"
        if executable.startswith("/"):
            candidates = (executable,)
        elif "/" not in executable:
            candidates = tuple(f"{d}/{executable}" for d in ("/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin"))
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
            if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111) or not st.st_size:
                return "unusable_exec_start"
            break
        else:
            return "unusable_exec_start"
    return "ok"


def inspect_gamescope_launch_units(
    root: Any, *, home_rel: str, user_config_dir: Path | None, max_text_bytes: int
) -> dict[str, Any]:
    unit = "gamescope-session.service"
    service, text = _read_effective_user_unit(root, unit, home_rel, max_text_bytes)
    target, _ = _read_effective_user_unit(root, "gamescope-session.target", home_rel, max_text_bytes)
    status = service["status"] if service else "missing"
    parsed = parse_systemd_env_dropin(text) if text is not None else None
    commands = parsed["exec_start"] if parsed is not None else []
    unsupported = bool(parsed and parsed["unsupported_features"])
    dropins, invalid_dirs = _effective_staged_dropins(root, unit, home_rel)
    failures = [dir_status for _, dir_status in invalid_dirs]
    for name in sorted(dropins):
        _, vdir, _ = dropins[name]
        file_status, _, dropin = _read_staged_unit_file(root, f"{vdir}/{name}", max_text_bytes)
        if dropin is None:
            if file_status != "masked":
                failures.append(file_status)
            continue
        parsed = parse_systemd_env_dropin(dropin)
        unsupported |= bool(parsed["unsupported_features"])
        commands.extend(parsed["exec_start"])

    unsafe_status = next((failure for failure in (status, *failures) if failure in _UNSAFE_STATUSES), None)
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
    return {"status": status, "unsafe": unsafe_status is not None, "service": service, "target": target}


def _validate_steamvr_env_dropins(
    root: Any,
    home_root: Any,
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
    exec_start: list[str] = []
    custom_dropin_idx: dict[str, int] = {}

    # 1. Check base steamvr.service unit (home > etc > usr/lib); private seed must never supply/mask unit files
    user_unit_vpath = f"{home_rel}/.config/systemd/user/steamvr.service"
    if user_config_dir is not None:
        seed_unit_kind, _ = _inspect_seed_entry_nofollow(user_config_dir, user_unit_vpath)
        if seed_unit_kind != "absent":
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            code = "user_seed_symlinked_parent" if seed_unit_kind == "symlinked_parent" else "user_seed_unit_override_forbidden"
            errors.append(
                {
                    "code": code,
                    "message": f"/{user_unit_vpath}: private user-config seed must not define or mask steamvr.service ({seed_unit_kind}).",
                }
            )

    winning_unit, text = _read_effective_user_unit(root, "steamvr.service", home_rel, max_text_bytes)
    if winning_unit is not None:
        observed_sources.add(winning_unit["layer"] or "base_root")
        path = winning_unit["path"]
        if text is None:
            status = winning_unit["status"]
            unsafe_hit |= status in _UNSAFE_STATUSES
            errors.append({"code": f"steamvr_service_{status}", "message": f"{path}: {status}"})
        else:
            parsed_u = parse_systemd_env_dropin(text)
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
            all_env_ops.extend(parsed_u["env_ops"])
            all_unset_ops.extend(parsed_u["unset_ops"])
            exec_start.extend(parsed_u["exec_start"])

    # 2. Collect steamvr.service.d/*.conf drop-ins (higher tier masks same filename; seed checked strictly nofollow)
    user_dropin_vdir = f"{home_rel}/.config/systemd/user/steamvr.service.d"
    seed_dropin_names: set[str] = set()
    if user_config_dir is not None:
        sd_kind, sd_host = _inspect_seed_entry_nofollow(user_config_dir, user_dropin_vdir)
        if sd_kind in ("symlinked_parent", "symlink", "non_dir_parent", "file", "special"):
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            errors.append(
                {
                    "code": "user_seed_symlinked_parent" if "symlink" in sd_kind else "user_seed_dropin_dir_invalid",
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

    by_filename, invalid_dirs = _effective_staged_dropins(root, "steamvr.service", home_rel)
    for vdir, status in invalid_dirs:
        if status in _UNSAFE_STATUSES:
            unsafe_hit = True
            errors.append({"code": f"steamvr_env_dropin_dir_{status}", "message": f"/{vdir}: unsafe symlink ({status})"})
        else:
            errors.append({"code": "steamvr_env_dropin_dir_not_dir", "message": f"/{vdir}: expected directory, got {status}"})
    for name in seed_dropin_names:
        by_filename[name] = ("user_home", user_dropin_vdir, "user_config_dir")

    # 3. Inspect every effective drop-in in lexicographical filename order
    for name in sorted(by_filename):
        tier_name, vdir, orig_prov = by_filename[name]
        vpath = f"{vdir}/{name}"
        disp_path = _display_dropin_path(vdir, name, custom_dropin_idx)
        observed_sources.add(orig_prov)

        if orig_prov == "user_config_dir":
            assert user_config_dir is not None
            user_seed_dropin_seen = True
            skind, shost = _inspect_seed_entry_nofollow(user_config_dir, vpath)
            if skind == "symlink" or skind == "symlinked_parent":
                unsafe_hit = True
                discovered_files.append({"path": disp_path, "tier": tier_name, "layer": "user_config_dir", "status": "user_seed_dropin_symlink"})
                errors.append(
                    {
                        "code": "user_seed_dropin_symlink",
                        "message": f"{disp_path}: symlinks are disallowed for private user-config seed drop-ins.",
                    }
                )
                continue
            if skind != "file" or shost is None:
                st_code = "directory_decoy" if skind == "dir" else skind
                discovered_files.append({"path": disp_path, "tier": tier_name, "layer": "user_config_dir", "status": st_code})
                errors.append({"code": f"steamvr_env_dropin_{st_code}", "message": f"{disp_path}: {st_code}"})
                continue
            raw, rerr = _read_regular_nofollow(shost, max_text_bytes)
            if raw is None:
                discovered_files.append({"path": disp_path, "tier": tier_name, "layer": "user_config_dir", "status": "unreadable"})
                errors.append({"code": "steamvr_env_dropin_unreadable", "message": f"{disp_path}: {rerr or 'unreadable'}"})
                continue
            is_from_user_seed = True
        else:
            st_code, _, text = _read_staged_unit_file(root, vpath, max_text_bytes)
            if text is None:
                discovered_files.append({"path": disp_path, "tier": tier_name, "layer": orig_prov, "status": st_code})
                if st_code != "masked":
                    unsafe_hit |= st_code in _UNSAFE_STATUSES
                    errors.append({"code": f"steamvr_env_dropin_{st_code}", "message": f"{disp_path}: {st_code}"})
                continue
            is_from_user_seed = False

        if is_from_user_seed:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = "\x00"
            if "\x00" in text:
                unsafe_hit = True
                errors.append({"code": "user_steamvr_dropin_not_inert_env_only", "message": f"{disp_path}: invalid text"})
                continue
        parsed = parse_systemd_env_dropin(text, require_inert_env_only=is_from_user_seed)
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
                k for k in parsed["env"] if k in RECOMMENDED_STEAMVR_USER_ENV or k == SWAPCHAIN_LAYER_DISABLE_ENV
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

    merged_env = apply_systemd_env_ops(all_env_ops, all_unset_ops)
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
            env_errors.append({"code": "active_steamvr_basalt_env_missing", "message": "Effective steamvr.service environment omits PICO4_SLAM_BACKEND=basalt."})
        elif backend != "basalt":
            effective_basalt_summary["PICO4_SLAM_BACKEND"] = "<overridden>"
            env_errors.append({"code": "active_steamvr_slam_backend_overridden", "message": "Effective steamvr.service environment overrides PICO4_SLAM_BACKEND away from 'basalt'."})
        else:
            effective_basalt_summary["PICO4_SLAM_BACKEND"] = "basalt"

        # pico4_slam.c:82 default PICO4_SLAM=true (valid when omitted, never disabled/invalid)
        slam_flag = merged_env.get("PICO4_SLAM")
        if slam_flag is None:
            effective_basalt_summary["PICO4_SLAM"] = "<default:true>"
        else:
            norm_slam = slam_flag.strip().lower()
            if norm_slam in _TRUTHY_SLAM_VALUES:
                effective_basalt_summary["PICO4_SLAM"] = "1" if slam_flag == "1" else "<truthy>"
            elif norm_slam in _FALSY_ENV_VALUES:
                effective_basalt_summary["PICO4_SLAM"] = "<disabled>"
                env_errors.append({"code": "active_steamvr_slam_disabled", "message": "Effective steamvr.service environment disables 6DoF SLAM via PICO4_SLAM."})
            else:
                effective_basalt_summary["PICO4_SLAM"] = "<invalid>"
                env_errors.append({"code": "active_steamvr_slam_invalid", "message": "Effective steamvr.service environment sets an invalid PICO4_SLAM boolean value."})

        # Pin VIT_SYSTEM_LIBRARY_PATH (required) and PICO4_SLAM_VIO_CONFIG (optional: pico4_slam.c:140 default)
        # to the exact canonical verified targets from inspect_basalt_slam()
        for env_key, default_vpath, canonical_expected, allow_omitted in (
            ("VIT_SYSTEM_LIBRARY_PATH", BASALT_SO_PATH, verified_basalt_so_vpath, False),
            ("PICO4_SLAM_VIO_CONFIG", BASALT_VIO_CONFIG_PATH, verified_vio_config_vpath, True),
        ):
            raw_val = merged_env.get(env_key)
            if raw_val is None:
                if allow_omitted:
                    if canonical_expected is not None:
                        effective_basalt_summary[env_key] = f"<default:/{default_vpath}>"
                    else:
                        env_errors.append({"code": f"active_steamvr_{env_key.lower()}_unverified", "message": f"Default /{default_vpath} for {env_key} failed FOSS verification."})
                else:
                    env_errors.append({"code": "active_steamvr_basalt_env_missing", "message": f"Effective steamvr.service environment omits {env_key}=/{default_vpath}."})
                continue
            if not raw_val or not raw_val.startswith("/") or "\x00" in raw_val or "\\" in raw_val or ".." in raw_val.split("/"):
                unsafe_hit = True
                effective_basalt_summary[env_key] = "<unsafe>"
                env_errors.append({"code": f"active_steamvr_{env_key.lower()}_unsafe", "message": f"Effective steamvr.service {env_key} is not a safe absolute path."})
                continue
            norm_val = normalize_vpath(raw_val)
            tlk = root.resolve(norm_val)
            if tlk.status in _UNSAFE_STATUSES:
                unsafe_hit = True
                effective_basalt_summary[env_key] = "<unsafe>"
                env_errors.append({"code": f"active_steamvr_{env_key.lower()}_{tlk.status}", "message": f"Effective steamvr.service {env_key} resolves via unsafe symlink ({tlk.status})."})
            elif tlk.status != "file" or tlk.resolved_vpath is None:
                effective_basalt_summary[env_key] = "<missing>"
                env_errors.append({"code": f"active_steamvr_{env_key.lower()}_missing", "message": f"Effective steamvr.service {env_key} target is absent ({tlk.status})."})
            elif canonical_expected is None or tlk.resolved_vpath != canonical_expected:
                effective_basalt_summary[env_key] = "<mismatched>"
                env_errors.append(
                    {
                        "code": f"active_steamvr_{env_key.lower()}_mismatch",
                        "message": f"Effective steamvr.service {env_key} does not canonically resolve to the verified /{default_vpath} target.",
                    }
                )
            else:
                effective_basalt_summary[env_key] = f"/{default_vpath}" if raw_val == f"/{default_vpath}" else "<equivalent-link>"

        missing_pacing = [k for k in RECOMMENDED_STEAMVR_PACING_ENV if k not in merged_env]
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
            errors.append({"code": "steamvr_service_missing", "message": "No staged steamvr.service in the supported user-unit paths."})
        elif winning_unit is not None and winning_unit["status"] == "ok" and launch_status != "ok":
            errors.append({"code": f"steamvr_service_{launch_status}", "message": f"Effective steamvr.service: {launch_status}."})
    all_errors = [*errors, *env_errors]
    status = all_errors[0]["code"] if all_errors else ("ok" if has_any_unit_or_dropin else "missing")
    return {
        "status": status,
        "user_seed_dropin_observed": user_seed_dropin_seen,
        "winning_unit": winning_unit,
        "launch_status": launch_status,
        "files": discovered_files,
        "effective_basalt_env": effective_basalt_summary,
        "effective_pacing_env": {
            k: (merged_env[k] if merged_env[k] == RECOMMENDED_STEAMVR_PACING_ENV[k] else "<custom>")
            for k in RECOMMENDED_STEAMVR_PACING_ENV
            if k in merged_env
        },
        "observed_sources": sorted(observed_sources),
        "errors": all_errors,
        "unsafe": unsafe_hit,
        "ready_for_owner_bringup": status == "ok",
    }


def inspect_active_user_handoff(
    root: Any,
    home_root: Any,
    *,
    normalize_vpath: Callable[[str], str],
    contract: Any,
    user_config_dir: Path | None,
    home_rel: str,
    max_text_bytes: int,
    owner_steamvr_present: bool,
    verified_basalt_so_vpath: str | None,
    verified_vio_config_vpath: str | None,
    owner_gaps: list[dict[str, str]],
    foss_errors: list[dict[str, str]],
    foss_warnings: list[dict[str, str]],
) -> dict[str, Any]:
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
    default_log_outside_home = (
        default_log_entry["resolved"].status == "dir"
        and not _is_within_vdir(default_log_entry["resolved"].resolved_vpath or "", home_rel)
    )
    steam_entries = {nm: _inspect_vpath_entry(home_root, f"{home_rel}/.steam/{nm}") for nm in ("steam", "root")}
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
            "steamvr_vrsettings": {"path": f"/{default_vrset_vpath}", "status": "missing", "config_dir_overridden": False},
            "steam_logs_dir": {"path": f"/{default_log_dir_vpath}", "status": "missing"},
            "steam_symlinks": {},
            "steamvr_env_dropins": dropin_report,
            "errors": [],
        }

    active_errors: list[dict[str, str]] = []
    observed_sources: set[str] = set(dropin_report.get("observed_sources") or [])
    unsafe_hit = bool(dropin_report.get("unsafe"))

    def _read_active_file(vpath: str, disp_path: str, code_prefix: str) -> tuple[bytes | None, str | None, str]:
        nonlocal unsafe_hit
        if user_config_dir is not None:
            skind, shost = _inspect_seed_entry_nofollow(user_config_dir, vpath)
            if skind == "symlinked_parent":
                unsafe_hit = True
                observed_sources.add("user_config_dir")
                active_errors.append({"code": "user_seed_symlinked_parent", "message": f"{disp_path}: symlinked parent disallowed in private user-config seed."})
                return None, "user_config_dir", "user_seed_symlinked_parent"
            if skind == "symlink":
                unsafe_hit = True
                observed_sources.add("user_config_dir")
                active_errors.append({"code": f"{code_prefix}_seed_symlink", "message": f"{disp_path}: symlink disallowed for config file in private user-config seed."})
                return None, "user_config_dir", "user_seed_config_symlink"
            if skind == "file" and shost is not None:
                observed_sources.add("user_config_dir")
                data, _ = _read_regular_nofollow(shost, max_text_bytes)
                if data is None:
                    active_errors.append({"code": f"{code_prefix}_unreadable", "message": f"{disp_path}: unreadable"})
                    return None, "user_config_dir", "unreadable"
                return data, "user_config_dir", "file"
            if skind not in ("absent",):
                st_c = "directory_decoy" if skind == "dir" else skind
                observed_sources.add("user_config_dir")
                active_errors.append({"code": f"{code_prefix}_{st_c}", "message": f"{disp_path}: {st_c}"})
                return None, "user_config_dir", st_c

        entry = _inspect_vpath_entry(root, vpath)
        if entry["present"]:
            observed_sources.add(entry["raw_layer"] or entry["resolved"].layer or "base_root")
        data, lk, _ = root.read_bytes(vpath, max_bytes=max_text_bytes)
        if data is None:
            st_c = "directory_decoy" if lk.status == "dir" else lk.status
            if st_c in _UNSAFE_STATUSES:
                unsafe_hit = True
            active_errors.append({"code": f"{code_prefix}_{st_c}", "message": f"{disp_path}: {st_c}"})
            return None, entry["raw_layer"] or lk.layer, st_c
        return data, entry["raw_layer"] or lk.layer, "file"

    # 1. Active openvrpaths.vrpath
    effective_cfg_dir_vpath = default_cfg_dir_vpath
    effective_log_dir_vpath = default_log_dir_vpath
    config_dir_overridden = False
    vrpath_raw, vrpath_src, vrpath_st = _read_active_file(vrpath_vpath, f"/{vrpath_vpath}", "active_openvrpaths")
    vrpath_report: dict[str, Any] = {"path": f"/{vrpath_vpath}", "status": vrpath_st, "layer": vrpath_src}
    vrpath_ok = False
    if vrpath_raw is not None:
        try:
            vrpath_doc = json.loads(vrpath_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            vrpath_report["status"] = "malformed_json"
            active_errors.append({"code": "active_openvrpaths_malformed_json", "message": f"Active /{vrpath_vpath} contains malformed JSON."})
        else:
            vp_errs = contract.validate_openvrpaths(vrpath_doc, require_user_dirs=True)
            if vp_errs:
                vrpath_report["status"] = "invalid"
                vrpath_report["contract_errors"] = vp_errs
                active_errors.append({"code": "active_openvrpaths_invalid", "message": f"Active /{vrpath_vpath}: " + "; ".join(vp_errs)})
            else:
                cfg_norm = normalize_vpath(vrpath_doc["config"][0])
                log_norm = normalize_vpath(vrpath_doc["log"][0])
                home_prefix = home_rel + "/"
                if not cfg_norm.startswith(home_prefix):
                    unsafe_hit = True
                    vrpath_report["status"] = "config_path_outside_user_home"
                    active_errors.append({"code": "active_openvrpaths_config_outside_home", "message": f"Active /{vrpath_vpath} config path escapes /{home_rel}/."})
                elif not log_norm.startswith(home_prefix):
                    unsafe_hit = True
                    vrpath_report["status"] = "log_path_outside_user_home"
                    active_errors.append({"code": "active_openvrpaths_log_outside_home", "message": f"Active /{vrpath_vpath} log path escapes /{home_rel}/."})
                else:
                    effective_cfg_dir_vpath = cfg_norm
                    effective_log_dir_vpath = log_norm
                    config_dir_overridden = effective_cfg_dir_vpath != default_cfg_dir_vpath
                    vrpath_report.update(
                        status="ok",
                        effective_config_dir_is_default=not config_dir_overridden,
                        effective_log_dir_is_default=(effective_log_dir_vpath == default_log_dir_vpath),
                    )
                    vrpath_ok = True

    # 2. Effective active steamvr.vrsettings (following openvrpaths config[0])
    effective_vrset_vpath = f"{effective_cfg_dir_vpath}/steamvr.vrsettings"
    vrset_disp_path = f"/{effective_vrset_vpath}" if not config_dir_overridden else f"/{home_rel}/<overridden-config>/steamvr.vrsettings"
    vrset_raw, vrset_src, vrset_st = _read_active_file(effective_vrset_vpath, vrset_disp_path, "active_steamvr_settings")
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
            active_errors.append({"code": "active_steamvr_settings_malformed_json", "message": f"Active effective SteamVR settings ({vrset_disp_path}) contains malformed JSON."})
        else:
            vs_errs = contract.validate_steamvr_settings(vrset_doc, require_runtime_flags=True)
            if vs_errs:
                vrset_report["status"] = "overridden_invalid" if config_dir_overridden else "invalid"
                vrset_report["contract_errors"] = vs_errs
                active_errors.append({"code": "active_steamvr_settings_invalid", "message": f"Active effective SteamVR settings ({vrset_disp_path}): " + "; ".join(vs_errs)})
            else:
                vrset_report["status"] = "ok"
                vrset_ok = True

    # 3. Effective Steam logs directory
    log_display_path = f"/{default_log_dir_vpath}" if effective_log_dir_vpath == default_log_dir_vpath else f"/{home_rel}/<overridden-log-dir>"
    seed_log_kind = _inspect_seed_entry_nofollow(user_config_dir, effective_log_dir_vpath)[0] if user_config_dir is not None else "absent"
    if seed_log_kind == "symlinked_parent":
        unsafe_hit = True
        observed_sources.add("user_config_dir")
        log_report: dict[str, Any] = {"path": log_display_path, "status": "user_seed_symlinked_parent", "layer": "user_config_dir"}
        active_errors.append({"code": "user_seed_symlinked_parent", "message": f"{log_display_path}: symlinked parent disallowed in private user-config seed."})
    elif seed_log_kind == "symlink":
        unsafe_hit = True
        observed_sources.add("user_config_dir")
        log_report = {"path": log_display_path, "status": "user_seed_logs_symlink", "layer": "user_config_dir"}
        active_errors.append({"code": "active_steam_logs_seed_symlink", "message": f"{log_display_path}: symlink disallowed for Steam logs directory in private user-config seed."})
    elif seed_log_kind in ("file", "special", "non_dir_parent"):
        observed_sources.add("user_config_dir")
        log_report = {"path": log_display_path, "status": seed_log_kind, "layer": "user_config_dir"}
        active_errors.append({"code": "active_steam_logs_not_dir", "message": f"Active Steam logs path {log_display_path} is not a directory ({seed_log_kind})."})
    else:
        log_lk = home_root.resolve(effective_log_dir_vpath)
        log_report = {"path": log_display_path, "status": log_lk.status, "layer": log_lk.layer}
        if log_lk.layer:
            observed_sources.add(log_lk.layer)
        if log_lk.status in _UNSAFE_STATUSES:
            unsafe_hit = True
            active_errors.append({"code": f"active_steam_logs_{log_lk.status}", "message": f"Active Steam logs path {log_display_path}: unsafe symlink ({log_lk.status})"})
        elif log_lk.status == "missing":
            foss_warnings.append({"code": "active_steam_logs_dir_missing", "message": f"Steam logs directory {log_display_path} is absent (expected by openvrpaths.vrpath)."})
        elif log_lk.status != "dir":
            active_errors.append({"code": "active_steam_logs_not_dir", "message": f"Active Steam logs path {log_display_path} is not a directory ({log_lk.status})."})
        elif log_lk.resolved_vpath is None or not _is_within_vdir(log_lk.resolved_vpath, home_rel):
            unsafe_hit = True
            log_report["status"] = "outside_user_home"
            active_errors.append({"code": "active_steam_logs_outside_home", "message": f"Active Steam logs path {log_display_path} resolves outside /{home_rel}/."})

    # 4. .steam/{steam,root} symlinks
    expected_steam_dir_vpath = f"{home_rel}/.local/share/Steam"
    steam_symlinks_report: dict[str, dict[str, Any]] = {}
    missing_steam_links: list[str] = []
    for link_name in ("steam", "root"):
        lvpath = f"{home_rel}/.steam/{link_name}"
        if user_config_dir is not None and _inspect_seed_entry_nofollow(user_config_dir, lvpath)[0] == "symlinked_parent":
            unsafe_hit = True
            observed_sources.add("user_config_dir")
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": "user_seed_symlinked_parent", "layer": "user_config_dir"}
            active_errors.append({"code": "user_seed_symlinked_parent", "message": f"/{lvpath}: symlinked parent disallowed in private user-config seed."})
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
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": s_entry["status"], "layer": raw_layer}
            active_errors.append({"code": f"active_steam_symlink_{link_name}_{s_entry['status']}", "message": f"/{lvpath}: unsafe symlink ({s_entry['status']})"})
        elif not s_entry["present"]:
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": "missing"}
            missing_steam_links.append(f"/{lvpath}")
        elif s_entry["parent_status"] != "dir":
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": f"parent_{s_entry['parent_status']}", "layer": raw_layer}
            active_errors.append({"code": f"active_steam_symlink_{link_name}_parent_{s_entry['parent_status']}", "message": f"/{lvpath}: parent directory invalid ({s_entry['parent_status']})."})
        elif raw_kind != "symlink":
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": f"not_symlink_{raw_kind}", "layer": raw_layer}
            active_errors.append({"code": f"active_steam_symlink_{link_name}_not_symlink", "message": f"/{lvpath} should be a symlink to {_STEAM_LINK_REL_TARGET} (got {raw_kind})."})
        elif res.status != "dir" or res.resolved_vpath != expected_steam_dir_vpath:
            steam_symlinks_report[link_name] = {"path": f"/{lvpath}", "status": "unexpected_target", "layer": raw_layer}
            active_errors.append({"code": f"active_steam_symlink_{link_name}_unexpected_target", "message": f"/{lvpath} does not resolve to /{expected_steam_dir_vpath} (status={res.status})."})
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
                "message": "Steam compatibility symlink(s) absent (recommended -> ../.local/share/Steam): " + ", ".join(missing_steam_links),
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
    ready = vrpath_ok and vrset_ok and not all_active_errors and dropin_report["ready_for_owner_bringup"]

    if ready:
        overall_user_status = "ok"
    elif unsafe_hit:
        overall_user_status = "unsafe"
    elif not vrpath_ok and vrpath_report["status"] == "missing" and not vrset_ok and vrset_report["status"] == "missing":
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
        "source_mode": "user_config_dir_overlay" if user_config_dir is not None else "base_root_only",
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
