# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared inert systemd environment parsing and staged Gamescope drop-in check."""

from __future__ import annotations

import re
from typing import TypedDict

from ._paths import TwoLayerRoot

BASALT_SO_PATH = "usr/lib/libbasalt.so"
BASALT_VIO_CONFIG_PATH = "usr/share/pico4-basalt/pico4-vio.json"


STEAMVR_USER_ENV_DROPIN_FILENAME = "60-pico4-env.conf"
STEAMVR_USER_ENV_DROPIN_REL = (
    f".config/systemd/user/steamvr.service.d/{STEAMVR_USER_ENV_DROPIN_FILENAME}"
)
SWAPCHAIN_LAYER_DISABLE_ENV = "PICO4_SWAPCHAIN_USAGE_DISABLE"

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


_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# Allowlists for privacy-safe reporting (never echo custom owner filenames/sections/directives)
_KNOWN_STEAMVR_DROPIN_NAMES: frozenset[str] = frozenset(
    {"50-pico4.conf", STEAMVR_USER_ENV_DROPIN_FILENAME}
)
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
    | frozenset(
        {"Environment", "UnsetEnvironment", "WantedBy", "RequiredBy", "Also", "Alias"}
    )
)


def _safe_section_label(section: str) -> str:
    return section if section in _SAFE_SYSTEMD_SECTIONS else "<custom-section>"


def _safe_directive_label(key: str) -> str:
    return key if key in _SAFE_REPORTED_KEYS else "<custom-directive>"


EXPECTED_GAMESCOPE_DROPIN_ENV: dict[str, str] = {
    "WLR_LIBINPUT_NO_DEVICES": "1",
    "MESA_LOADER_DRIVER_OVERRIDE": "zink",
}


class ParsedEnvironment(TypedDict):
    env: dict[str, str]
    env_ops: list[tuple[str, ...]]
    unset_ops: list[tuple[str, ...]]
    exec_start: list[str]
    unsupported_features: list[str]
    violations: list[str]
    inert_env_only: bool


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
        if spec[0] == "key" or (
            spec[0] == "exact" and effective.get(spec[1]) == spec[2]
        ):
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
) -> ParsedEnvironment:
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
            violations.append(
                f"line {line_no}: line continuation disallowed in inert drop-in"
            )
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
                violations.append(
                    f"line {line_no}: disallowed systemd section {_safe_section_label(current_section)}"
                )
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
                violations.append(
                    f"line {line_no}: malformed assignment missing directive name"
                )
            elif current_section == "[Service]":
                _add_unsupported("malformed_service_line")
            continue

        if require_inert_env_only:
            if current_section != "[Service]":
                violations.append(
                    f"line {line_no}: directive {_safe_directive_label(key)} outside [Service]"
                )
                continue
            if key != "Environment":
                violations.append(
                    f"line {line_no}: disallowed directive {_safe_directive_label(key)}"
                )
                continue
            if not rhs:
                violations.append(
                    f"line {line_no}: empty Environment= reset disallowed in inert drop-in"
                )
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
                    violations.append(
                        f"line {line_no}: malformed Environment= ({tok_err})"
                    )
                else:
                    _add_unsupported("malformed_environment_line")
                continue
            for item in tokens:
                if "=" not in item:
                    if require_inert_env_only:
                        violations.append(
                            f"line {line_no}: Environment token missing '='"
                        )
                    else:
                        _add_unsupported("malformed_environment_line")
                    continue
                ek, ev = item.split("=", 1)
                if not _ENV_VAR_NAME_RE.match(ek):
                    if require_inert_env_only:
                        violations.append(
                            f"line {line_no}: invalid environment variable name"
                        )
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
        elif (
            key in _UNSUPPORTED_ENV_KEYS
            or "environment" in key.lower()
            or "credential" in key.lower()
        ):
            lbl = _safe_directive_label(key)
            _add_unsupported(
                f"unsupported_directive_{lbl}"
                if lbl != "<custom-directive>"
                else "unsupported_env_directive"
            )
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


def inspect_gamescope_dropin(
    root: TwoLayerRoot, foss_errors: list[dict[str, str]]
) -> dict[str, object]:
    dropin_vpath = "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf"
    dropin_bytes, dropin_lk, dropin_err = root.read_bytes(dropin_vpath)
    dropin_report: dict[str, object] = {
        "path": f"/{dropin_vpath}",
        "status": dropin_lk.status,
        "parsed_env": {},
        "missing_env": [],
    }
    if dropin_bytes is None:
        foss_errors.append(
            {
                "code": f"gamescope_dropin_{dropin_lk.status}",
                "message": f"/{dropin_vpath}: {dropin_err or dropin_lk.status}",
            }
        )
    else:
        parsed_gs = parse_systemd_env_dropin(
            dropin_bytes.decode("utf-8", errors="replace")
        )
        parsed_env = parsed_gs["env"]
        dropin_report["parsed_env"] = parsed_env
        if parsed_gs["unsupported_features"]:
            dropin_report["unsupported_features"] = parsed_gs["unsupported_features"]
            foss_errors.append(
                {
                    "code": "gamescope_dropin_unsupported_override",
                    "message": f"/{dropin_vpath}: unsupported or ambiguous systemd syntax ("
                    + ", ".join(parsed_gs["unsupported_features"])
                    + ")",
                }
            )
        missing_env = [
            f"{k}={v}"
            for k, v in EXPECTED_GAMESCOPE_DROPIN_ENV.items()
            if parsed_env.get(k) != v
        ]
        dropin_report["missing_env"] = missing_env
        if missing_env:
            foss_errors.append(
                {
                    "code": "gamescope_dropin_env_mismatch",
                    "message": f"/{dropin_vpath} missing required Environment entries: {', '.join(missing_env)}",
                }
            )
    return dropin_report
