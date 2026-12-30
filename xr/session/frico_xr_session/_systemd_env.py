# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared inert systemd environment parsing and staged Gamescope drop-in check."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
from typing import TypedDict

from ._paths import _UNSAFE_PATH_STATUSES, TwoLayerRoot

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


@dataclass(frozen=True)
class PinnedBaseFile:
    """Exact read-only base-layer pin for a packaged MIT session support file."""

    vpath: str
    mode: int
    size: int
    sha256: str


PACKAGED_DECKARD_MESAVARS_PATH = "/usr/share/deckard/mesavars.sh"
PACKAGED_DECKARD_MESAVARS_VPATH = "usr/share/deckard/mesavars.sh"
PACKAGED_DECKARD_MESAVARS_ENV: tuple[tuple[str, str], ...] = (
    ("MESA_GL_VERSION_OVERRIDE", "4.3"),
    ("MESA_GLSL_VERSION_OVERRIDE", "430"),
    ("VRCOMPOSITOR_TU_DEBUG", "sysmem,preempt"),
)

# Public MIT deckard-steamvr-session 1.6.1-8 (aarch64) base-layer pins.
PACKAGED_MESAVARS_PIN = PinnedBaseFile(
    vpath=PACKAGED_DECKARD_MESAVARS_VPATH,
    mode=0o755,
    size=787,
    sha256="4c642e067d933154c401b931665b5c64c8f4a1be1bed5975ea14424b65e18938",
)
PACKAGED_GAMESCOPE_SERVICE_PIN = PinnedBaseFile(
    vpath="usr/lib/systemd/user/gamescope-session.service",
    mode=0o644,
    size=1079,
    sha256="41f2c2f77f6908801607ec97db5b4880c5945f6462b1dfc3c399d3b259af8576",
)
PACKAGED_GAMESCOPE_TARGET_PIN = PinnedBaseFile(
    vpath="usr/lib/systemd/user/gamescope-session.target",
    mode=0o644,
    size=446,
    sha256="a1ef74b0a9d7268ef3692bfbea251f32f5460938b07bb0105be507a88b9d86b2",
)
PACKAGED_GAMESCOPE_SUPPORT_PINS: tuple[PinnedBaseFile, ...] = (
    PACKAGED_MESAVARS_PIN,
    PinnedBaseFile(
        vpath="usr/lib/steamos/gamescope-session",
        mode=0o755,
        size=4074,
        sha256="4ff87b69c6c30becef8b9b0e4ab0d44f126202898c0531ae9e969b46d5507db1",
    ),
    PinnedBaseFile(
        vpath="usr/lib/steamos/gamescope-onready",
        mode=0o755,
        size=676,
        sha256="dc21cbf655f1abf4a8e6223b6d3c9e544b0a20d5ef4c541c7d8a96f089680570",
    ),
    PinnedBaseFile(
        vpath="usr/lib/steamos/gamescope-cleanup",
        mode=0o755,
        size=385,
        sha256="0e2850063f046ec268e01aec13a98bb8bbecc96ef65c9bcbf9937512518cd6a8",
    ),
    PinnedBaseFile(
        vpath="usr/lib/steamos/gamescope-env-list",
        mode=0o755,
        size=1104,
        sha256="09ab8bda06edb8590127a9e2a1e0971a1721a8e3c69a75dc7d279a3e625d781b",
    ),
)


def summarize_packaged_env(merged_env: dict[str, str]) -> dict[str, str]:
    """Return a privacy-safe summary of the reviewed packaged mesavars assignments."""
    return {
        key: expected if merged_env[key] == expected else "<custom>"
        for key, expected in PACKAGED_DECKARD_MESAVARS_ENV
        if key in merged_env
    }


def _upper_layer_shadow_status(root: TwoLayerRoot, vpath: str) -> str | None:
    """Reject ``vpath`` if any layer above ``base_root`` shadows it or an ancestor."""
    parts = vpath.split("/")
    upper_roots: list[Path] = []
    if root._scoped_layer is not None:
        _sc_name, sc_root, sc_norm, sc_prefix, _sc_anc = root._scoped_layer
        if vpath == sc_norm or vpath.startswith(sc_prefix):
            upper_roots.append(sc_root)
    for layer_name, layer_root in root._layers:
        if layer_name != "base_root":
            upper_roots.append(layer_root)

    dir_flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    for layer_root in upper_roots:
        try:
            cur_fd = os.open(layer_root, dir_flags)
        except OSError:
            return "unreadable"
        try:
            for idx, part in enumerate(parts):
                try:
                    st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
                except FileNotFoundError:
                    break
                except OSError:
                    return "unreadable"
                if stat.S_ISLNK(st.st_mode):
                    lk = root.resolve("/".join(parts[: idx + 1]))
                    if lk.status in _UNSAFE_PATH_STATUSES:
                        return lk.status
                    return "shadowed"
                if idx < len(parts) - 1:
                    if not stat.S_ISDIR(st.st_mode):
                        return "shadowed"
                    try:
                        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    except OSError:
                        return "unreadable"
                    os.close(cur_fd)
                    cur_fd = next_fd
                else:
                    return "shadowed"
        finally:
            os.close(cur_fd)
    return None


def _open_confined_base_leaf(
    root: TwoLayerRoot, vpath: str
) -> tuple[int | None, os.stat_result | None, str]:
    """Open a single-link regular file strictly inside ``base_root`` without following symlinks."""
    shadow = _upper_layer_shadow_status(root, vpath)
    if shadow is not None:
        return None, None, shadow

    parts = vpath.split("/")
    dir_flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        cur_fd = os.open(root.base_root, dir_flags)
    except OSError:
        return None, None, "unreadable"
    try:
        for idx, part in enumerate(parts[:-1]):
            try:
                st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
            except FileNotFoundError:
                return None, None, "missing"
            except OSError:
                return None, None, "unreadable"
            if stat.S_ISLNK(st.st_mode):
                lk = root.resolve("/".join(parts[: idx + 1]))
                if lk.status in _UNSAFE_PATH_STATUSES:
                    return None, None, lk.status
                return None, None, "symlink"
            if not stat.S_ISDIR(st.st_mode):
                return None, None, "non_directory_parent"
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError:
                return None, None, "unreadable"
            os.close(cur_fd)
            cur_fd = next_fd

        leaf = parts[-1]
        try:
            lst = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None, None, "missing"
        except OSError:
            return None, None, "unreadable"
        if stat.S_ISLNK(lst.st_mode):
            lk = root.resolve(vpath)
            if lk.status in _UNSAFE_PATH_STATUSES:
                return None, None, lk.status
            return None, None, "symlink"
        if stat.S_ISDIR(lst.st_mode):
            return None, None, "directory_decoy"
        if not stat.S_ISREG(lst.st_mode):
            return None, None, "special"

        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except OSError:
            return None, None, "unreadable"
    finally:
        os.close(cur_fd)

    try:
        fst = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None, None, "unreadable"
    if not stat.S_ISREG(fst.st_mode):
        os.close(fd)
        return None, None, "special"
    if fst.st_nlink != 1:
        os.close(fd)
        return None, None, "hardlink"
    return fd, fst, "ok"


def verify_pinned_base_file(root: TwoLayerRoot, pin: PinnedBaseFile) -> str:
    """Verify exact mode, size, SHA-256, single-link regularity, and non-shadowed base confinement."""
    fd, fst, status = _open_confined_base_leaf(root, pin.vpath)
    if fd is None or fst is None:
        return status
    try:
        if stat.S_IMODE(fst.st_mode) != pin.mode:
            return "mode_mismatch"
        if fst.st_size != pin.size:
            return "pin_mismatch"
        chunks: list[bytes] = []
        total = 0
        while total <= pin.size:
            try:
                chunk = os.read(fd, pin.size + 1 - total)
            except OSError:
                return "unreadable"
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) != pin.size:
            return "pin_mismatch"
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), pin.sha256):
            return "pin_mismatch"
        return "matched"
    finally:
        os.close(fd)


def verify_base_vendor_unit_file(root: TwoLayerRoot, vpath: str, max_bytes: int) -> str:
    """Verify an unpinned base vendor unit is regular, single-link, non-executable, and unshadowed."""
    fd, fst, status = _open_confined_base_leaf(root, vpath)
    if fd is None or fst is None:
        return status
    try:
        if fst.st_size <= 0:
            return "masked"
        if fst.st_size > max_bytes:
            return "unreadable"
        if fst.st_mode & 0o111:
            return "mode_mismatch"
        return "ok"
    finally:
        os.close(fd)


class ParsedEnvironment(TypedDict):
    env: dict[str, str]
    env_ops: list[tuple[str, ...]]
    unset_ops: list[tuple[str, ...]]
    exec_start: list[str]
    packaged_env_file: str | None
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
    *,
    env_file_vars: tuple[tuple[str, str], ...] = (),
) -> dict[str, str]:
    """Apply ordered ``Environment=`` ops, reviewed ``EnvironmentFile=`` vars, then final ``UnsetEnvironment=``."""
    assigned: dict[str, str] = {}
    for op in env_ops:
        if op[0] == "clear":
            assigned.clear()
        elif op[0] == "set":
            assigned[op[1]] = op[2]

    for key, value in env_file_vars:
        assigned[key] = value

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
    allow_packaged_mesavars_env_file: bool = False,
    reject_exec_start_pre: bool = False,
) -> ParsedEnvironment:
    """Parse systemd ``[Service]`` environment directives and collect ``ExecStart=`` assignments.

    Accurately separates ``Environment=`` assignments/resets from ``UnsetEnvironment=``
    (empty reset, key-only, and exact ``KEY=VALUE``), follows standard ``systemd.syntax(7)``
    continuations (skipping comment lines and ending continuations on blank lines), ignores
    unrelated ``[Service]`` keys in system units/non-seed drop-ins, fails
    closed on malformed env input or unresolved environment/credential overrides without
    echoing custom names/values, and enforces a strict single-line ``[Service]`` +
    ``Environment=KEY=VALUE`` allowlist when ``require_inert_env_only=True``.
    When ``allow_packaged_mesavars_env_file=True`` (opt-in for verified base vendor units only),
    accepts at most one exact non-continued ``EnvironmentFile=/usr/share/deckard/mesavars.sh``.
    ``reject_exec_start_pre`` flags even empty resets of launcher preparation.
    """
    env_ops: list[tuple[str, ...]] = []
    unset_ops: list[tuple[str, ...]] = []
    exec_start: list[str] = []
    violations: list[str] = []
    unsupported: list[str] = []
    current_section: str | None = None
    allow_mesavars = allow_packaged_mesavars_env_file and not require_inert_env_only
    env_file_count = 0
    packaged_env_file: str | None = None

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
        elif key == "EnvironmentFile":
            env_file_count += 1
            if (
                allow_mesavars
                and env_file_count == 1
                and not had_continuation
                and rhs == PACKAGED_DECKARD_MESAVARS_PATH
            ):
                packaged_env_file = PACKAGED_DECKARD_MESAVARS_PATH
            else:
                packaged_env_file = None
                _add_unsupported("unsupported_directive_EnvironmentFile")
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
        elif key == "ExecStartPre" and reject_exec_start_pre:
            _add_unsupported("unsupported_directive_ExecStartPre")
        elif key == "ExecStart":
            exec_start.append(rhs)

    effective = apply_systemd_env_ops(env_ops, unset_ops)
    if require_inert_env_only and not effective and not violations:
        violations.append("inert environment drop-in defines no Environment= entries")

    return {
        "env_ops": env_ops,
        "unset_ops": unset_ops,
        "exec_start": exec_start,
        "packaged_env_file": packaged_env_file,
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
