# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fail-closed safety and policy gate for PICO 4 target overlay staging.

Enforces defense-in-depth independently of the curated package allowlist:
  - Never stages authentication, PAM, SSH, sudo, user-account, or autologin configs.
  - Never stages networking credentials or DHCP servers.
  - Never stages startup of privileged services (systemd system units/presets/sleep hooks).
  - Never stages permission grants (polkit rules, udev MODE/GROUP/OWNER/RUN rules, setuid/setgid).
  - Never stages project-specific remote updaters, preinit hooks, or ALPM hooks.
  - Never stages unsafe debug defaults (coredump retention, aggressive sysctl overrides).
  - Never stages proprietary firmware, vendor SLAM blobs, Steam Client, or SteamVR binaries.
"""

from __future__ import annotations

from collections.abc import Iterable
import re

from .dsp_helper_asset import DSP_RUNTIME_HELPER_REL
from .standalone_session import (
    IDENTITY_REL,
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    standalone_asset_identity,
    validate_standalone_helper_content,
    validate_standalone_unit_content,
)

# Exact paths or prefixes (normalized without leading '/') ALWAYS refused in the staged overlay.
FORBIDDEN_PATH_PREFIXES: tuple[tuple[str, str], ...] = (
    # Privileged service startup & systemd system-level policy
    ("usr/lib/systemd/system/", "privileged systemd system unit/drop-in"),
    ("etc/systemd/system/", "privileged systemd system unit/drop-in"),
    (
        "usr/lib/systemd/system-preset/",
        "systemd preset auto-enabling privileged services",
    ),
    ("etc/systemd/system-preset/", "systemd preset auto-enabling privileged services"),
    ("usr/lib/systemd/system-sleep/", "privileged systemd-sleep hook"),
    ("usr/lib/systemd/logind.conf.d/", "system logind power-key policy override"),
    ("etc/systemd/logind.conf.d/", "system logind power-key policy override"),
    # Authentication, PAM, SSH, accounts, autologin, sudo
    ("etc/pam.d/", "PAM authentication configuration"),
    ("usr/lib/pam.d/", "PAM authentication configuration"),
    ("etc/ssh/", "SSH daemon/client authentication configuration"),
    ("etc/sudoers", "sudo privilege configuration"),
    ("usr/lib/sysusers.d/", "system/user account creation"),
    ("etc/sysusers.d/", "system/user account creation"),
    ("home/", "user home/personal data path"),
    ("root/", "root account/SSH key path"),
    # Privilege & hardware permission grants
    ("usr/share/polkit-1/", "polkit privilege grant"),
    ("etc/polkit-1/", "polkit privilege grant"),
    ("usr/bin/steamos-polkit-helpers/", "polkit privilege helper"),
    ("usr/lib/udev/rules.d/", "udev hardware/device permission rule"),
    # Networking credentials & USB DHCP server
    ("etc/NetworkManager/system-connections/", "saved networking credentials"),
    ("var/lib/iwd/", "saved Wi-Fi credentials"),
    ("etc/wpa_supplicant/", "saved Wi-Fi credentials"),
    # Project-specific preinit, remote updaters, onboarding, ALPM hooks
    ("usr/lib/overpressure/", "Overpressure preinit/runtime hook"),
    ("usr/libexec/overpressure/", "Overpressure preinit/runtime helper"),
    ("usr/share/libalpm/hooks/", "privileged pacman ALPM hook"),
    # Debug coredump & global sysctl mutations
    ("etc/systemd/coredump.conf.d/", "debug coredump retention configuration"),
    ("etc/sysctl.d/", "global kernel sysctl override"),
    ("usr/lib/sysctl.d/", "global kernel sysctl override"),
    # Proprietary assets, firmware blobs, bionic stock SLAM, SteamVR/Steam
    ("usr/lib/firmware/", "proprietary hardware firmware path"),
    ("usr/lib/pico4-stock-slam/", "proprietary PICO OS bionic SLAM runtime path"),
    ("var/lib/pico4-stock/", "proprietary PICO OS stock asset copy"),
    ("opt/steamvr/", "proprietary SteamVR installation path"),
    # User-level Steam/SteamVR/PipeWire auto-start hooks
    ("usr/lib/systemd/user/steam.service.d/", "Steam client user service hook"),
    ("usr/lib/systemd/user/steamvr.service.d/", "SteamVR user service hook"),
    ("etc/systemd/user/steamvr.service.d/", "SteamVR user service hook"),
    (
        "usr/lib/systemd/user/pipewire.service.d/",
        "PipeWire user service auto-start hook",
    ),
)

FORBIDDEN_EXACT_PATHS: dict[str, str] = {
    "etc/shadow": "account credential store",
    "etc/shadow-": "account credential store",
    "etc/passwd": "system account database",
    "etc/gshadow": "group credential store",
    "etc/pico4/session.pam-env": "PAM autologin session environment",
    "etc/NetworkManager/conf.d/50-overpressure-usb.conf": "Overpressure USB gadget network config",
    "usr/lib/systemd/network/50-overpressure-usb.network": "Overpressure USB DHCP server config",
    "usr/bin/atomupd-manager": "project-specific updater stub",
    "usr/bin/overpressure-settings": "project-specific Overpressure settings/updater GUI",
    "usr/bin/pico4-onboarding": "project-specific Overpressure onboarding UI",
    "usr/bin/pico4-steamvr-switch": "Overpressure Steam session switcher",
    "usr/bin/pico4-support-bundle": "project-specific diagnostics bundle exporter",
    "usr/libexec/pico4/stock-slam": "proprietary PICO OS bionic SLAM launcher",
}

_SYSTEMD_USER_UNIT_RE = re.compile(
    r"^(?:usr/lib|etc)/systemd/user/[^/]+\.(?:service|socket|timer|target|path)$"
)
_UDEV_PERMISSION_GRANT_RE = re.compile(
    r"\b(?:MODE|GROUP|OWNER|RUN|PROGRAM)\s*[+:]?=|TAG\s*\+=\s*\"?uaccess\"?",
    re.IGNORECASE,
)
_POLKIT_RULE_RE = re.compile(r"\bpolkit\.addRule\b")
_NETWORK_SECRET_OR_DHCP_RE = re.compile(
    r"^\s*(?:psk|password|passphrase|presharedkey|private[-_]?key|wep[-_]?key\d*|"
    r"secret|802-1x\.password|dhcpserver\s*=\s*yes|emitdns|emitrouter)\b",
    re.IGNORECASE,
)
_USER_DROPIN_FORBIDDEN_KEY_RE = re.compile(
    r"^\s*(?:User|Group|AmbientCapabilities|CapabilityBoundingSet|ExecStart|ExecStartPre|"
    r"ExecStartPost|ExecStop|ExecStopPost|Wants|Requires|BindsTo|OnFailure|PAMName)\s*=",
    re.IGNORECASE,
)
_SCRIPT_FORBIDDEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"/usr/libexec/overpressure/lib\.sh"),
        "depends on unshipped /usr/libexec/overpressure/lib.sh",
    ),
    (re.compile(r"\boverpressure-update\b"), "references Overpressure remote updater"),
    (
        re.compile(r"\bfail-to-fastboot\b"),
        "references Overpressure fail-to-fastboot hook",
    ),
    (re.compile(r"\bpkexec\b"), "invokes polkit privilege escalation (pkexec)"),
    (re.compile(r"(?:^|[;&|]\s*)sudo\s+"), "invokes sudo privilege escalation"),
)

_BINARY_EXTENSIONS = frozenset(
    {".so", ".spv", ".png", ".gif", ".jpg", ".jpeg", ".webp", ".gz", ".xz", ".zst"}
)


class SafetyPolicyError(ValueError):
    """Raised when a staged candidate violates Frico's target safety policy."""


def check_path_safety(
    rel_path: str,
    *,
    allow_opt_in_standalone_session: bool = False,
    allow_dsp_runtime_helper: bool = False,
) -> list[str]:
    """Return safety violations for a normalized virtual rootfs path (no leading '/')."""
    violations: list[str] = []
    if not rel_path or rel_path.startswith("/") or "\x00" in rel_path:
        return [f"Unsafe non-normalized virtual path: {rel_path!r}"]
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return [f"Path traversal or empty segment in {rel_path!r}"]

    if rel_path in FORBIDDEN_EXACT_PATHS:
        violations.append(
            f"/{rel_path} blocked by safety policy ({FORBIDDEN_EXACT_PATHS[rel_path]})"
        )
    for prefix, reason in FORBIDDEN_PATH_PREFIXES:
        if rel_path.startswith(prefix):
            violations.append(f"/{rel_path} blocked by safety policy ({reason})")
    if _SYSTEMD_USER_UNIT_RE.match(rel_path) and not (
        allow_opt_in_standalone_session and rel_path == STANDALONE_UNIT_REL
    ):
        violations.append(
            f"/{rel_path} blocked by safety policy (systemd user unit file; avoid service auto-startup)"
        )
    if (
        rel_path in (STANDALONE_HELPER_REL, IDENTITY_REL)
        and not allow_opt_in_standalone_session
    ):
        violations.append(
            f"/{rel_path} blocked unless opt-in standalone session is explicitly enabled"
        )
    if rel_path == DSP_RUNTIME_HELPER_REL and not allow_dsp_runtime_helper:
        violations.append(
            f"/{rel_path} blocked unless manual DSP runtime helper is permitted for this profile"
        )
    return violations


def check_overlay_dir_mode(rel_path: str, mode: int) -> list[str]:
    """Verify an overlay directory has public read/traverse mode (0755) inside the private 0700 root."""
    label = "/" + rel_path if rel_path else "overlay/"
    violations = check_entry_mode_and_kind(rel_path or "overlay", "dir", mode)
    perm = mode & 0o7777
    if perm != 0o755:
        violations.append(
            f"{label}: overlay directory mode is {perm:04o}; expected 0755 so unprivileged guest apps can traverse it"
        )
    return violations


def check_entry_mode_and_kind(rel_path: str, kind: str, mode: int) -> list[str]:
    """Verify entry type and POSIX mode bits contain no suid/sgid, world-writable, or special files."""
    violations: list[str] = []
    if kind not in ("dir", "file", "symlink"):
        violations.append(f"/{rel_path}: disallowed entry kind {kind!r}")
        return violations
    if kind == "symlink":
        return violations
    perm = mode & 0o7777
    if perm & 0o6000:
        violations.append(f"/{rel_path}: setuid/setgid mode {perm:04o} is forbidden")
    if perm & 0o002:
        violations.append(f"/{rel_path}: world-writable mode {perm:04o} is forbidden")
    return violations


def _is_likely_binary(rel_path: str, data: bytes) -> bool:
    if data.startswith((b"\x7fELF", b"\x03\x02\x23\x07")):  # ELF or SPIR-V
        return True
    lower = rel_path.lower()
    if any(lower.endswith(ext) for ext in _BINARY_EXTENSIONS) or ".so." in lower:
        return True
    return b"\x00" in data[:4096]


def _non_comment_lines(text: str) -> Iterable[str]:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "//")):
            continue
        yield line


def scan_file_content_safety(
    rel_path: str,
    data: bytes,
    *,
    allow_opt_in_standalone_session: bool = False,
    allow_dsp_runtime_helper: bool = False,
) -> list[str]:
    """Scan staged text/config/script payloads for forbidden rules, credentials, or broken hooks."""
    violations: list[str] = []
    if rel_path == DSP_RUNTIME_HELPER_REL and not allow_dsp_runtime_helper:
        return [
            f"/{rel_path}: manual DSP runtime helper not permitted for this profile"
        ]
    if rel_path == IDENTITY_REL:
        import hashlib

        if not allow_opt_in_standalone_session or not standalone_asset_identity(
            rel_path, hashlib.sha256(data).hexdigest(), len(data)
        ):
            return [f"/{rel_path}: expected opt-in pinned identity client"]
        return []
    if rel_path == STANDALONE_HELPER_REL:
        if not allow_opt_in_standalone_session:
            return [f"/{rel_path}: opt-in standalone helper not enabled"]
        return validate_standalone_helper_content(data)
    if rel_path == STANDALONE_UNIT_REL:
        if not allow_opt_in_standalone_session:
            return [f"/{rel_path}: opt-in standalone user unit not enabled"]
        try:
            unit = data.decode("utf-8")
        except UnicodeDecodeError:
            return [f"/{rel_path}: expected a UTF-8 user unit"]
        return validate_standalone_unit_content(unit)
    if _is_likely_binary(rel_path, data):
        return violations

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return violations

    if rel_path.endswith(".rules"):
        for line in _non_comment_lines(text):
            if _UDEV_PERMISSION_GRANT_RE.search(line) or _POLKIT_RULE_RE.search(line):
                violations.append(
                    f"/{rel_path}: rule file grants permissions or executes privileged command ({line!r})"
                )

    if rel_path.startswith(
        ("etc/NetworkManager/", "etc/iwd/", "usr/lib/systemd/network/")
    ):
        for line in _non_comment_lines(text):
            if _NETWORK_SECRET_OR_DHCP_RE.search(line):
                violations.append(
                    f"/{rel_path}: network config sets credentials or DHCP server ({line!r})"
                )

    if rel_path.startswith(
        ("usr/lib/systemd/user/", "etc/systemd/user/")
    ) and rel_path.endswith(".conf"):
        for line in _non_comment_lines(text):
            if _USER_DROPIN_FORBIDDEN_KEY_RE.search(line):
                violations.append(
                    f"/{rel_path}: systemd user drop-in sets privileged/exec/activation key ({line!r})"
                )

    if rel_path.startswith(("usr/bin/", "usr/libexec/", "usr/local/bin/")):
        for line in _non_comment_lines(text):
            for pat, reason in _SCRIPT_FORBIDDEN_PATTERNS:
                if pat.search(line):
                    violations.append(f"/{rel_path}: script {reason} ({line!r})")

    return violations


def sanitize_staged_mode(kind: str, raw_mode: int) -> int:
    """Return a clean, non-suid, non-world-writable POSIX rootfs mode for staging."""
    if kind == "dir":
        return 0o755
    if kind == "symlink":
        return 0o777
    perm = raw_mode & 0o7777
    if perm & 0o6000:
        raise SafetyPolicyError(f"Refusing setuid/setgid mode {perm:04o}")
    if perm & 0o002:
        raise SafetyPolicyError(f"Refusing world-writable mode {perm:04o}")
    # Preserve execute bit cleanly on binaries/scripts while keeping owner-writable 0755/0644
    return 0o755 if (perm & 0o111) else 0o644
