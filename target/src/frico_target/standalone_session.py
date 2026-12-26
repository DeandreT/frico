# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline identities and packaging for the opt-in standalone Monado session."""

from __future__ import annotations

import configparser
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import struct

STANDALONE_HELPER_REL = "usr/libexec/frico/pico4-monado-standalone"
IDENTITY_REL = "usr/libexec/frico/pico4-xr-identity"
IDENTITY_ENV = "FRICO_XR_IDENTITY_BIN"
STANDALONE_UNIT_REL = "usr/lib/systemd/user/frico-pico4-monado.service"
STANDALONE_SESSION_PATHS = frozenset(
    {STANDALONE_HELPER_REL, STANDALONE_UNIT_REL, IDENTITY_REL}
)
STANDALONE_REQUIRED_PACKAGES = frozenset(
    {"pico4-monado", "pico4-basalt", "pico4-session", "pico4-power"}
)
STANDALONE_REQUIRED_POWER_FILES = (
    "usr/bin/pico4-fan",
    "usr/libexec/pico4/battery-guard",
)
STANDALONE_INPUT_ENV = "FRICO_STANDALONE_SESSION_BIN"


@dataclass(frozen=True, slots=True)
class AssetIdentity:
    sha256: str
    size: int
    elf_arch: str | None


# Independent pins. A manifest or supplied file never selects a new trusted identity.
IDENTITY_CLIENT = AssetIdentity(
    "4564745004d72d75cb328bd68bdea9ef331bc85365708e63f8bd11947e213b69", 25016, "aarch64"
)
STANDALONE_RUST = AssetIdentity(
    "3d0cb866269ee0de31dc64629ab7b853bb3d8795492a2214a5f0a0104bfc3c20",
    660920,
    "aarch64",
)
# Read-only predecessor using the same unit and identity client.
PREVIOUS_IDENTITY_SUPERVISOR = AssetIdentity(
    "854174e50e932d6ab8d77de066925d3fe04b379b483f3d47f13aab5a423256db",
    660808,
    "aarch64",
)
STANDALONE_UNIT = AssetIdentity(
    "d7971e3bba69e382479845c5e121462b52d929fd0e1eee46f6fc8021483dfd1b", 1356, None
)
_POWER_ONLY = AssetIdentity(
    "683e48fbb666bbc23480ea9eb46f08887b2988587a4d9c963fb0f59f25e4cb16",
    656520,
    "aarch64",
)
_PREVIOUS_UNIT = AssetIdentity(
    "94cc6b2065dd5c0bc87d4f061b9afd00476b8f5be6afe497b626b03653947a98", 1319, None
)
# Previously staged Rust helpers; verify existing stages, never select them for new staging.
_PREVIOUS_RUST_HELPERS = (
    PREVIOUS_IDENTITY_SUPERVISOR,
    _POWER_ONLY,
    AssetIdentity(
        "b1d826ad2d3768b13753e6b2c92ca5e6a746aadf2dbc369bbb9f9dabd5e3db1e",
        607512,
        "aarch64",
    ),
    AssetIdentity(
        "7537b67d7257332fd4fb53ef7aa4532532b0c8831f1df963800c3888a7c21c41",
        607512,
        "aarch64",
    ),
    AssetIdentity(
        "e1275afef59adb5e0dd9ebce7c9934df5fd4eccdca5fb6d6a1a4bd4216f7e196",
        608880,
        "aarch64",
    ),
    AssetIdentity(
        "f3225e3d60c887feaa8a7636733df3d812b7c95241fef1fe178734bc06b82e20",
        573952,
        "aarch64",
    ),
    AssetIdentity(
        "946a6bd3b74b471745a9bdb5db0abb2a41e5cca3759240568c763d0efbede009",
        560880,
        "aarch64",
    ),
)
_LEGACY_HELPERS = (
    # Immutable program bytes from 0c68e48, 07f2213, and c9367b5 (also #94).
    AssetIdentity(
        "22da9094f55ed484dfd0779c9b34e79f8c00829469e3432667dadcfc43c62d1e", 72165, None
    ),
    AssetIdentity(
        "c8c3a4fcce0262a15a9e7f3badc0041a75e26d5f1fb299a589144338ad2ed364", 80183, None
    ),
    AssetIdentity(
        "d7d3af50dca78013107510b6f73f3c6b33a7f6b7bc358e92c585ec992f381121", 80659, None
    ),
)


class StandaloneAssetError(ValueError):
    """The requested opt-in session asset is absent or outside its independent pin."""


def standalone_asset_identity(
    relative_path: str, sha256: object, size: object
) -> AssetIdentity | None:
    if type(size) is not int or not isinstance(sha256, str):
        return None
    if relative_path == STANDALONE_HELPER_REL:
        candidates = (STANDALONE_RUST, *_PREVIOUS_RUST_HELPERS, *_LEGACY_HELPERS)
    elif relative_path == STANDALONE_UNIT_REL:
        candidates = (STANDALONE_UNIT, _PREVIOUS_UNIT)
    elif relative_path == IDENTITY_REL:
        candidates = (IDENTITY_CLIENT,)
    else:
        return None
    return next(
        (
            identity
            for identity in candidates
            if sha256 == identity.sha256 and size == identity.size
        ),
        None,
    )


def _static_aarch64_exec(raw: bytes) -> bool:
    """Check ELF64 LE AArch64 EXEC, with no loader and an executable entry."""
    if len(raw) < 64 or raw[:7] != b"\x7fELF\x02\x01\x01":
        return False
    kind, machine, version, entry, offset, _, _, ehsize, phsize, count = (
        struct.unpack_from("<HHIQQQIHHH", raw, 16)
    )
    if (kind, machine, version, ehsize, phsize) != (2, 183, 1, 64, 56):
        return False
    if not (64 <= offset and 0 < count <= 32 and offset + phsize * count <= len(raw)):
        return False
    entry_is_executable = False
    for pos in range(offset, offset + phsize * count, phsize):
        segment, flags, start, addr, _, size, memory, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, pos
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            return False
        if segment == 1:  # PT_LOAD
            if start + size > len(raw) or size > memory:
                return False
            entry_is_executable |= bool(flags & 1) and addr <= entry < addr + memory
    return entry_is_executable


def validate_standalone_helper_content(data: bytes | str) -> list[str]:
    """Verify exact copies, without parsing or running historic Python launchers."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    identity = standalone_asset_identity(
        STANDALONE_HELPER_REL, hashlib.sha256(raw).hexdigest(), len(raw)
    )
    if identity is None:
        return [
            f"/{STANDALONE_HELPER_REL}: SHA-256 or size does not match a trusted standalone asset"
        ]
    if identity.elf_arch is not None and not _static_aarch64_exec(raw):
        return [f"/{STANDALONE_HELPER_REL}: expected a static AArch64 executable"]
    return []


def load_identity_client(source: Path | None = None) -> bytes:
    """Only accept the production GNU client, never the diagnostic CLI."""
    from frico_target._imports import read_verified_helper

    if source is None:
        configured = os.environ.get(IDENTITY_ENV)
        if not configured:
            raise StandaloneAssetError(
                f"Set {IDENTITY_ENV} to the pinned offline-built identity client."
            )
        source = Path(configured)
    try:
        if not stat.S_ISREG(source.lstat().st_mode):
            raise ValueError
        return read_verified_helper(
            source, sha256=IDENTITY_CLIENT.sha256, size=IDENTITY_CLIENT.size
        )
    except (OSError, ValueError, ImportError):
        raise StandaloneAssetError(
            "Expected pinned ARM64 OpenXR identity client."
        ) from None


def load_trusted_standalone_helper(source: Path | None = None) -> bytes:
    """Load only the new ARM64 ELF; historical artifacts are verification-only."""
    if source is None:
        configured = os.environ.get(STANDALONE_INPUT_ENV)
        if not configured:
            raise StandaloneAssetError(
                f"Set {STANDALONE_INPUT_ENV} to the pinned offline-built standalone helper."
            )
        source = Path(configured)
    try:
        fd = os.open(source, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size != STANDALONE_RUST.size:
                raise StandaloneAssetError(
                    "Standalone helper is not a regular file of the pinned Rust asset size."
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise StandaloneAssetError(f"Cannot read standalone helper: {exc}") from exc
    mismatch = "Standalone helper does not match the pinned static AArch64 ELF."
    try:
        from frico_target._imports import read_verified_helper

        data = read_verified_helper(
            source, sha256=STANDALONE_RUST.sha256, size=STANDALONE_RUST.size
        )
    except (ImportError, OSError, ValueError):
        raise StandaloneAssetError(mismatch) from None
    if not _static_aarch64_exec(data):
        raise StandaloneAssetError(mismatch)
    return data


_FORBIDDEN_UNIT_KEYS = frozenset(
    {
        "user",
        "group",
        "pamname",
        "ambientcapabilities",
        "capabilityboundingset",
        "wants",
        "requires",
        "bindsto",
        "wantedby",
        "requiredby",
        "also",
        "execstartpre",
        "execstartpost",
        "execstoppost",
    }
)

_STANDALONE_UNIT_TEXT = """\
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# OPT-IN, DISABLED-BY-DEFAULT unprivileged systemd user unit for standalone
# open-source Monado (Basalt 6DoF backend) on compatible ARM64 PICO 4 Linux.
#
# Intentionally omits [Install] so presets and automatic enablement never start
# it. Start explicitly as an ordinary user only after an operator has
# provisioned firmware, SLPI/hexagonrpcd sensors, factory calibration, panel
# probing, live pico4-fan & pico4-battery-guard services, and device-node
# access outside this offline overlay.
[Unit]
Description=Frico PICO 4 Standalone OpenXR Runtime (Monado + Basalt, Opt-In User Session)
ConditionArchitecture=arm64
ConditionPathExists=/proc/device-tree/compatible
ConditionPathExists=/usr/libexec/frico/pico4-monado-standalone
ConditionPathExists=/usr/libexec/pico4/monado-service
ConditionPathExists=/usr/lib/libbasalt.so
ConditionPathExists=/usr/share/pico4-basalt/pico4-vio.json
ConditionPathExists=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json
ConditionPathExists=/usr/bin/pico4-fan
ConditionPathExists=/usr/libexec/pico4/battery-guard
Conflicts=steamvr.service gamescope-session.service

[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec=90
ExecStart=/usr/libexec/frico/pico4-monado-standalone
Restart=no
TimeoutStopSec=10
NoNewPrivileges=yes
"""


def render_standalone_user_unit() -> str:
    return _STANDALONE_UNIT_TEXT


class _UnitParser(configparser.ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr


def validate_standalone_unit_content(text: str) -> list[str]:
    """Require the approved disabled-by-default unit, retaining safety diagnostics."""
    label = f"/{STANDALONE_UNIT_REL}"
    errors: list[str] = []
    if "SPDX-License-Identifier: MIT" not in text:
        errors.append(f"{label}: missing MIT SPDX license header")
    parser = _UnitParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        return [f"{label}: invalid systemd unit syntax: {exc}"]
    if "Install" in parser:
        errors.append(
            f"{label}: must NOT contain an [Install] section (must stay disabled by default)"
        )
    for section in ("Unit", "Service"):
        if section not in parser:
            errors.append(f"{label}: missing required [{section}] section")
    if errors:
        return errors
    for section in parser.sections():
        for key in parser[section]:
            if key.lower() in _FORBIDDEN_UNIT_KEYS:
                errors.append(
                    f"{label}: forbidden systemd directive {key!r} in [{section}]"
                )
    unit = parser["Unit"]
    if unit.get("ConditionArchitecture") != "arm64":
        errors.append(f"{label}: [Unit] must set ConditionArchitecture=arm64")
    for conflict in ("steamvr.service", "gamescope-session.service"):
        if conflict not in unit.get("Conflicts", "").split():
            errors.append(f"{label}: [Unit] Conflicts must include {conflict!r}")
    service = parser["Service"]
    if service.get("ExecStart") != "/" + STANDALONE_HELPER_REL:
        errors.append(
            f"{label}: [Service] ExecStart must be '/{STANDALONE_HELPER_REL}'"
        )
    for key, required in (("Restart", "no"), ("NoNewPrivileges", "yes")):
        if service.get(key) != required:
            errors.append(f"{label}: [Service] must set {key}={required}")
    data = text.encode("utf-8")
    if (
        standalone_asset_identity(
            STANDALONE_UNIT_REL, hashlib.sha256(data).hexdigest(), len(data)
        )
        is None
    ):
        errors.append(f"{label}: SHA-256 or size does not match the trusted user unit")
    return errors
