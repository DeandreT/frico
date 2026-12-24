# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned power and thermal contract, with bounded offline evidence reads."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
from typing import Any

from frico_system.ext4 import Ext4Error, reject_symlink_ancestry

MAX_PKG_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_READ_BYTES = 65536

# Exact pinned upstream SHA-256 digests from overpressure/packages commit
# a78867170d00cbc4cfc6854eb6968813da10eaf3 (phoenix/pico4-power/PKGBUILD).
PICO4_POWER_STAGED_HELPER_SHA256: dict[str, str] = {
    "usr/bin/pico4-fan": "81899ac36a3ca784da208b1426e6e6f7fe777ebc6ece8c99eda84e97acf892cd",
    "usr/libexec/pico4/battery-guard": "9956f154529309f757d0501dcb5387c735b046dff87539b7bb15a216c51c3a9f",
    "usr/libexec/pico4/powerkey": "b418cb19ac9ec4367e5a8e0661dda65688fb4e91c62d23e47c362069a04b2437",
    "usr/libexec/pico4/status-led": "09cb202f462560346e18f63e8a09bb1c53d19189547ac8b60639913695851908",
}

PICO4_POWER_OMITTED_FILES: dict[str, str] = {
    "usr/lib/systemd/system/pico4-fan.service": (
        "Privileged root fan daemon unit (omitted from offline overlay; required at runtime)."
    ),
    "usr/lib/systemd/system/pico4-battery-guard.service": (
        "Privileged root battery overtemp/empty shutdown unit (omitted from offline overlay; required at runtime)."
    ),
    "usr/lib/systemd/system/pico4-powerkey.service": (
        "Privileged power-key handler unit (optional; required only if 50-pico4-power-key.conf is installed)."
    ),
    "usr/lib/systemd/system/pico4-status-led.service": (
        "Privileged RGB status LED unit (optional visual indicator)."
    ),
    "usr/lib/systemd/system-preset/50-pico4-power.preset": (
        "Auto-enables the four pico4-power systemd units (omitted by Frico no-auto-activation policy)."
    ),
    "usr/lib/systemd/system-sleep/pico4-fan": (
        "systemd-sleep hook setting fan 0% pre-suspend and restoring duty post-resume "
        "(omitted from offline overlay; without it, fan stays at pre-sleep duty during suspend)."
    ),
    "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf": (
        "Sets HandlePowerKey=ignore and HandlePowerKeyLongPress=ignore; unsafe unless "
        "pico4-powerkey.service is active."
    ),
}

# Pinned overpressure/linux phoenix/7.2-15 release digests (from overpressure/phoenix kernel.json).
PHOENIX_KERNEL_PIN: dict[str, str] = {
    "repository": "overpressure/linux",
    "tag": "phoenix/7.2-15",
    "commit": "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
    "config_sha256": "1a11b02cfcce1f6b937b1b2958fd9e9a9c0b5c0b26cc0da6f2bb6323b0f981e3",
    "dtb_filename": "sm8250-pico4-phoenix.dtb",
    "dtb_sha256": "d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69",
}

# Verbatim upstream constants from overpressure/packages a78867170d00 (pico4-fan & battery-guard).
# Zero thresholds are fabricated here.
UPSTREAM_FAN_SENSORS_RE = re.compile(
    r"^(?:cpu-0-[0-3]-usr|cpu-1-[0-7]-usr|gpuss-[01]-usr"
    r"|cpu[0-3]-thermal|cpu[4-7]-(?:top|bottom)-thermal|gpu-(?:top|bottom)-thermal)$"
)
UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES: tuple[str, ...] = (
    "cpu0-thermal",
    "cpu1-thermal",
    "cpu2-thermal",
    "cpu3-thermal",
    "cpu4-top-thermal",
    "cpu5-top-thermal",
    "cpu6-top-thermal",
    "cpu7-top-thermal",
    "cpu4-bottom-thermal",
    "cpu5-bottom-thermal",
    "cpu6-bottom-thermal",
    "cpu7-bottom-thermal",
    "gpu-top-thermal",
    "gpu-bottom-thermal",
)
UPSTREAM_EXPECTED_PMIC_ZONES: tuple[str, ...] = (
    "pm8150-thermal",
    "pm8150b-thermal",
    "pm8150l-thermal",
)
UPSTREAM_STEP_THROTTLE_ZONES: tuple[str, ...] = (
    "mem-thermal",
    "wlan-thermal",
    "video-thermal",
    "q6-hvx-thermal",
    "camera-thermal",
    "compute-thermal",
    "npu-thermal",
)

UPSTREAM_FAN_VALID_MC = (1, 110000)  # VALID in pico4-fan (mdegC)
UPSTREAM_FAN_OVERHEAT_MC = 95100  # OVERHEAT in pico4-fan (95.1 C)
UPSTREAM_FAN_STATE_STALE_S = 5.0  # STATE_STALE in pico4-fan
UPSTREAM_FAN_STALL_DUTY = 30  # STALL_DUTY in pico4-fan (%)

UPSTREAM_BATTERY_EMPTY_PCT = 1  # EMPTY in battery-guard (%)
UPSTREAM_BATTERY_SCREEN_OFF_PCT = 4  # SCREEN_OFF_LEVEL in battery-guard (%)
UPSTREAM_BATTERY_HOT_NOTICE_DC = 580  # HOT_NOTICE in battery-guard (58.0 C)
UPSTREAM_BATTERY_HOT_SHUTDOWN_DC = 590  # HOT_SHUTDOWN in battery-guard (59.0 C)
BATTERY_TEMP_MIN_PLAUSIBLE_DC = -500  # Frico battery telemetry validity floor (0.1 C)
VALID_POWER_SUPPLY_STATUSES = frozenset(
    {"Charging", "Discharging", "Not charging", "Full"}
)

REQUIRED_DT_COMPATIBLES = ("pico,phoenix", "qcom,sm8250")
FORBIDDEN_DT_SUBSTRINGS = (
    "qemu",
    "virt",
    "dummy-virt",
    "sm8650",
    "deckard",
    "kona-mtp",
    "goldfish",
)

# Kernel Kconfig prerequisites verified against phoenix/7.2-15 resolved config.
REQUIRED_KERNEL_KCONFIGS: dict[str, tuple[str, ...]] = {
    "soc_thermal_throttling": (
        "CONFIG_THERMAL",
        "CONFIG_THERMAL_OF",
        "CONFIG_THERMAL_DEFAULT_GOV_STEP_WISE",
        "CONFIG_CPU_THERMAL",
        "CONFIG_DEVFREQ_THERMAL",
        "CONFIG_QCOM_TSENS",
        "CONFIG_QCOM_SPMI_TEMP_ALARM",
    ),
    "pm8150b_battery_jeita": (
        "CONFIG_POWER_SUPPLY",
        "CONFIG_BATTERY_PICO4_PM8150B",
        "CONFIG_SPMI",
        "CONFIG_SPMI_MSM_PMIC_ARB",
        "CONFIG_MFD_SPMI_PMIC",
        "CONFIG_REGMAP_SPMI",
    ),
    "usb_c_pd_thermal": (
        "CONFIG_TYPEC",
        "CONFIG_TYPEC_TCPM",
        "CONFIG_TYPEC_QCOM_PMIC",
    ),
    "gd32_fan_uart_and_panel_backlight": (
        "CONFIG_SERIAL_QCOM_GENI",
        "CONFIG_DRM_PANEL_PICO4_LS026B3SA",
        "CONFIG_BACKLIGHT_CLASS_DEVICE",
    ),
}

# Required DT properties on pico,phoenix-pm8150b-battery verified from pico4-pm8150b-battery.c.
# Missing any JEITA property causes pico4_jeita_init() to leave b->jeita = false silently.
REQUIRED_BATTERY_JEITA_DT_PROPS: dict[str, int] = {
    "reg": 4,
    "qcom,jeita-hard-thresholds": 2,
    "qcom,jeita-soft-thresholds": 2,
    "qcom,jeita-soft-hys-thresholds": 2,
    "qcom,jeita-soft-fv-uv": 2,
    "pico,float-voltage-max-uv": 1,
}
REQUIRED_BATTERY_CHARGE_END_DT_PROPS: tuple[str, ...] = (
    "qcom,chg-term-src",
    "qcom,chg-term-current-ma",
    "qcom,auto-recharge-soc",
)

# Host paths that offline tree/artifact inspection must NEVER read directly.
_FORBIDDEN_HOST_PREFIXES: tuple[Path, ...] = (
    Path("/sys"),
    Path("/proc"),
    Path("/dev"),
    Path("/run"),
    Path("/etc"),
    Path("/mnt/vendor"),
)


class PowerPrereqError(RuntimeError):
    """Raised on invalid paths, host-isolation violations, pin mismatches, or sandbox errors."""


def _ensure_private_offline_path(
    path: Path, *, label: str, allow_nonexistent: bool = False
) -> Path:
    """Refuse '/' and live host interface paths (/sys, /proc, /dev, /run, /etc, /mnt/vendor)."""
    if not str(path).strip():
        raise PowerPrereqError(f"{label} path must not be empty")
    if ".." in path.parts:
        raise PowerPrereqError(f"Refusing {label} path containing '..': {path}")
    abs_path = Path(os.path.abspath(path))
    if abs_path == Path("/"):
        raise PowerPrereqError(f"Refusing live host filesystem root '/' as {label}")
    for forbidden in _FORBIDDEN_HOST_PREFIXES:
        if abs_path == forbidden or forbidden in abs_path.parents:
            raise PowerPrereqError(
                f"Refusing host system/interface path {abs_path} as {label}; supply an offline private tree only"
            )
    try:
        reject_symlink_ancestry(abs_path)
    except Ext4Error as exc:
        raise PowerPrereqError(
            f"Unsafe symlink ancestry in {label} ({abs_path}): {exc}"
        ) from exc
    if not allow_nonexistent and not abs_path.exists():
        raise PowerPrereqError(f"{label} does not exist: {abs_path}")
    return abs_path


def _read_bounded_bytes(path: Path, *, max_bytes: int = MAX_READ_BYTES) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_bounded_text(
    path: Path, *, max_bytes: int = MAX_READ_BYTES, allow_prefix: bool = True
) -> str | None:
    raw = _read_bounded_bytes(
        path, max_bytes=max_bytes if allow_prefix else max_bytes + 1
    )
    if raw is None or len(raw) > max_bytes:
        return None
    return raw.decode("utf-8", errors="replace")


def _parse_int_strict(text: str | None) -> int | None:
    if text is None:
        return None
    s = text.strip(" \t\r\n\v\f")
    if not re.fullmatch(r"-?[0-9]+", s):
        return None
    try:
        return int(s, 10)
    except ValueError:
        return None


def _check_record(
    check_id: str,
    ok: bool,
    detail: str,
    *,
    blocking: bool = True,
    remediation: str | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "check": check_id,
        "ok": ok,
        "blocking": blocking,
        "detail": detail,
    }
    if not ok and remediation:
        rec["remediation"] = remediation
    return rec
