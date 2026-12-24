#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline PICO 4 power, cooling, and battery safety prerequisite assessor.

Reuses existing Frico modules read-only (``frico_target.catalog``,
``frico_board.kconfig``, ``frico_board.fdt``, ``frico_system``) without
editing sibling trees, touching host sysfs/devices/power services/serial
ports/user data, fabricating thresholds, changing performance, or controlling
hardware.

Primary upstream sources pinned and reflected verbatim:
  - ``overpressure/packages`` release ``2026.12.6`` commit
    ``a78867170d00cbc4cfc6854eb6968813da10eaf3`` (``pico4-power-2026.12.4-1``)
  - ``overpressure/linux`` tag ``phoenix/7.2-15`` commit
    ``dc26a086d9744a3fbc6f0adedd0927ea4422a67f`` (``config``,
    ``sm8250-pico4-phoenix.dtb``, ``pico4-pm8150b-battery.c``,
    ``qcom_pmic_typec_pdphy.c``)
  - ``https://docs.overpressure.org/phoenix/docs/internals/cooling/``
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+
except ImportError:  # pragma: no cover
    _stdlib_zstd = None  # type: ignore[assignment]

POWER_DIR = Path(__file__).resolve().parent
REPO_ROOT = POWER_DIR.parents[1]

# Reuse existing Frico packages read-only without modifying sibling trees.
for _extra_src in (
    REPO_ROOT / "system" / "src",
    REPO_ROOT / "target" / "src",
    REPO_ROOT / "board",
):
    _s = str(_extra_src)
    if _s not in sys.path and _extra_src.is_dir():
        sys.path.insert(0, _s)

from frico_board.fdt import DeviceTreeDocument, DtNode, FdtParseError, load_devicetree  # noqa: E402
from frico_board.kconfig import KernelConfig, load_kconfig, summarize_config_evidence  # noqa: E402
from frico_system.ext4 import Ext4Error, reject_symlink_ancestry  # noqa: E402
from frico_system.integrity import IntegrityError, sha256_file_bounded, verify_file_sha256  # noqa: E402
from frico_system.vfs import MAX_PKGINFO_BYTES, VfsError, normalize_virtual_path  # noqa: E402
from frico_target.catalog import CURATED_BY_NAME, PROFILES, UPSTREAM_PIN  # noqa: E402
from frico_target.standalone_session import (  # noqa: E402
    STANDALONE_REQUIRED_PACKAGES,
    STANDALONE_REQUIRED_POWER_FILES,
)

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
VALID_POWER_SUPPLY_STATUSES = frozenset({"Charging", "Discharging", "Not charging", "Full"})

REQUIRED_DT_COMPATIBLES = ("pico,phoenix", "qcom,sm8250")
FORBIDDEN_DT_SUBSTRINGS = ("qemu", "virt", "dummy-virt", "sm8650", "deckard", "kona-mtp", "goldfish")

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


def _ensure_private_offline_path(path: Path, *, label: str, allow_nonexistent: bool = False) -> Path:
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
        raise PowerPrereqError(f"Unsafe symlink ancestry in {label} ({abs_path}): {exc}") from exc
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
    raw = _read_bounded_bytes(path, max_bytes=max_bytes if allow_prefix else max_bytes + 1)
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


def _decompress_pkg_tar_bounded(pkg_path: Path, *, max_bytes: int = MAX_PKG_UNCOMPRESSED_BYTES) -> bytes:
    name = pkg_path.name.lower()
    if name.endswith((".zst", ".zstd")):
        if _stdlib_zstd is not None:
            out = bytearray()
            with _stdlib_zstd.open(pkg_path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    out.extend(chunk)
                    if len(out) > max_bytes:
                        raise PowerPrereqError(f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes")
            return bytes(out)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise PowerPrereqError("Cannot decompress .zst: Python lacks compression.zstd and zstd not found")
        with subprocess.Popen(
            [zstd_bin, "-dc", "--no-progress", "--", str(pkg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdout is not None and proc.stderr is not None
            out = bytearray()
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > max_bytes:
                    proc.kill()
                    raise PowerPrereqError(f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes")
            err = proc.stderr.read().decode("utf-8", errors="replace")
            if proc.wait(timeout=30) != 0:
                raise PowerPrereqError(f"zstd failed on {pkg_path.name}: {err.strip()}")
            return bytes(out)
    if name.endswith(".tar"):
        raw = pkg_path.read_bytes()
        if len(raw) > max_bytes:
            raise PowerPrereqError(f"Archive {pkg_path.name} exceeded {max_bytes} bytes")
        return raw
    raise PowerPrereqError(f"Unsupported package format: {pkg_path.name}")


def build_prerequisite_matrix() -> dict[str, Any]:
    """Return the pinned kernel-vs-userspace PICO 4 power/cooling prerequisite matrix."""
    pkg = CURATED_BY_NAME["pico4-power"]
    expected_pkginfo_depends = ["python", "systemd"]
    known_gaps: list[str] = []
    if pkg.pkgname not in STANDALONE_REQUIRED_PACKAGES:
        known_gaps.append(
            "target/src/frico_target/standalone_session.py omits pico4-power from STANDALONE_REQUIRED_PACKAGES."
        )
    if set(pkg.runtime_depends) != set(expected_pkginfo_depends):
        known_gaps.append(
            f"target/src/frico_target/catalog.py lists runtime_depends={pkg.runtime_depends!r} for pico4-power, "
            f"whereas actual pico4-power-2026.12.4-1 .PKGINFO depends on {tuple(expected_pkginfo_depends)!r}."
        )
    if pkg.pkgname not in PROFILES["xr-core"]:
        known_gaps.append(
            "target/src/frico_target/catalog.py omits pico4-power from the bare 'xr-core' profile "
            "(resolve_package_selection auto-adds pico4-power when include_standalone_session=True, and "
            "standalone_session.py enforces staged pico4-fan/battery-guard executables plus live "
            "pico4-fan.service/state.json and pico4-battery-guard.service/sysfs telemetry checks; "
            "those preflight checks observe files and daemon telemetry only and do not prove physical "
            "cooling or battery safety on hardware)."
        )
    known_gaps.extend(
        [
            "target/ omits /usr/lib/systemd/system-sleep/pico4-fan; suspending while pico4-fan is active "
            "without that hook leaves the fan running at pre-sleep duty during suspend.",
            "standalone_session.py requires ordinary-user RW access to /dev/ttyHS1 while root pico4-fan "
            "shares /dev/ttyHS1 via flock(LOCK_EX) (2 s timeout); unprivileged contention on /dev/ttyHS1 "
            "can disrupt cooling frames.",
            "phoenix/7.2-15 config has CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000 (not 0) and "
            "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y (uncapped CPUs without vr-performance).",
            "sm8250-pico4-phoenix.dtb has no PMIC BCL (limits-dcvs) current/voltage limiter nodes, "
            "pico4-pm8150b-battery does not run stock CHG_TERMINATION_WA or suspend low-battery wake, "
            "and emergency shutdown limits have not been physically triggered on hardware upstream.",
        ]
    )
    return {
        "schema_version": 1,
        "license": "MIT",
        "upstream_pins": {
            "packages_repo": UPSTREAM_PIN["repository"],
            "packages_tag": UPSTREAM_PIN["tag"],
            "packages_commit": UPSTREAM_PIN["commit"],
            "pico4_power_package": {
                "pkgname": pkg.pkgname,
                "filename": pkg.filename,
                "sha256": pkg.sha256,
                "url": pkg.origin_url,
                "upstream_license": pkg.upstream_license,
                "staged_helpers": dict(PICO4_POWER_STAGED_HELPER_SHA256),
                "omitted_files": dict(PICO4_POWER_OMITTED_FILES),
                "actual_pkginfo_depends": list(expected_pkginfo_depends),
                "target_catalog_runtime_depends": list(pkg.runtime_depends),
                "included_in_xr_core_profile": pkg.pkgname in PROFILES["xr-core"],
                "required_by_standalone_session": pkg.pkgname in STANDALONE_REQUIRED_PACKAGES,
                "standalone_required_power_files": list(STANDALONE_REQUIRED_POWER_FILES),
                "standalone_session_preflight": {
                    "checks_staged_power_helpers": True,
                    "checks_live_fan_service_and_state_json": True,
                    "checks_live_battery_guard_and_sysfs_telemetry": True,
                    "proves_physical_thermal_or_battery_safety": False,
                },
            },
            "kernel": dict(PHOENIX_KERNEL_PIN),
        },
        "kernel_only_protections": [
            {
                "id": "soc_thermal_throttle_and_critical_shutdown",
                "mechanism": "qcom-tsens + step_wise thermal governor + cpufreq/devfreq cooling devices",
                "required_kconfigs": list(REQUIRED_KERNEL_KCONFIGS["soc_thermal_throttling"]),
                "upstream_behavior": (
                    "CPUs throttle at 90/95 C and critical-shutdown at 110 C; GPU throttles at 95 C "
                    "(sm8250-pico4-phoenix.dts) and critical-shutdown at 110 C; DDR/WLAN/video/Q6-HVX/"
                    "camera/compute/NPU step-throttle GPU to 400 MHz at 100 C (DDR also throttles CPU4/CPU7 at 95 C)."
                ),
                "userspace_required": False,
                "verified_caveat": (
                    "Actual phoenix/7.2-15 config sets CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000 "
                    "(30 s delay before forced hw_protection_shutdown if orderly_poweroff stalls), "
                    "not 0 as stated in upstream cooling.md."
                ),
            },
            {
                "id": "pmic_die_overheat_shutdown",
                "mechanism": "qcom-spmi-temp-alarm on pm8150, pm8150b, pm8150l",
                "required_kconfigs": ["CONFIG_QCOM_SPMI_TEMP_ALARM", "CONFIG_QCOM_SPMI_ADC5"],
                "upstream_behavior": "Thermal zones at 95 C passive, 115 C hot, 145 C critical shutdown.",
                "userspace_required": False,
            },
            {
                "id": "pm8150b_jeita_and_charge_termination",
                "mechanism": "pico4-pm8150b-battery (DT node pico,phoenix-pm8150b-battery)",
                "required_kconfigs": list(REQUIRED_KERNEL_KCONFIGS["pm8150b_battery_jeita"]),
                "upstream_behavior": (
                    "Writes stock hard JEITA (0x58cd/0x1c22, 0-50 C) and soft JEITA (0x4ccc/0x20b8, "
                    "hysteresis 0x48d4/0x23c0) thresholds, polls FG temp every 30 s to vote float voltage "
                    "(4.35 V ceiling down to 4.20 V warm + CHARGER_INHIBIT), sets -200 mA ADC termination, "
                    "98% recharge, 768 min safety timer; keeps bootloader 2.0 A charge current ceiling."
                ),
                "userspace_required": False,
                "verified_caveat": (
                    "Does NOT shut down on battery overheat (>59.0 C) or empty (<1%). Missing any JEITA "
                    "DT property leaves b->jeita=false silently. Stock CHG_TERMINATION_WA does not run. "
                    "Takes no interrupts (no wake during suspend)."
                ),
            },
            {
                "id": "usb_c_pd_charger_thermal_control",
                "mechanism": "qcom_pmic_typec_pdphy (patched pm8150b_thermal) + TCPM",
                "required_kconfigs": list(REQUIRED_KERNEL_KCONFIGS["usb_c_pd_thermal"]),
                "upstream_behavior": (
                    "Caps PD contracts at 9 V/3 A (caps-0/caps-1), polls PM8150B die and connector "
                    "temperature comparators every 1 s (drops 9 V->5 V on die Hot; steps input current "
                    "down to 500 mA on connector Hot/Overheat), and cleanly ends PD contract on shutdown/reboot."
                ),
                "userspace_required": False,
            },
        ],
        "mandatory_userspace_protections": [
            {
                "id": "active_fan_control_and_stall_shutdown",
                "helper": "/usr/bin/pico4-fan",
                "upstream_unit": "pico4-fan.service",
                "companion_hook": "/usr/lib/systemd/system-sleep/pico4-fan",
                "required_interfaces": [
                    "/sys/class/tty/ttyHS1",
                    "/dev/ttyHS1 (exclusive flock shared with pico4-monado)",
                    "/sys/class/thermal/thermal_zone* (14 CPU/GPU TSENS sensors)",
                    "/run/pico4-fan/state.json (fresh <= 5.0 s, acknowledged duty, error=null, sleep=false, not stalled)",
                ],
                "why_mandatory": (
                    "PICO 4 has NO kernel pwm-fan DT node despite CONFIG_SENSORS_PWM_FAN=y; the AVC blower "
                    "hangs off the GD32F330 MCU on UART1 (/dev/ttyHS1). Without pico4-fan, active cooling never "
                    "scales with SoC load and a silent/F1-stuck MCU or stalled fan (0 rpm at >=30% duty) "
                    "triggers no 95.1 C/120 s thermal power-off."
                ),
            },
            {
                "id": "battery_overtemp_and_empty_shutdown",
                "helper": "/usr/libexec/pico4/battery-guard",
                "upstream_unit": "pico4-battery-guard.service",
                "required_interfaces": [
                    "/sys/class/power_supply/battery/capacity",
                    "/sys/class/power_supply/battery/status",
                    "/sys/class/power_supply/battery/temp",
                    "/sys/class/backlight/pico4-panel/bl_power (for <=4% screen-off shutdown)",
                ],
                "why_mandatory": (
                    "Neither pico4-pm8150b-battery nor systemd-logind shuts down on battery overheat (>59.0 C, "
                    "including while charging) or empty battery (<1%, even when plugged into a weak USB port "
                    "reporting Charging). UPower is not enabled and does not enforce PICO OS's limits."
                ),
                "verified_caveat": (
                    "battery-guard writes no /run/ state file; if battery/temp is unreadable (-ENODATA), "
                    "it silently skips >59.0 C shutdown; if capacity or status is unreadable, check() returns "
                    "None before testing temp > 59.0 C. Preflight must independently require readable "
                    "capacity, status, and temp alongside a live non-dry-run battery-guard process."
                ),
            },
        ],
        "optional_userspace_helpers": [
            {
                "id": "powerkey",
                "helper": "/usr/libexec/pico4/powerkey",
                "upstream_unit": "pico4-powerkey.service",
                "conflict": (
                    "Never install /usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf unless "
                    "pico4-powerkey.service is active."
                ),
            },
            {
                "id": "status_led",
                "helper": "/usr/libexec/pico4/status-led",
                "upstream_unit": "pico4-status-led.service",
                "note": "Visual RGB LED indicator on /sys/class/leds/rgb:status; not an active safety shutoff.",
            },
            {
                "id": "vr_cpu_limits",
                "helper": "/usr/libexec/pico4/vr-performance (from pico4-session, omitted by target/)",
                "upstream_unit": "pico4-vr-performance.service",
                "note": (
                    "Caps SM8250 big cores 2419->2016 MHz and prime 2842->2054 MHz matching PICO OS. "
                    "Because phoenix/7.2-15 inherits CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y from "
                    "gabe_defconfig, omitting cpufreq caps leaves all CPUs at uncapped max frequency."
                ),
            },
        ],
        "known_gaps_and_unsafe_assumptions": known_gaps,
    }


def _extract_u32_cells(prop_val: object) -> list[int]:
    """Decode u32 cells from either a DTB list[int] or a DTS '<...>' cell string."""
    if isinstance(prop_val, list):
        return [int(x) for x in prop_val if isinstance(x, int)]
    if isinstance(prop_val, str):
        cells: list[int] = []
        for group in re.findall(r"<([^>]+)>", prop_val):
            cleaned = group.replace("(", " ").replace(")", " ")
            for tok in cleaned.split():
                tok = tok.strip()
                if not tok:
                    continue
                try:
                    val = int(tok, 0)
                except ValueError:
                    continue
                cells.append(val & 0xFFFFFFFF)
        return cells
    return []


def _decode_trip_type(prop_val: object) -> str:
    """Decode thermal trip 'type' from DTB (u32-packed string or '<9 bytes>') or DTS string."""
    if isinstance(prop_val, str):
        if prop_val == "<9 bytes>":
            # In FDT v17, 'critical\\0' is 9 bytes (non-multiple of 4), stored as '<9 bytes>' by frico_board.fdt.
            return "critical"
        m = re.search(r'"([^"]+)"', prop_val)
        return m.group(1) if m else prop_val.strip()
    if isinstance(prop_val, list) and prop_val and all(isinstance(x, int) for x in prop_val):
        raw = b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in prop_val)
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return ""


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


def assess_kernel_artifacts(
    *,
    config_path: Path | None = None,
    dtb_path: Path | None = None,
    verify_pinned_hashes: bool = False,
) -> dict[str, Any]:
    """Read-only audit of a Linux .config and/or .dtb/.dts for PICO 4 power/cooling prerequisites."""
    if config_path is None and dtb_path is None:
        raise PowerPrereqError("Supply at least one of config_path or dtb_path")

    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    evidence: dict[str, Any] = {"config": None, "devicetree": None}

    if config_path is not None:
        cfg_abs = _ensure_private_offline_path(config_path, label="kernel config")
        cfg_sha, cfg_size = sha256_file_bounded(cfg_abs, max_bytes=16 * 1024 * 1024, follow_symlinks=False)
        if verify_pinned_hashes and cfg_sha != PHOENIX_KERNEL_PIN["config_sha256"]:
            checks.append(
                _check_record(
                    "kernel_config_pin",
                    False,
                    f"Config SHA-256 {cfg_sha} != pinned phoenix/7.2-15 {PHOENIX_KERNEL_PIN['config_sha256']}.",
                    remediation="Supply the pinned phoenix/7.2-15 config or omit --verify-pinned-hashes.",
                )
            )
        cfg: KernelConfig = load_kconfig(cfg_abs)
        cfg_ev = summarize_config_evidence(cfg)
        evidence["config"] = {
            "path": str(cfg_abs),
            "sha256": cfg_sha,
            "size_bytes": cfg_size,
            "arch": cfg.arch,
            "kernel_version": cfg.kernel_version,
            **cfg_ev,
        }
        if not cfg_ev["is_resolved_dotconfig"]:
            warnings.append(
                f"Kernel config {cfg_abs.name} is {cfg_ev['evidence_kind']}, not a Kbuild-resolved .config."
            )

        for group_id, symbols in REQUIRED_KERNEL_KCONFIGS.items():
            missing = [sym for sym in symbols if not cfg.is_enabled(sym)]
            if missing:
                checks.append(
                    _check_record(
                        f"kconfig_{group_id}",
                        False,
                        f"Missing or disabled required Kconfig symbols: {', '.join(missing)}.",
                        remediation="Resolve against phoenix/7.2-15 / SM8250 power & thermal Kconfig prerequisites.",
                    )
                )
            else:
                checks.append(
                    _check_record(
                        f"kconfig_{group_id}",
                        True,
                        f"All {len(symbols)} required symbols enabled ({', '.join(symbols)}).",
                    )
                )

        delay_ms = cfg.get_int("CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS")
        if delay_ms is not None and delay_ms > 0:
            warnings.append(
                f"CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS={delay_ms} ms: forced hw_protection_shutdown "
                f"waits {delay_ms / 1000:.0f} s if orderly_poweroff stalls at 110 C SoC / 145 C PMIC critical trip."
            )
        if cfg.is_builtin("CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE"):
            warnings.append(
                "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y: CPUs default to uncapped performance governor "
                "at boot unless userspace applies vr-performance or cpufreq caps."
            )
        if cfg.is_enabled("CONFIG_SENSORS_PWM_FAN"):
            warnings.append(
                "CONFIG_SENSORS_PWM_FAN=y is enabled in config, but PICO 4 has no pwm-fan DT node; "
                "active fan control requires userspace pico4-fan over GD32 UART1 (/dev/ttyHS1)."
            )

    if dtb_path is not None:
        dt_abs = _ensure_private_offline_path(dtb_path, label="devicetree")
        dt_sha, dt_size = sha256_file_bounded(dt_abs, max_bytes=16 * 1024 * 1024, follow_symlinks=False)
        if verify_pinned_hashes and dt_sha != PHOENIX_KERNEL_PIN["dtb_sha256"]:
            checks.append(
                _check_record(
                    "devicetree_pin",
                    False,
                    f"DTB SHA-256 {dt_sha} != pinned phoenix/7.2-15 {PHOENIX_KERNEL_PIN['dtb_sha256']}.",
                    remediation="Supply the pinned phoenix/7.2-15 sm8250-pico4-phoenix.dtb or omit --verify-pinned-hashes.",
                )
            )
        try:
            doc: DeviceTreeDocument = load_devicetree(dt_abs)
        except FdtParseError as exc:
            raise PowerPrereqError(f"Failed to parse devicetree {dt_abs}: {exc}") from exc

        evidence["devicetree"] = {
            "path": str(dt_abs),
            "sha256": dt_sha,
            "size_bytes": dt_size,
            "source_kind": doc.source_kind,
            "root_model": doc.root_model,
            "root_compatibles": list(doc.root_compatibles),
        }

        # 1. Exact board identity
        compats = set(doc.root_compatibles)
        missing_compats = [c for c in REQUIRED_DT_COMPATIBLES if c not in compats]
        bad_compats = [
            c for c in doc.root_compatibles if any(bad in c.lower() for bad in FORBIDDEN_DT_SUBSTRINGS)
        ]
        if missing_compats or bad_compats:
            checks.append(
                _check_record(
                    "dt_board_identity",
                    False,
                    f"Invalid PICO 4 DT root compatibles={doc.root_compatibles} "
                    f"(missing={missing_compats}, forbidden={bad_compats}).",
                    remediation="Use sm8250-pico4-phoenix.dtb matching pico,phoenix and qcom,sm8250.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "dt_board_identity",
                    True,
                    f"Verified PICO 4 DT root compatibles: {', '.join(doc.root_compatibles)}.",
                )
            )

        # 2. Thermal zones (only complete in compiled DTB or full expanded DTS)
        tz_by_name: dict[str, DtNode] = {}
        tz_trips: dict[str, list[tuple[str, str, int | None]]] = {}
        tz_maps_count: dict[str, int] = {}
        for node in doc.nodes:
            if not node.path.startswith("/thermal-zones/"):
                continue
            parts = node.path.split("/")
            if len(parts) == 3:
                tz_by_name[node.name] = node
                tz_trips.setdefault(node.name, [])
                tz_maps_count.setdefault(node.name, 0)
            elif len(parts) == 5 and parts[3] == "trips":
                tz_name = parts[2]
                t_type = _decode_trip_type(node.properties.get("type"))
                t_cells = _extract_u32_cells(node.properties.get("temperature"))
                t_temp = t_cells[0] if t_cells else None
                tz_trips.setdefault(tz_name, []).append((node.name, t_type, t_temp))
            elif len(parts) == 5 and parts[3] == "cooling-maps":
                tz_maps_count[parts[2]] = tz_maps_count.get(parts[2], 0) + 1

        missing_fan_zones = [z for z in UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES if z not in tz_by_name]
        missing_pmic_zones = [z for z in UPSTREAM_EXPECTED_PMIC_ZONES if z not in tz_by_name]
        zones_missing_crit = [
            z
            for z in (*UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES, *UPSTREAM_EXPECTED_PMIC_ZONES)
            if z in tz_by_name
            and not any(
                ttype == "critical" and ttemp is not None
                for _tname, ttype, ttemp in tz_trips.get(z, [])
            )
        ]
        if missing_fan_zones or missing_pmic_zones or zones_missing_crit:
            detail_parts = []
            if missing_fan_zones:
                detail_parts.append(f"missing CPU/GPU zones: {', '.join(missing_fan_zones)}")
            if missing_pmic_zones:
                detail_parts.append(f"missing PMIC zones: {', '.join(missing_pmic_zones)}")
            if zones_missing_crit:
                detail_parts.append(f"missing critical trip on: {', '.join(zones_missing_crit)}")
            if doc.source_kind == "dts":
                detail_parts.append("(unpreprocessed .dts omits included sm8250/pm8150*.dtsi zones)")
            checks.append(
                _check_record(
                    "dt_thermal_zones",
                    False,
                    "; ".join(detail_parts),
                    remediation="Compile sm8250-pico4-phoenix.dtb with sm8250.dtsi and pm8150{,b,l}.dtsi thermal zones.",
                )
            )
        else:
            step_present = sum(1 for z in UPSTREAM_STEP_THROTTLE_ZONES if tz_maps_count.get(z, 0) > 0)
            checks.append(
                _check_record(
                    "dt_thermal_zones",
                    True,
                    f"Verified 14 CPU/GPU TSENS zones, 3 PMIC zones (pm8150/b/l), critical trips, "
                    f"and {step_present}/{len(UPSTREAM_STEP_THROTTLE_ZONES)} subsystem step-throttle cooling maps.",
                )
            )

        # 3. PM8150B battery node & full JEITA/charge-termination properties
        batt_nodes = [n for n in doc.nodes if "pico,phoenix-pm8150b-battery" in n.compatibles and n.is_enabled]
        if not batt_nodes:
            checks.append(
                _check_record(
                    "dt_pm8150b_battery_jeita",
                    False,
                    "Missing enabled 'pico,phoenix-pm8150b-battery' node in devicetree.",
                    remediation="Include PM8150B battery@4000 node with JEITA and charge-termination properties.",
                )
            )
        else:
            bn = batt_nodes[0]
            batt_errs: list[str] = []
            for prop, expected_len in REQUIRED_BATTERY_JEITA_DT_PROPS.items():
                cells = _extract_u32_cells(bn.properties.get(prop))
                if len(cells) != expected_len:
                    batt_errs.append(f"{prop} (got {len(cells)} cells, expected {expected_len})")
            fv_ranges = _extract_u32_cells(bn.properties.get("qcom,jeita-fv-ranges"))
            if not fv_ranges or (len(fv_ranges) % 3) != 0:
                batt_errs.append(f"qcom,jeita-fv-ranges (got {len(fv_ranges)} cells, expected non-empty multiple of 3)")
            for prop in REQUIRED_BATTERY_CHARGE_END_DT_PROPS:
                cells = _extract_u32_cells(bn.properties.get(prop))
                if len(cells) != 1:
                    batt_errs.append(f"{prop} (missing/invalid)")
            if batt_errs:
                checks.append(
                    _check_record(
                        "dt_pm8150b_battery_jeita",
                        False,
                        f"Incomplete battery@4000 JEITA/termination properties (driver falls back silently to "
                        f"bootloader settings): {', '.join(batt_errs)}.",
                        remediation="Restore all stock JEITA and charge-termination DT properties on battery@4000.",
                    )
                )
            else:
                fv_max = _extract_u32_cells(bn.properties["pico,float-voltage-max-uv"])[0]
                rechg_soc = _extract_u32_cells(bn.properties["qcom,auto-recharge-soc"])[0]
                checks.append(
                    _check_record(
                        "dt_pm8150b_battery_jeita",
                        True,
                        f"Verified pico,phoenix-pm8150b-battery JEITA & charge-end properties "
                        f"(float_max={fv_max} uV, auto_recharge_soc={rechg_soc}%, fv_ranges={len(fv_ranges)//3}).",
                    )
                )

        # 4. USB-C PD thermal regulation (pm8150b_typec), GD32 fan UART (serial1 -> uart1), panel backlight
        has_typec = any("qcom,pm8150b-typec" in n.compatibles and n.is_enabled for n in doc.nodes) or (
            "pm8150b_typec" in doc.node_refs
        )
        has_caps = any(n.name == "caps-0" for n in doc.nodes) and any(n.name == "caps-1" for n in doc.nodes)
        if not (has_typec and has_caps):
            checks.append(
                _check_record(
                    "dt_usbc_pd_thermal",
                    False,
                    f"PM8150B Type-C PD contract/thermal node incomplete (pm8150b_typec={has_typec}, caps-0/1={has_caps}).",
                    remediation="Ensure pm8150b_typec is enabled with stock 5 V / 9 V sink capability sets.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "dt_usbc_pd_thermal",
                    True,
                    "Verified qcom,pm8150b-typec with 5 V/9 V sink capability sets for PD charger thermal stepping.",
                )
            )

        serial1_alias = doc.aliases.get("serial1", "")
        has_uart1 = bool(serial1_alias) and (
            any(n.path == serial1_alias and n.is_enabled for n in doc.nodes)
            or any(n.label == "uart1" and n.is_enabled for n in doc.nodes)
            or "uart1" in doc.node_refs
        )
        has_panel = any("pico,phoenix-ls026b3sa" in n.compatibles and n.is_enabled for n in doc.nodes)
        if not has_uart1 or not has_panel:
            checks.append(
                _check_record(
                    "dt_gd32_uart_and_panel",
                    False,
                    f"Missing required fan UART or panel node (serial1/uart1={has_uart1}, ls026b3sa={has_panel}).",
                    remediation="Ensure serial1=&uart1 (/dev/ttyHS1 for GD32 fan) and pico,phoenix-ls026b3sa panel are enabled.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "dt_gd32_uart_and_panel",
                    True,
                    f"Verified GD32 fan UART (serial1 -> {serial1_alias}) and LS026B3SA panel node.",
                )
            )

        # Documented hardware absences (informational warnings, not fabricated blockers)
        has_pwm_fan = any("pwm-fan" in n.compatibles for n in doc.nodes)
        if not has_pwm_fan:
            warnings.append(
                "No kernel 'pwm-fan' DT node present (expected on PICO 4): active cooling is userspace-only via pico4-fan."
            )
        has_bcl = any("bcl" in n.name.lower() or "limits-dcvs" in n.name.lower() for n in doc.nodes)
        if not has_bcl:
            warnings.append(
                "No PMIC BCL (limits-dcvs battery current/voltage limiter) nodes present in devicetree "
                "(documented upstream gap on phoenix/7.2-15)."
            )

    blocking_reasons = [c["detail"] for c in checks if c["blocking"] and not c["ok"]]
    return {
        "schema_version": 1,
        "audit_kind": "kernel-power-prerequisites",
        "passed": len(blocking_reasons) == 0,
        "kernel_protections_sufficient_alone": False,
        "userspace_daemons_still_required": ["pico4-fan", "battery-guard"],
        "real_hardware_safety_verified": False,
        "evidence": evidence,
        "checks": checks,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
    }


def assess_staged_overlay(
    *,
    overlay_dir: Path | None = None,
    pkg_path: Path | None = None,
    verify_hashes: bool = True,
) -> dict[str, Any]:
    """Read-only check of staged pico4-power helpers in a private overlay and/or .pkg.tar.zst."""
    if overlay_dir is None and pkg_path is None:
        raise PowerPrereqError("Supply at least one of overlay_dir or pkg_path")

    pkg_sel = CURATED_BY_NAME["pico4-power"]
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    observed: dict[str, Any] = {"overlay_dir": None, "package": None}
    if not verify_hashes:
        warnings.append("Pin verification skipped: this read-only inspection does not authenticate inputs.")

    if pkg_path is not None:
        pkg_abs = _ensure_private_offline_path(pkg_path, label="pico4-power package")
        if verify_hashes:
            try:
                pkg_sha, comp_size = verify_file_sha256(
                    pkg_abs,
                    pkg_sel.sha256,
                    max_bytes=MAX_PKG_COMPRESSED_BYTES,
                    label=pkg_sel.filename,
                )
            except IntegrityError as exc:
                checks.append(_check_record("package_sha256", False, str(exc)))
                return {
                    "schema_version": 1,
                    "audit_kind": "staged-power-overlay",
                    "passed": False,
                    "services_activated": False,
                    "session_launch_ready": False,
                    "real_hardware_safety_verified": False,
                    "observed": observed,
                    "checks": checks,
                    "blocking_reasons": [str(exc)],
                    "warnings": warnings,
                }
        else:
            pkg_sha, comp_size = sha256_file_bounded(
                pkg_abs, max_bytes=MAX_PKG_COMPRESSED_BYTES, follow_symlinks=False
            )
        checks.append(
            _check_record(
                "package_sha256",
                True,
                f"{'Verified' if verify_hashes else 'Inspected'} {pkg_abs.name} ({comp_size} bytes, sha256={pkg_sha[:16]}...).",
            )
        )

        raw_tar = _decompress_pkg_tar_bounded(pkg_abs)
        pkg_depends: list[str] = []
        member_hashes: dict[str, str] = {}
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            for m in tf.getmembers():
                raw_name = m.name[2:] if m.name.startswith("./") else m.name
                if raw_name == ".PKGINFO" and m.isreg():
                    ef = tf.extractfile(m)
                    assert ef is not None
                    txt = ef.read(MAX_PKGINFO_BYTES).decode("utf-8", errors="replace")
                    for line in txt.splitlines():
                        if "=" in line and not line.strip().startswith("#"):
                            k, v = [p.strip() for p in line.split("=", 1)]
                            if k == "depend" and v:
                                pkg_depends.append(v)
                    continue
                if raw_name.startswith(".") or not m.isreg():
                    continue
                try:
                    norm = normalize_virtual_path(raw_name)
                except VfsError as exc:
                    raise PowerPrereqError(f"Unsafe tar path in {pkg_abs.name}: {exc}") from exc
                ef = tf.extractfile(m)
                assert ef is not None
                member_hashes[norm] = hashlib.sha256(ef.read()).hexdigest()

        observed["package"] = {
            "path": str(pkg_abs),
            "sha256": pkg_sha,
            "pkginfo_depends": pkg_depends,
            "member_count": len(member_hashes),
        }
        missing_in_pkg = [p for p in PICO4_POWER_STAGED_HELPER_SHA256 if p not in member_hashes]
        bad_member_hashes = [
            p
            for p, exp in PICO4_POWER_STAGED_HELPER_SHA256.items()
            if verify_hashes and p in member_hashes and member_hashes[p] != exp
        ]
        if missing_in_pkg or bad_member_hashes:
            checks.append(
                _check_record(
                    "package_helper_contents",
                    False,
                    f"Missing helpers={missing_in_pkg}, digest mismatches={bad_member_hashes}.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "package_helper_contents",
                    True,
                    f"Found all {len(PICO4_POWER_STAGED_HELPER_SHA256)} curated pico4-power helpers in archive.",
                )
            )
        if set(pkg_depends) != set(pkg_sel.runtime_depends):
            warnings.append(
                f"Package .PKGINFO depends ({pkg_depends}) differ from target/src/frico_target/catalog.py "
                f"runtime_depends ({list(pkg_sel.runtime_depends)})."
            )

    if overlay_dir is not None:
        ov_abs = _ensure_private_offline_path(overlay_dir, label="overlay_dir")
        if (ov_abs / "overlay").is_dir() and (ov_abs / "manifest.json").is_file():
            ov_root = ov_abs / "overlay"
        else:
            ov_root = ov_abs
        if not ov_root.is_dir():
            raise PowerPrereqError(f"Overlay root is not a directory: {ov_root}")
        observed["overlay_dir"] = str(ov_root)

        helper_errs: list[str] = []
        for rel, exp_sha in PICO4_POWER_STAGED_HELPER_SHA256.items():
            fp = ov_root / rel
            if not fp.exists() or os.path.islink(fp) or not fp.is_file():
                helper_errs.append(f"/{rel}: missing or not a plain regular file")
                continue
            mode = stat.S_IMODE(os.lstat(fp).st_mode)
            if mode & 0o6000:
                helper_errs.append(f"/{rel}: forbidden suid/sgid mode {mode:04o}")
            if mode & 0o002:
                helper_errs.append(f"/{rel}: forbidden world-writable mode {mode:04o}")
            if not (mode & 0o111):
                helper_errs.append(f"/{rel}: not executable (mode {mode:04o})")
            if verify_hashes:
                actual_sha, _ = sha256_file_bounded(fp, max_bytes=4 * 1024 * 1024, follow_symlinks=False)
                if actual_sha != exp_sha:
                    helper_errs.append(f"/{rel}: sha256 {actual_sha[:16]}... != pinned {exp_sha[:16]}...")
        if helper_errs:
            checks.append(
                _check_record(
                    "overlay_staged_helpers",
                    False,
                    "; ".join(helper_errs),
                    remediation="Stage verified pico4-power helpers with frico_target using the default profile.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "overlay_staged_helpers",
                    True,
                    f"All {len(PICO4_POWER_STAGED_HELPER_SHA256)} pico4-power helpers staged with executable permissions and no suid/sgid or world-write.",
                )
            )

        # Ensure offline overlay did not silently activate privileged services or install conflicting logind drop-in
        unexpected_activated = [
            rel for rel in PICO4_POWER_OMITTED_FILES if os.path.lexists(ov_root / rel)
        ]
        if unexpected_activated:
            checks.append(
                _check_record(
                    "overlay_no_activated_services",
                    False,
                    f"Offline overlay unexpectedly contains privileged/conflicting power files: {', '.join(unexpected_activated)}.",
                    remediation="Keep offline overlays free of auto-enabled systemd units, presets, sleep hooks, and logind overrides.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "overlay_no_activated_services",
                    True,
                    "Confirmed zero privileged power systemd units, presets, sleep hooks, or logind overrides in offline overlay.",
                )
            )

    warnings.append(
        "Offline helpers are staged only with zero services activated; operator provisioning of live "
        "pico4-fan, pico4-fan.sleep, and battery-guard is required before launching an immersive session."
    )
    blocking_reasons = [c["detail"] for c in checks if c["blocking"] and not c["ok"]]
    return {
        "schema_version": 1,
        "audit_kind": "staged-power-overlay",
        "passed": len(blocking_reasons) == 0,
        "services_activated": False,
        "session_launch_ready": False,
        "real_hardware_safety_verified": False,
        "observed": observed,
        "checks": checks,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
    }


_PYTHON_BIN_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_PYTHON_SAFE_FLAG_CHARS = frozenset("BEIOPSsduvqx")
_PICO4_FAN_BIN = "/usr/bin/pico4-fan"
_BATTERY_GUARD_BIN = "/usr/libexec/pico4/battery-guard"
_POWERKEY_BIN = "/usr/libexec/pico4/powerkey"


def _extract_script_args(argv: list[str], expected_script: str) -> list[str] | None:
    """Return script arguments iff argv genuinely invokes expected_script directly or via Python."""
    if not argv:
        return None
    if argv[0] == expected_script:
        return argv[1:]
    base = os.path.basename(argv[0])
    if not _PYTHON_BIN_RE.fullmatch(base):
        return None
    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg == expected_script:
            return argv[idx + 1 :]
        if arg.startswith("-") and len(arg) >= 2 and not arg.startswith("--"):
            if all(ch in _PYTHON_SAFE_FLAG_CHARS for ch in arg[1:]):
                idx += 1
                continue
        return None
    return None


def _classify_pico4_fan_argv(argv: list[str]) -> tuple[bool, str]:
    """Validate upstream ExecStart=/usr/bin/pico4-fan run invocation without --dry-run/--no-state."""
    script_args = _extract_script_args(argv, _PICO4_FAN_BIN)
    if script_args is None:
        return False, f"cmdline does not invoke {_PICO4_FAN_BIN} ({argv!r})"
    # Walk upstream pico4-fan global options (--device, --thermal) before the subcommand.
    idx = 0
    while idx < len(script_args):
        arg = script_args[idx]
        if arg in ("--device", "--thermal"):
            if idx + 1 >= len(script_args):
                return False, f"pico4-fan global option {arg!r} missing value ({argv!r})"
            idx += 2
            continue
        if arg.startswith(("--device=", "--thermal=")):
            idx += 1
            continue
        break
    if idx >= len(script_args):
        return False, f"pico4-fan cmdline missing 'run' subcommand ({argv!r})"
    subcmd = script_args[idx]
    if subcmd != "run":
        return False, f"pico4-fan subcommand is {subcmd!r}, expected 'run' ({argv!r})"
    run_args = script_args[idx + 1 :]
    if "--dry-run" in run_args:
        return False, "pico4-fan is running in --dry-run mode (MCU control inactive)"
    if "--no-state" in run_args:
        return False, "pico4-fan is running with --no-state (state heartbeat disabled)"
    return True, "ok"


def _find_script_processes(root: Path, expected_script: str) -> list[tuple[int, list[str]]]:
    """Read offline <root>/proc/<pid>/cmdline strictly read-only for genuine expected_script invocations."""
    matches: list[tuple[int, list[str]]] = []
    proc_dir = root / "proc"
    if not proc_dir.is_dir():
        return matches
    try:
        entries = sorted(os.scandir(proc_dir), key=lambda e: e.name)
    except OSError:
        return matches
    for ent in entries:
        if not ent.name.isdigit():
            continue
        raw = _read_bounded_bytes(Path(ent.path) / "cmdline", max_bytes=4096)
        if not raw:
            continue
        argv = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        script_args = _extract_script_args(argv, expected_script)
        if script_args is not None:
            matches.append((int(ent.name), script_args))
    return matches


def assess_offline_target_tree(
    target_root: Path,
    *,
    now: float | None = None,
    check_staged_helpers: bool = True,
    check_live_daemons: bool = True,
) -> dict[str, Any]:
    """Fail-closed read-only assessment of cooling & battery prerequisites on an OFFLINE private tree.

    Refuses '/' and any live host interface path (/sys, /proc, /dev, /run, /etc, /mnt/vendor).
    Uses upstream shutdown thresholds and Frico's battery temperature plausibility floor.
    """
    root = _ensure_private_offline_path(target_root, label="target_root")
    if not root.is_dir():
        raise PowerPrereqError(f"target_root is not a directory: {root}")

    eval_now = time.time() if now is None else float(now)
    if not math.isfinite(eval_now):
        raise PowerPrereqError("--now must be a finite Unix timestamp")
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. Board DT identity (reject QEMU/virt/SM8650/downstream kona-mtp)
    compat_raw = _read_bounded_bytes(root / "proc/device-tree/compatible", max_bytes=4096)
    if not compat_raw:
        checks.append(
            _check_record(
                "board_identity",
                False,
                "Missing or unreadable /proc/device-tree/compatible in target tree.",
                remediation="Assess only a PICO 4 (pico,phoenix / qcom,sm8250) target tree.",
            )
        )
    else:
        tokens = [t.decode("utf-8", errors="replace").strip() for t in compat_raw.split(b"\x00") if t.strip()]
        missing_req = [r for r in REQUIRED_DT_COMPATIBLES if r not in tokens]
        bad_dt = [t for t in tokens if any(sub in t.lower() for sub in FORBIDDEN_DT_SUBSTRINGS)]
        if missing_req or bad_dt:
            checks.append(
                _check_record(
                    "board_identity",
                    False,
                    f"Target DT compatible {tokens} rejected (missing={missing_req}, forbidden={bad_dt}).",
                    remediation="Refuse launch on non-PICO-4, downstream Android 4.19, or QEMU/VM targets.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "board_identity",
                    True,
                    f"Verified PICO 4 SM8250 DT compatible ({', '.join(tokens)}).",
                )
            )

    # 2. Staged safety-critical power helpers & powerkey/logind conflict check
    if check_staged_helpers:
        missing_helpers: list[str] = []
        for rel in ("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"):
            hp = root / rel
            if not hp.is_file() or os.path.islink(hp) or not os.access(hp, os.R_OK | os.X_OK):
                missing_helpers.append("/" + rel)
        if missing_helpers:
            checks.append(
                _check_record(
                    "staged_power_helpers",
                    False,
                    f"Missing executable safety-critical power helper(s): {', '.join(missing_helpers)}.",
                    remediation="Stage verified pico4-power package helpers before launching an immersive session.",
                )
            )
        else:
            checks.append(
                _check_record(
                    "staged_power_helpers",
                    True,
                    "Executable /usr/bin/pico4-fan and /usr/libexec/pico4/battery-guard present.",
                )
            )
        if not (root / "usr/lib/systemd/system-sleep/pico4-fan").is_file():
            warnings.append(
                "Missing /usr/lib/systemd/system-sleep/pico4-fan: suspending while pico4-fan runs will "
                "not stop the fan during sleep."
            )

    logind_dropin = root / "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf"
    if logind_dropin.exists():
        powerkey_procs = [
            (pid, sargs)
            for pid, sargs in _find_script_processes(root, _POWERKEY_BIN)
            if "--dry-run" not in sargs
        ]
        if not check_live_daemons or not powerkey_procs:
            checks.append(
                _check_record(
                    "powerkey_logind_conflict",
                    False,
                    "50-pico4-power-key.conf ignores hardware power key in logind while active pico4-powerkey is unverified/not running.",
                    remediation="Remove 50-pico4-power-key.conf or start pico4-powerkey.service.",
                )
            )

    # 3. Thermal zones (exact 14 CPU/GPU TSENS sensors watched by pico4-fan)
    thermal_dir = root / "sys/class/thermal"
    matched_sensors: dict[str, int] = {}
    invalid_sensors: list[str] = []
    overheating_sensors: list[str] = []
    pmic_sensors: dict[str, int] = {}
    if thermal_dir.is_dir():
        for zone in sorted(thermal_dir.glob("thermal_zone*")):
            ztype = (_read_bounded_text(zone / "type", max_bytes=256) or "").strip()
            if not ztype:
                continue
            temp_val = _parse_int_strict(_read_bounded_text(zone / "temp", max_bytes=64))
            if UPSTREAM_FAN_SENSORS_RE.fullmatch(ztype):
                if temp_val is None or not (UPSTREAM_FAN_VALID_MC[0] <= temp_val <= UPSTREAM_FAN_VALID_MC[1]):
                    invalid_sensors.append(f"{ztype}={temp_val}")
                else:
                    matched_sensors[ztype] = temp_val
                    if temp_val >= UPSTREAM_FAN_OVERHEAT_MC:
                        overheating_sensors.append(f"{ztype}={temp_val / 1000:.1f} C")
            elif ztype in UPSTREAM_EXPECTED_PMIC_ZONES and temp_val is not None:
                pmic_sensors[ztype] = temp_val

    thermal_errs: list[str] = []
    if len(matched_sensors) < len(UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES):
        thermal_errs.append(
            f"expected {len(UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES)} readable CPU/GPU TSENS zones "
            f"(found {len(matched_sensors)}; missing sensors force pico4-fan failsafe)"
        )
    if invalid_sensors:
        thermal_errs.append(f"unreadable/out-of-range TSENS sensors: {', '.join(invalid_sensors)}")
    if overheating_sensors:
        thermal_errs.append(
            f"CPU/GPU sensor already at/above upstream overheat threshold (95.1 C): {', '.join(overheating_sensors)}"
        )
    if thermal_errs:
        checks.append(
            _check_record(
                "thermal_zones",
                False,
                "; ".join(thermal_errs),
                remediation="Verify qcom-tsens driver, sm8250-pico4-phoenix.dtb thermal zones, and safe pre-launch temperature.",
            )
        )
    else:
        hottest_name = max(matched_sensors, key=lambda k: matched_sensors[k])
        checks.append(
            _check_record(
                "thermal_zones",
                True,
                f"All {len(matched_sensors)} CPU/GPU TSENS zones readable "
                f"(hottest {hottest_name}={matched_sensors[hottest_name] / 1000:.1f} C; "
                f"PMIC zones observed={len(pmic_sensors)}).",
            )
        )

    # 4. Active cooling fan daemon (pico4-fan) health & GD32 UART availability
    fan_errs: list[str] = []
    if not (root / "sys/class/tty/ttyHS1").exists():
        fan_errs.append("missing /sys/class/tty/ttyHS1 (GD32 MCU UART1 not bound)")
    if not (root / "dev/ttyHS1").exists():
        fan_errs.append("missing /dev/ttyHS1 device node")

    if check_live_daemons:
        state_text = _read_bounded_text(root / "run/pico4-fan/state.json", max_bytes=32768)
        if state_text is None:
            fan_errs.append("missing or unreadable /run/pico4-fan/state.json (pico4-fan not running)")
        else:
            try:
                fstate = json.loads(state_text)
                if not isinstance(fstate, dict):
                    raise ValueError("expected a JSON object")
            except ValueError as exc:
                fan_errs.append(f"invalid JSON in /run/pico4-fan/state.json: {exc}")
                fstate = None
            if isinstance(fstate, dict):
                written = fstate.get("time")
                if type(written) not in (int, float):
                    fan_errs.append("state.json missing numeric 'time' timestamp")
                elif not eval_now - UPSTREAM_FAN_STATE_STALE_S <= written <= eval_now + UPSTREAM_FAN_STATE_STALE_S:
                    fan_errs.append(
                        f"state.json timestamp is stale or invalid (upstream STATE_STALE={UPSTREAM_FAN_STATE_STALE_S:.1f} s)"
                    )
                fpid = fstate.get("pid")
                if type(fpid) is not int or fpid <= 0:
                    fan_errs.append(f"state.json has invalid pid={fpid!r}")
                else:
                    raw_cmd = _read_bounded_bytes(root / f"proc/{fpid}/cmdline", max_bytes=4096)
                    if not raw_cmd:
                        fan_errs.append(f"pico4-fan pid {fpid} is not alive in /proc")
                    else:
                        argv = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
                        cmd_ok, cmd_reason = _classify_pico4_fan_argv(argv)
                        if not cmd_ok:
                            fan_errs.append(f"pid {fpid}: {cmd_reason}")

                if "sleep" not in fstate:
                    fan_errs.append("state.json missing required 'sleep' field (expected false)")
                elif fstate["sleep"] is not False:
                    fan_errs.append(f"pico4-fan state must report sleep=false (got {fstate['sleep']!r})")

                if "error" not in fstate:
                    fan_errs.append("state.json missing required 'error' field (expected null)")
                elif fstate["error"] is not None:
                    fan_errs.append(f"pico4-fan reports MCU/UART error: {fstate['error']!r}")

                duty = fstate.get("duty")
                if type(duty) is not int or not (0 <= duty <= 100):
                    fan_errs.append(f"pico4-fan has no acknowledged MCU duty (duty={duty!r})")

                if "rpm" not in fstate:
                    fan_errs.append("state.json missing required 'rpm' field")
                else:
                    rpm = fstate["rpm"]
                    if rpm is not None and (type(rpm) is not int or rpm < 0):
                        fan_errs.append(f"state.json has invalid rpm={rpm!r}")
                    elif type(duty) is int and duty >= UPSTREAM_FAN_STALL_DUTY:
                        if rpm == 0:
                            fan_errs.append(
                                f"fan stall detected: duty={duty}% (>= {UPSTREAM_FAN_STALL_DUTY}%) with rpm=0"
                            )
                        elif type(rpm) is not int or rpm <= 0:
                            fan_errs.append(
                                f"missing or non-positive rpm at duty={duty}% (>= {UPSTREAM_FAN_STALL_DUTY}%): rpm={rpm!r}"
                            )
                if not fan_errs:
                    checks.append(
                        _check_record(
                            "cooling_fan_daemon",
                            True,
                            f"Active pico4-fan verified (pid={fpid}, profile={fstate.get('profile')}, "
                            f"duty={duty}%, rpm={fstate['rpm']}, error=None, sleep=False).",
                        )
                    )

    if fan_errs:
        checks.append(
            _check_record(
                "cooling_fan_daemon",
                False,
                "; ".join(fan_errs),
                remediation="Start pico4-fan.service and confirm acknowledged MCU duty, zero MCU errors, and non-zero RPM when >=30%.",
            )
        )
    elif not check_live_daemons:
        checks.append(
            _check_record(
                "cooling_fan_daemon",
                True,
                "Static GD32 UART1 (/sys/class/tty/ttyHS1, /dev/ttyHS1) present (static-only; live pico4-fan daemon NOT checked).",
            )
        )

    # 5. Battery telemetry (PM8150B) & battery-guard daemon readiness
    batt_dir = root / "sys/class/power_supply/battery"
    batt_errs: list[str] = []
    cap_val = _parse_int_strict(_read_bounded_text(batt_dir / "capacity", max_bytes=64, allow_prefix=False))
    status_raw = _read_bounded_text(batt_dir / "status", max_bytes=64, allow_prefix=False)
    status_val = (status_raw or "").strip() or None
    temp_val = _parse_int_strict(_read_bounded_text(batt_dir / "temp", max_bytes=64, allow_prefix=False))
    health_val = (_read_bounded_text(batt_dir / "health", max_bytes=64) or "").strip() or None

    if cap_val is None or not (0 <= cap_val <= 100):
        batt_errs.append(f"missing or invalid /sys/class/power_supply/battery/capacity ({cap_val!r})")
    if status_val not in VALID_POWER_SUPPLY_STATUSES:
        batt_errs.append(f"missing or invalid /sys/class/power_supply/battery/status ({status_val!r})")
    if cap_val is not None and cap_val < UPSTREAM_BATTERY_EMPTY_PCT:
        batt_errs.append(
            f"battery capacity {cap_val}% < upstream empty shutdown threshold ({UPSTREAM_BATTERY_EMPTY_PCT}%)"
        )
    if temp_val is None:
        batt_errs.append(
            "missing or invalid /sys/class/power_supply/battery/temp "
            "(upstream battery-guard silently skips >59.0 C overheat shutdown when temp is absent)"
        )
    elif temp_val < BATTERY_TEMP_MIN_PLAUSIBLE_DC:
        batt_errs.append(
            f"battery temp {temp_val / 10:.1f} C is below the plausible minimum ({BATTERY_TEMP_MIN_PLAUSIBLE_DC / 10:.1f} C)"
        )
    elif temp_val > UPSTREAM_BATTERY_HOT_SHUTDOWN_DC:
        batt_errs.append(
            f"battery temp {temp_val / 10:.1f} C > upstream overheat shutdown threshold "
            f"({UPSTREAM_BATTERY_HOT_SHUTDOWN_DC / 10:.1f} C)"
        )
    elif temp_val >= UPSTREAM_BATTERY_HOT_NOTICE_DC:
        warnings.append(
            f"Battery temperature {temp_val / 10:.1f} C reached upstream hot notice threshold "
            f"({UPSTREAM_BATTERY_HOT_NOTICE_DC / 10:.1f} C; shutdown above {UPSTREAM_BATTERY_HOT_SHUTDOWN_DC / 10:.1f} C)."
        )
    if health_val and health_val not in ("Good",):
        warnings.append(f"Battery JEITA health reports {health_val!r} (non-Good thermal zone).")

    bl_raw = _read_bounded_text(root / "sys/class/backlight/pico4-panel/bl_power", max_bytes=64)
    bl_val = bl_raw.strip() if bl_raw is not None else None
    if bl_val is None:
        warnings.append(
            "Missing /sys/class/backlight/pico4-panel/bl_power: battery-guard treats screen as on "
            "(<=4% screen-off shutdown disabled)."
        )
    if (
        cap_val is not None
        and cap_val <= UPSTREAM_BATTERY_SCREEN_OFF_PCT
        and status_val in VALID_POWER_SUPPLY_STATUSES
        and status_val != "Charging"
    ):
        if bl_val not in (None, "0"):
            batt_errs.append(
                f"battery capacity {cap_val}% <= {UPSTREAM_BATTERY_SCREEN_OFF_PCT}% with screen off "
                f"(bl_power={bl_val!r}) and status={status_val!r}"
            )
        else:
            warnings.append(
                f"Battery capacity {cap_val}% is at/below {UPSTREAM_BATTERY_SCREEN_OFF_PCT}% "
                "while not charging (upstream battery-guard shuts down if screen turns off)."
            )

    if check_live_daemons:
        bg_procs = _find_script_processes(root, _BATTERY_GUARD_BIN)
        active_bg = [(pid, sargs) for pid, sargs in bg_procs if "--dry-run" not in sargs]
        dry_bg = [(pid, sargs) for pid, sargs in bg_procs if "--dry-run" in sargs]
        if not active_bg:
            if dry_bg:
                batt_errs.append(
                    f"battery-guard is running only in --dry-run mode (pid={dry_bg[0][0]}); shutdown guard inactive"
                )
            else:
                batt_errs.append(f"no active {_BATTERY_GUARD_BIN} process found in /proc")

    if batt_errs:
        checks.append(
            _check_record(
                "battery_protection",
                False,
                "; ".join(batt_errs),
                remediation=(
                    "Ensure pico4-pm8150b-battery exposes readable capacity/status/temp within safe "
                    "limits and pico4-battery-guard.service is actively running (not --dry-run)."
                ),
            )
        )
    else:
        bg_note = "" if check_live_daemons else " (static-only; live battery-guard daemon NOT checked)"
        checks.append(
            _check_record(
                "battery_protection",
                True,
                f"Battery telemetry{' & guard' if check_live_daemons else ''} verified "
                f"(capacity={cap_val}%, status={status_val}, temp={temp_val / 10:.1f} C, "
                f"health={health_val or 'unspecified'}){bg_note}.",
            )
        )

    static_prerequisites_ok = all(c["ok"] for c in checks if c["blocking"])
    if not check_live_daemons:
        checks.append(
            _check_record(
                "live_daemons",
                False,
                "Static-only assessment (check_live_daemons=False): live pico4-fan and battery-guard "
                "daemons were not verified; session launch is NOT authorized.",
                remediation="Re-run with check_live_daemons=True (omit --no-live-daemons) to verify live daemons.",
            )
        )

    blocking_reasons = [c["detail"] for c in checks if c["blocking"] and not c["ok"]]
    launch_allowed = bool(check_live_daemons) and len(blocking_reasons) == 0
    if not check_live_daemons:
        status = (
            "static-only-unverified-daemons"
            if static_prerequisites_ok
            else "static-only-blocked-unmet-prerequisites"
        )
    else:
        status = "offline-tree-prerequisites-satisfied" if launch_allowed else "blocked-unmet-prerequisites"
    return {
        "schema_version": 1,
        "audit_kind": "offline-target-power-gate",
        "assessment_mode": "full-offline-tree" if check_live_daemons else "static-only",
        "live_daemons_checked": bool(check_live_daemons),
        "static_prerequisites_ok": static_prerequisites_ok,
        "target_root": str(root),
        "launch_allowed": launch_allowed,
        "status": status,
        "simulated_or_offline_only": True,
        "real_hardware_safety_verified": False,
        "checks": checks,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
    }


def _extract_helpers_from_pkg(
    pkg_path: Path,
    dest_dir: Path,
) -> None:
    """Safely extract ONLY pico4-fan and battery-guard from verified pico4-power package into dest_dir."""
    pkg_sel = CURATED_BY_NAME["pico4-power"]
    verify_file_sha256(
        pkg_path,
        pkg_sel.sha256,
        max_bytes=MAX_PKG_COMPRESSED_BYTES,
        label=pkg_sel.filename,
    )
    raw_tar = _decompress_pkg_tar_bounded(pkg_path)
    want = {
        "usr/bin/pico4-fan": ("pico4-fan", PICO4_POWER_STAGED_HELPER_SHA256["usr/bin/pico4-fan"]),
        "usr/libexec/pico4/battery-guard": (
            "battery-guard",
            PICO4_POWER_STAGED_HELPER_SHA256["usr/libexec/pico4/battery-guard"],
        ),
    }
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in tf.getmembers():
            raw_name = m.name[2:] if m.name.startswith("./") else m.name
            if raw_name.startswith(".") or not m.isreg():
                continue
            try:
                norm = normalize_virtual_path(raw_name)
            except VfsError as exc:
                raise PowerPrereqError(f"Unsafe tar path in {pkg_path.name}: {exc}") from exc
            if norm not in want:
                continue
            ef = tf.extractfile(m)
            assert ef is not None
            data = ef.read(2 * 1024 * 1024)
            out_name, expected_sha = want[norm]
            if hashlib.sha256(data).hexdigest() != expected_sha:
                raise PowerPrereqError(f"Digest mismatch extracting {norm} from {pkg_path.name}")
            out_path = dest_dir / out_name
            out_path.write_bytes(data)
            os.chmod(out_path, 0o755)
            extracted.add(out_name)
    if len(extracted) != len(want):
        raise PowerPrereqError(f"Archive {pkg_path.name} missing required helpers; extracted={sorted(extracted)}")


def _run_in_isolated_bwrap(
    *,
    bwrap_bin: str,
    synthetic_sys: Path,
    helpers_dir: Path,
    argv: list[str],
    stdin_bytes: bytes | None = None,
    run_duration_s: float | None = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Run one software-only upstream dry-run command inside bwrap --unshare-all.

    Guarantees:
      - No network (--unshare-all includes --unshare-net)
      - No host /sys (replaced completely with --ro-bind synthetic_sys /sys)
      - No host /dev (minimal private --dev /dev; zero serial ports or input devices)
      - No host /proc PIDs (--unshare-pid + fresh --proc /proc)
      - No host /run, /etc, /home, /mnt, or systemctl on PATH (PATH=/nonexistent)
    """
    cmd = [
        bwrap_bin,
        "--unshare-all",
        "--clearenv",
        "--setenv",
        "PATH",
        "/nonexistent",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--setenv",
        "PYTHONUNBUFFERED",
        "1",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(synthetic_sys),
        "/sys",
        "--ro-bind",
        str(helpers_dir),
        "/work/helpers",
        "--chdir",
        "/tmp",
        "--die-with-parent",
        *argv,
    ]
    if run_duration_s is None:
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout.decode("utf-8", errors="replace"),
            "stderr": proc.stderr.decode("utf-8", errors="replace"),
            "stopped_by_signal": False,
        }

    # For continuous dry-run loops (pico4-fan run --dry-run, battery-guard --dry-run),
    # let cycle 1 execute and then terminate cleanly with SIGTERM.
    with subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            out, err = proc.communicate(timeout=run_duration_s)
            return {
                "returncode": proc.returncode,
                "stdout": out.decode("utf-8", errors="replace"),
                "stderr": err.decode("utf-8", errors="replace"),
                "stopped_by_signal": False,
            }
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGTERM)
            try:
                out, err = proc.communicate(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=2.0)
            return {
                "returncode": proc.returncode,
                "stdout": out.decode("utf-8", errors="replace"),
                "stderr": err.decode("utf-8", errors="replace"),
                "stopped_by_signal": True,
            }


def _populate_synthetic_thermal(sys_root: Path, temps_mc: dict[str, int]) -> None:
    thermal = sys_root / "class/thermal"
    thermal.mkdir(parents=True, exist_ok=True)
    for idx, (ztype, temp_mc) in enumerate(temps_mc.items()):
        zdir = thermal / f"thermal_zone{idx}"
        zdir.mkdir(parents=True, exist_ok=True)
        (zdir / "type").write_text(f"{ztype}\n", encoding="ascii")
        (zdir / "temp").write_text(f"{temp_mc}\n", encoding="ascii")


def _populate_synthetic_battery(
    sys_root: Path,
    *,
    capacity: str | None = None,
    status: str | None = None,
    temp: str | None = None,
    bl_power: str | None = "0",
) -> None:
    batt = sys_root / "class/power_supply/battery"
    batt.mkdir(parents=True, exist_ok=True)
    if capacity is not None:
        (batt / "capacity").write_text(f"{capacity}\n", encoding="ascii")
    if status is not None:
        (batt / "status").write_text(f"{status}\n", encoding="ascii")
    if temp is not None:
        (batt / "temp").write_text(f"{temp}\n", encoding="ascii")
    if bl_power is not None:
        bl = sys_root / "class/backlight/pico4-panel"
        bl.mkdir(parents=True, exist_ok=True)
        (bl / "bl_power").write_text(f"{bl_power}\n", encoding="ascii")


def run_upstream_dry_run_sandbox(
    *,
    work_dir: Path,
    pkg_path: Path | None = None,
    helpers_dir: Path | None = None,
) -> dict[str, Any]:
    """Exercise upstream pico4-fan & battery-guard software-only --dry-run modes in bwrap --unshare-all.

    Runs only helpers matching the pinned SHA-256 digests. Uses synthetic,
    non-identifying inputs in a sandbox isolated from the network and host
    sysfs, devices, and procfs. Cleans up its own scratch subdir.
    """
    if (pkg_path is None) == (helpers_dir is None):
        raise PowerPrereqError("Supply exactly one of pkg_path or helpers_dir")

    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        raise PowerPrereqError("Host 'bwrap' is required for isolated dry-run sandbox execution")

    work_abs = _ensure_private_offline_path(work_dir, label="work_dir", allow_nonexistent=True)
    work_abs.mkdir(parents=True, exist_ok=True)
    run_root = Path(tempfile.mkdtemp(prefix="frico-power-dryrun-", dir=work_abs))

    try:
        staged_helpers = run_root / "helpers"
        if pkg_path is not None:
            pkg_abs = _ensure_private_offline_path(pkg_path, label="pico4-power package")
            _extract_helpers_from_pkg(pkg_abs, staged_helpers)
        else:
            assert helpers_dir is not None
            src_abs = _ensure_private_offline_path(helpers_dir, label="helpers_dir")
            staged_helpers.mkdir(mode=0o700)
            for name, rel in (
                ("pico4-fan", "usr/bin/pico4-fan"),
                ("battery-guard", "usr/libexec/pico4/battery-guard"),
            ):
                cand = src_abs / name if (src_abs / name).is_file() else src_abs / rel
                if not cand.is_file():
                    raise PowerPrereqError(f"Helper {name!r} not found under {src_abs}")
                cand = _ensure_private_offline_path(cand, label=f"{name} helper")
                max_bytes = 2 * 1024 * 1024
                data = _read_bounded_bytes(cand, max_bytes=max_bytes + 1)
                if data is None or len(data) > max_bytes:
                    raise PowerPrereqError(f"Cannot read {name!r} within the {max_bytes}-byte helper size limit")
                if hashlib.sha256(data).hexdigest() != PICO4_POWER_STAGED_HELPER_SHA256[rel]:
                    raise PowerPrereqError(f"Helper {name!r} SHA-256 mismatch against pinned 2026.12.6")
                dst = staged_helpers / name
                dst.write_bytes(data)
                os.chmod(dst, 0o755)

        scenarios: list[dict[str, Any]] = []

        # 1. pico4-fan normal synthetic (14 zones at 62.0 C -> early profile 30% duty)
        s1_sys = run_root / "s1_fan_normal"
        _populate_synthetic_thermal(s1_sys, {z: 62000 for z in UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES})
        r1 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s1_sys,
            helpers_dir=staged_helpers,
            argv=[
                "/usr/bin/python3",
                "/work/helpers/pico4-fan",
                "--thermal",
                "/sys/class/thermal",
                "run",
                "--dry-run",
                "--no-state",
            ],
            run_duration_s=0.35,
        )
        ok1 = "14 sensors:" in r1["stderr"] and "duty 30 % (table;" in r1["stderr"] and "[dry run]" in r1["stderr"]
        scenarios.append(
            {
                "scenario": "pico4_fan_normal_62c",
                "category": "normal",
                "passed": ok1,
                "observed": r1["stderr"].strip(),
            }
        )

        # 2. pico4-fan fault/hot synthetic (gpu-top-thermal at 96.0 C -> immediate 100% boost)
        s2_sys = run_root / "s2_fan_hot"
        hot_temps = {z: 62000 for z in UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES}
        hot_temps["gpu-top-thermal"] = 96000
        _populate_synthetic_thermal(s2_sys, hot_temps)
        r2 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s2_sys,
            helpers_dir=staged_helpers,
            argv=[
                "/usr/bin/python3",
                "/work/helpers/pico4-fan",
                "--thermal",
                "/sys/class/thermal",
                "run",
                "--dry-run",
                "--no-state",
            ],
            run_duration_s=0.35,
        )
        ok2 = "duty 100 % (boost;" in r2["stderr"] and "gpu-top-thermal" in r2["stderr"] and "[dry run]" in r2["stderr"]
        scenarios.append(
            {
                "scenario": "pico4_fan_fault_hot_96c_boost",
                "category": "fault",
                "passed": ok2,
                "observed": r2["stderr"].strip(),
            }
        )

        # 3. pico4-fan missing sensors synthetic (0 zones -> 100% failsafe)
        s3_sys = run_root / "s3_fan_missing"
        (s3_sys / "class/thermal").mkdir(parents=True, exist_ok=True)
        r3 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s3_sys,
            helpers_dir=staged_helpers,
            argv=[
                "/usr/bin/python3",
                "/work/helpers/pico4-fan",
                "--thermal",
                "/sys/class/thermal",
                "run",
                "--dry-run",
                "--no-state",
            ],
            run_duration_s=0.35,
        )
        ok3 = "0 sensors: none (failsafe)" in r3["stderr"] and "duty 100 % (failsafe;" in r3["stderr"]
        scenarios.append(
            {
                "scenario": "pico4_fan_missing_sensors_failsafe",
                "category": "missing",
                "passed": ok3,
                "observed": r3["stderr"].strip(),
            }
        )

        # 4. pico4-fan batch rule on synthetic non-identifying tokens (never real serials)
        s4_sys = run_root / "s4_batch"
        (s4_sys / "class").mkdir(parents=True, exist_ok=True)
        r4a = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s4_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/pico4-fan", "batch", "-"],
            stdin_bytes=b"SYNTH000A000000000\n",
        )
        r4b = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s4_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/pico4-fan", "batch", "-"],
            stdin_bytes=b"SYNTH000Z000000000\n",
        )
        ok4 = (
            r4a["returncode"] == 0
            and r4a["stdout"].strip() == "early"
            and r4b["returncode"] == 0
            and r4b["stdout"].strip() == "late"
            and "SYNTH" not in (r4a["stdout"] + r4b["stdout"])
        )
        scenarios.append(
            {
                "scenario": "pico4_fan_batch_synthetic_tokens",
                "category": "normal",
                "passed": ok4,
                "observed": f"early_token->{r4a['stdout'].strip()!r}, late_token->{r4b['stdout'].strip()!r}",
            }
        )

        # 5. battery-guard normal synthetic (72%, Discharging, 32.0 C, screen on -> silent)
        s5_sys = run_root / "s5_bg_normal"
        _populate_synthetic_battery(s5_sys, capacity="72", status="Discharging", temp="320", bl_power="0")
        r5 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s5_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok5 = r5["stdout"].strip() == "" and r5["stderr"].strip() == ""
        scenarios.append(
            {
                "scenario": "battery_guard_normal_72pct_32c",
                "category": "normal",
                "passed": ok5,
                "observed": r5["stdout"].strip() or "(silent: no warning or shutdown)",
            }
        )

        # 6. battery-guard fault: overtemp while charging (59.5 C -> notice + powering off)
        s6_sys = run_root / "s6_bg_overtemp"
        _populate_synthetic_battery(s6_sys, capacity="80", status="Charging", temp="595", bl_power="0")
        r6 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s6_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok6 = (
            "59.5" in r6["stdout"]
            and "charging: powering off" in r6["stdout"]
            and r6["stderr"].strip() == ""
        )
        scenarios.append(
            {
                "scenario": "battery_guard_fault_overtemp_59_5c_charging",
                "category": "fault",
                "passed": ok6,
                "observed": r6["stdout"].strip(),
            }
        )

        # 7. battery-guard fault: empty battery while charging (0% -> powering off)
        s7_sys = run_root / "s7_bg_empty"
        _populate_synthetic_battery(s7_sys, capacity="0", status="Charging", temp="300", bl_power="0")
        r7 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s7_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok7 = "battery at 0 %, charging: powering off" in r7["stdout"] and r7["stderr"].strip() == ""
        scenarios.append(
            {
                "scenario": "battery_guard_fault_empty_0pct_charging",
                "category": "fault",
                "passed": ok7,
                "observed": r7["stdout"].strip(),
            }
        )

        # 8. battery-guard missing capacity with 62.0 C overtemp (reproduces upstream safety gap)
        s8_sys = run_root / "s8_bg_missing_cap"
        _populate_synthetic_battery(s8_sys, capacity=None, status="Discharging", temp="620", bl_power="0")
        r8 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s8_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok8 = "62.0" in r8["stdout"] and "powering off" not in r8["stdout"]
        scenarios.append(
            {
                "scenario": "battery_guard_missing_capacity_overtemp_gap_repro",
                "category": "missing",
                "passed": ok8,
                "observed": r8["stdout"].strip(),
                "safety_implication": (
                    "Reproduces upstream gap: battery-guard emits notice only and skips power-off at 62.0 C "
                    "when capacity is missing; session preflight must fail closed on missing capacity/status/temp."
                ),
            }
        )

        # 9. battery-guard missing temp (reproduces silent overtemp-disable gap when FG DMA fails)
        s9_sys = run_root / "s9_bg_missing_temp"
        _populate_synthetic_battery(s9_sys, capacity="80", status="Discharging", temp=None, bl_power="0")
        r9 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s9_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok9 = r9["stdout"].strip() == "" and r9["stderr"].strip() == ""
        scenarios.append(
            {
                "scenario": "battery_guard_missing_temp_silent_gap_repro",
                "category": "missing",
                "passed": ok9,
                "observed": r9["stdout"].strip() or "(silent: overtemp protection inactive without temp)",
                "safety_implication": (
                    "Reproduces upstream gap: missing battery/temp (-ENODATA) produces no warning or error; "
                    "session preflight must fail closed when battery/temp is unreadable."
                ),
            }
        )

        all_passed = all(s["passed"] for s in scenarios)
        return {
            "schema_version": 1,
            "audit_kind": "upstream-dry-run-sandbox",
            "passed": all_passed,
            "sandbox_isolated": True,
            "network_disabled": True,
            "host_interfaces_accessed": False,
            "real_hardware_safety_verified": False,
            "note": (
                "Exercised genuine upstream software-only --dry-run modes against synthetic non-identifying "
                "inputs inside bwrap --unshare-all. Does NOT prove real GD32 MCU, fan, PM8150B, or thermal safety."
            ),
            "scenarios": scenarios,
        }
    finally:
        shutil.rmtree(run_root, ignore_errors=True)


def _format_text(payload: dict[str, Any]) -> str:
    kind = payload.get("audit_kind")
    if kind is None:
        lines = [
            f"PICO 4 Power & Cooling Prerequisites Matrix (packages {payload['upstream_pins']['packages_tag']} / "
            f"kernel {payload['upstream_pins']['kernel']['tag']})",
            "  Kernel-only protections:",
        ]
        for item in payload["kernel_only_protections"]:
            lines.append(f"    - {item['id']}: {item['mechanism']}")
        lines.append("  Mandatory userspace protections (required before immersive XR session):")
        for item in payload["mandatory_userspace_protections"]:
            lines.append(f"    - {item['id']}: {item['helper']} ({item['upstream_unit']})")
        lines.append("  Flagged gaps / unsafe assumptions:")
        for gap in payload["known_gaps_and_unsafe_assumptions"]:
            lines.append(f"    ! {gap}")
        return "\n".join(lines)

    status = payload.get("status") or ("PASS" if payload.get("passed") else "FAIL")
    lines = [f"[{kind}] status={status} real_hardware_safety_verified={payload.get('real_hardware_safety_verified')}"]
    for c in payload.get("checks", []):
        mark = "OK" if c["ok"] else "BLOCK"
        lines.append(f"  [{mark}] {c['check']}: {c['detail']}")
    for s in payload.get("scenarios", []):
        mark = "OK" if s["passed"] else "FAIL"
        lines.append(f"  [{mark}] ({s['category']}) {s['scenario']}: {s['observed']}")
    for w in payload.get("warnings", []):
        lines.append(f"  [WARN] {w}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_power_prereqs.py",
        description="Offline PICO 4 power, cooling, and battery safety prerequisite assessor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_mat = sub.add_parser("matrix", help="Print the pinned kernel-vs-userspace power/cooling prerequisite matrix.")
    p_mat.add_argument("--format", choices=("text", "json"), default="text")

    p_kern = sub.add_parser("audit-kernel", help="Audit a local kernel .config and/or .dtb/.dts read-only.")
    p_kern.add_argument("--config", type=Path, default=None)
    p_kern.add_argument("--dtb", type=Path, default=None)
    p_kern.add_argument("--verify-pinned-hashes", action="store_true")
    p_kern.add_argument("--format", choices=("text", "json"), default="text")

    p_ov = sub.add_parser("check-overlay", help="Inspect a staged overlay and/or pico4-power .pkg.tar.zst read-only.")
    p_ov.add_argument("--overlay-dir", type=Path, default=None)
    p_ov.add_argument("--pkg", type=Path, default=None)
    p_ov.add_argument("--no-verify-hashes", action="store_true", help="Inspect structure without authenticating inputs.")
    p_ov.add_argument("--format", choices=("text", "json"), default="text")

    p_tree = sub.add_parser("assess-tree", help="Assess cooling & battery safety gate on an offline private tree.")
    p_tree.add_argument("--root", type=Path, required=True)
    p_tree.add_argument("--now", type=float, default=None)
    p_tree.add_argument("--no-staged-helpers", action="store_true")
    p_tree.add_argument(
        "--no-live-daemons",
        action="store_true",
        help="Static-only inspection; skips live daemon checks and never marks launch_allowed=true.",
    )
    p_tree.add_argument("--format", choices=("text", "json"), default="text")

    p_dry = sub.add_parser(
        "verify-dry-run",
        help="Run upstream pico4-fan & battery-guard --dry-run modes against synthetic inputs inside bwrap --unshare-all.",
    )
    src_grp = p_dry.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--pkg", type=Path, default=None)
    src_grp.add_argument("--helpers-dir", type=Path, default=None)
    p_dry.add_argument("--work-dir", type=Path, required=True)
    p_dry.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(argv)
    try:
        if args.command == "matrix":
            result = build_prerequisite_matrix()
            ok = True
        elif args.command == "audit-kernel":
            result = assess_kernel_artifacts(
                config_path=args.config,
                dtb_path=args.dtb,
                verify_pinned_hashes=args.verify_pinned_hashes,
            )
            ok = bool(result["passed"])
        elif args.command == "check-overlay":
            result = assess_staged_overlay(
                overlay_dir=args.overlay_dir,
                pkg_path=args.pkg,
                verify_hashes=not args.no_verify_hashes,
            )
            ok = bool(result["passed"])
        elif args.command == "assess-tree":
            result = assess_offline_target_tree(
                args.root,
                now=args.now,
                check_staged_helpers=not args.no_staged_helpers,
                check_live_daemons=not args.no_live_daemons,
            )
            ok = bool(result["launch_allowed"])
        else:
            result = run_upstream_dry_run_sandbox(
                work_dir=args.work_dir,
                pkg_path=args.pkg,
                helpers_dir=args.helpers_dir,
            )
            ok = bool(result["passed"])
    except (PowerPrereqError, IntegrityError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(_format_text(result))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
