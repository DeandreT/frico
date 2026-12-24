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
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import BinaryIO, TypedDict, cast

if sys.version_info >= (3, 14):
    try:
        from compression import zstd as _stdlib_zstd
    except ImportError:  # pragma: no cover
        _stdlib_zstd = None
else:
    _stdlib_zstd = None

POWER_DIR = Path(__file__).resolve().parent
REPO_ROOT = POWER_DIR.parents[1]

# Reuse existing Frico packages read-only without modifying sibling trees.
for _extra_src in (
    POWER_DIR,
    REPO_ROOT / "src",
    REPO_ROOT / "system" / "src",
    REPO_ROOT / "target" / "src",
    REPO_ROOT / "board",
):
    _s = str(_extra_src)
    if _s not in sys.path and _extra_src.is_dir():
        sys.path.insert(0, _s)

from frico_target.catalog import CURATED_BY_NAME, PROFILES, UPSTREAM_PIN
from frico_target.standalone_session import (
    STANDALONE_REQUIRED_PACKAGES,
    STANDALONE_REQUIRED_POWER_FILES,
)
from kernel_capture import (
    KernelReport,
    _decode_trip_type,
    _extract_u32_cells,
    assess_kernel_artifacts,
)
from overlay_capture import OverlayReport, assess_overlay
from power_bridge import (
    PowerCheck,
    TreeReport,
    assess_offline_target_tree,
    request_power,
)
from power_contract import (
    _FORBIDDEN_HOST_PREFIXES,
    BATTERY_TEMP_MIN_PLAUSIBLE_DC,
    FORBIDDEN_DT_SUBSTRINGS,
    MAX_PKG_COMPRESSED_BYTES,
    MAX_PKG_UNCOMPRESSED_BYTES,
    MAX_READ_BYTES,
    PHOENIX_KERNEL_PIN,
    PICO4_POWER_OMITTED_FILES,
    PICO4_POWER_STAGED_HELPER_SHA256,
    REQUIRED_BATTERY_CHARGE_END_DT_PROPS,
    REQUIRED_BATTERY_JEITA_DT_PROPS,
    REQUIRED_DT_COMPATIBLES,
    REQUIRED_KERNEL_KCONFIGS,
    UPSTREAM_BATTERY_EMPTY_PCT,
    UPSTREAM_BATTERY_HOT_NOTICE_DC,
    UPSTREAM_BATTERY_HOT_SHUTDOWN_DC,
    UPSTREAM_BATTERY_SCREEN_OFF_PCT,
    UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES,
    UPSTREAM_EXPECTED_PMIC_ZONES,
    UPSTREAM_FAN_OVERHEAT_MC,
    UPSTREAM_FAN_STALL_DUTY,
    UPSTREAM_FAN_STATE_STALE_S,
    UPSTREAM_FAN_VALID_MC,
    UPSTREAM_STEP_THROTTLE_ZONES,
    VALID_POWER_SUPPLY_STATUSES,
    PowerPrereqError,
    _ensure_private_offline_path,
    _read_bounded_bytes,
)
from power_sandbox import (
    DryRunReport,
    DryRunScenario,
    _populate_synthetic_battery,
    _populate_synthetic_thermal,
    _run_in_isolated_bwrap,
)
from power_sandbox import (
    run_upstream_dry_run_sandbox as _run_upstream_dry_run_sandbox,
)

from frico_system.integrity import (
    IntegrityError,
    verified_package_snapshot,
)
from frico_system.vfs import VfsError, normalize_virtual_path

__all__ = [
    "BATTERY_TEMP_MIN_PLAUSIBLE_DC",
    "CURATED_BY_NAME",
    "FORBIDDEN_DT_SUBSTRINGS",
    "MAX_PKG_COMPRESSED_BYTES",
    "MAX_PKG_UNCOMPRESSED_BYTES",
    "MAX_READ_BYTES",
    "PHOENIX_KERNEL_PIN",
    "PICO4_POWER_OMITTED_FILES",
    "PICO4_POWER_STAGED_HELPER_SHA256",
    "POWER_DIR",
    "REPO_ROOT",
    "REQUIRED_BATTERY_CHARGE_END_DT_PROPS",
    "REQUIRED_BATTERY_JEITA_DT_PROPS",
    "REQUIRED_DT_COMPATIBLES",
    "REQUIRED_KERNEL_KCONFIGS",
    "UPSTREAM_BATTERY_EMPTY_PCT",
    "UPSTREAM_BATTERY_HOT_NOTICE_DC",
    "UPSTREAM_BATTERY_HOT_SHUTDOWN_DC",
    "UPSTREAM_BATTERY_SCREEN_OFF_PCT",
    "UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES",
    "UPSTREAM_EXPECTED_PMIC_ZONES",
    "UPSTREAM_FAN_OVERHEAT_MC",
    "UPSTREAM_FAN_STALL_DUTY",
    "UPSTREAM_FAN_STATE_STALE_S",
    "UPSTREAM_FAN_VALID_MC",
    "UPSTREAM_STEP_THROTTLE_ZONES",
    "VALID_POWER_SUPPLY_STATUSES",
    "_FORBIDDEN_HOST_PREFIXES",
    "PowerPrereqError",
    "_decode_trip_type",
    "_ensure_private_offline_path",
    "_extract_u32_cells",
    "_populate_synthetic_battery",
    "_populate_synthetic_thermal",
    "_read_bounded_bytes",
    "_run_in_isolated_bwrap",
    "assess_kernel_artifacts",
    "assess_offline_target_tree",
    "assess_staged_overlay",
    "build_prerequisite_matrix",
    "main",
    "os",
    "run_upstream_dry_run_sandbox",
    "shutil",
    "subprocess",
    "sys",
    "tempfile",
]


def _decompress_pkg_tar_bounded(
    pkg_path: Path, snapshot: BinaryIO, *, max_bytes: int = MAX_PKG_UNCOMPRESSED_BYTES
) -> bytes:
    name = pkg_path.name.lower()
    if name.endswith((".zst", ".zstd")):
        if _stdlib_zstd is not None:
            out = bytearray()
            with _stdlib_zstd.open(snapshot, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    out.extend(chunk)
                    if len(out) > max_bytes:
                        raise PowerPrereqError(
                            f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes"
                        )
            return bytes(out)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise PowerPrereqError(
                "Cannot decompress .zst: Python lacks compression.zstd and zstd not found"
            )
        with subprocess.Popen(
            [zstd_bin, "-dc", "--no-progress"],
            stdin=snapshot,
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
                    raise PowerPrereqError(
                        f"Decompression of {pkg_path.name} exceeded {max_bytes} bytes"
                    )
            err = proc.stderr.read().decode("utf-8", errors="replace")
            if proc.wait(timeout=30) != 0:
                raise PowerPrereqError(f"zstd failed on {pkg_path.name}: {err.strip()}")
            return bytes(out)
    if name.endswith(".tar"):
        raw = snapshot.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise PowerPrereqError(
                f"Archive {pkg_path.name} exceeded {max_bytes} bytes"
            )
        return raw
    raise PowerPrereqError(f"Unsupported package format: {pkg_path.name}")


class _PreflightContract(TypedDict):
    checks_staged_power_helpers: bool
    checks_live_fan_service_and_state_json: bool
    checks_live_battery_guard_and_sysfs_telemetry: bool
    proves_physical_thermal_or_battery_safety: bool


class _MatrixPackage(TypedDict):
    pkgname: str
    filename: str
    sha256: str
    url: str
    upstream_license: str
    staged_helpers: dict[str, str]
    omitted_files: dict[str, str]
    actual_pkginfo_depends: list[str]
    target_catalog_runtime_depends: list[str]
    included_in_xr_core_profile: bool
    required_by_standalone_session: bool
    standalone_required_power_files: list[str]
    standalone_session_preflight: _PreflightContract


class _MatrixPins(TypedDict):
    packages_repo: str
    packages_tag: str
    packages_commit: str
    pico4_power_package: _MatrixPackage
    kernel: dict[str, str]


class _Caveat(TypedDict, total=False):
    verified_caveat: str
    companion_hook: str


class _KernelProtection(_Caveat):
    id: str
    mechanism: str
    required_kconfigs: list[str]
    upstream_behavior: str
    userspace_required: bool


class _UserspaceProtection(_Caveat):
    id: str
    helper: str
    upstream_unit: str
    required_interfaces: list[str]
    why_mandatory: str


class _OptionalNotes(TypedDict, total=False):
    conflict: str
    note: str


class _OptionalHelper(_OptionalNotes):
    id: str
    helper: str
    upstream_unit: str


class MatrixReport(TypedDict):
    schema_version: int
    license: str
    upstream_pins: _MatrixPins
    kernel_only_protections: list[_KernelProtection]
    mandatory_userspace_protections: list[_UserspaceProtection]
    optional_userspace_helpers: list[_OptionalHelper]
    known_gaps_and_unsafe_assumptions: list[str]


def build_prerequisite_matrix() -> MatrixReport:
    """Return the pinned kernel-vs-userspace PICO 4 power/cooling prerequisite matrix."""
    pkg = CURATED_BY_NAME["pico4-power"]
    expected_pkginfo_depends = ["python", "systemd"]
    in_xr_core = pkg.pkgname in PROFILES["xr-core"]
    required_by_standalone = pkg.pkgname in STANDALONE_REQUIRED_PACKAGES
    report = request_power(
        "power_matrix_findings",
        {
            "runtime_depends": list(pkg.runtime_depends),
            "included_in_xr_core": in_xr_core,
            "required_by_standalone": required_by_standalone,
        },
        "power-matrix-findings",
    )
    engine_gaps = report.get("known_gaps")
    if not isinstance(engine_gaps, list) or any(
        not isinstance(gap, str) for gap in engine_gaps
    ):
        raise PowerPrereqError(
            "The offline Rust power assessment engine returned invalid matrix findings."
        )
    known_gaps: list[str] = list(engine_gaps)
    known_gaps.extend(
        [
            (
                "target/ omits /usr/lib/systemd/system-sleep/pico4-fan; suspending while pico4-fan is active "
                "without that hook leaves the fan running at pre-sleep duty during suspend."
            ),
            (
                "standalone_session.py requires ordinary-user RW access to /dev/ttyHS1 while root pico4-fan "
                "shares /dev/ttyHS1 via flock(LOCK_EX) (2 s timeout); unprivileged contention on /dev/ttyHS1 "
                "can disrupt cooling frames."
            ),
            (
                "phoenix/7.2-15 config has CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000 (not 0) and "
                "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y (uncapped CPUs without vr-performance)."
            ),
            (
                "sm8250-pico4-phoenix.dtb has no PMIC BCL (limits-dcvs) current/voltage limiter nodes, "
                "pico4-pm8150b-battery does not run stock CHG_TERMINATION_WA or suspend low-battery wake, "
                "and emergency shutdown limits have not been physically triggered on hardware upstream."
            ),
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
                "included_in_xr_core_profile": in_xr_core,
                "required_by_standalone_session": required_by_standalone,
                "standalone_required_power_files": list(
                    STANDALONE_REQUIRED_POWER_FILES
                ),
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
                "required_kconfigs": list(
                    REQUIRED_KERNEL_KCONFIGS["soc_thermal_throttling"]
                ),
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
                "required_kconfigs": [
                    "CONFIG_QCOM_SPMI_TEMP_ALARM",
                    "CONFIG_QCOM_SPMI_ADC5",
                ],
                "upstream_behavior": "Thermal zones at 95 C passive, 115 C hot, 145 C critical shutdown.",
                "userspace_required": False,
            },
            {
                "id": "pm8150b_jeita_and_charge_termination",
                "mechanism": "pico4-pm8150b-battery (DT node pico,phoenix-pm8150b-battery)",
                "required_kconfigs": list(
                    REQUIRED_KERNEL_KCONFIGS["pm8150b_battery_jeita"]
                ),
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


def assess_staged_overlay(
    *,
    overlay_dir: Path | None = None,
    pkg_path: Path | None = None,
    verify_hashes: bool = True,
) -> OverlayReport:
    """Read-only check of staged pico4-power helpers in a private overlay and/or .pkg.tar.zst."""
    return assess_overlay(
        overlay_dir=overlay_dir,
        pkg_path=pkg_path,
        verify_hashes=verify_hashes,
        package=CURATED_BY_NAME["pico4-power"],
        decompress=_decompress_pkg_tar_bounded,
    )


def _extract_helpers_from_pkg(
    pkg_path: Path,
    dest_dir: Path,
) -> None:
    """Safely extract ONLY pico4-fan and battery-guard from verified pico4-power package into dest_dir."""
    pkg_sel = CURATED_BY_NAME["pico4-power"]
    with verified_package_snapshot(
        pkg_path,
        pkg_sel.sha256,
        max_bytes=MAX_PKG_COMPRESSED_BYTES,
        directory=dest_dir.parent,
        label=pkg_sel.filename,
        reject_symlink_ancestry=True,
    ) as (snapshot, _):
        raw_tar = _decompress_pkg_tar_bounded(pkg_path, snapshot)
    want = {
        "usr/bin/pico4-fan": (
            "pico4-fan",
            PICO4_POWER_STAGED_HELPER_SHA256["usr/bin/pico4-fan"],
        ),
        "usr/libexec/pico4/battery-guard": (
            "battery-guard",
            PICO4_POWER_STAGED_HELPER_SHA256["usr/libexec/pico4/battery-guard"],
        ),
    }
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in tf.getmembers():
            raw_name = m.name.removeprefix("./")
            if raw_name.startswith(".") or not m.isreg():
                continue
            try:
                norm = normalize_virtual_path(raw_name)
            except VfsError as exc:
                raise PowerPrereqError(
                    f"Unsafe tar path in {pkg_path.name}: {exc}"
                ) from exc
            if norm not in want:
                continue
            ef = tf.extractfile(m)
            assert ef is not None
            max_bytes = 2 * 1024 * 1024
            data = ef.read(max_bytes + 1)
            out_name, expected_sha = want[norm]
            if (
                len(data) > max_bytes
                or hashlib.sha256(data).hexdigest() != expected_sha
            ):
                raise PowerPrereqError(
                    f"Digest mismatch extracting {norm} from {pkg_path.name}"
                )
            out_path = dest_dir / out_name
            out_path.write_bytes(data)
            os.chmod(out_path, 0o755)
            extracted.add(out_name)
    if len(extracted) != len(want):
        raise PowerPrereqError(
            f"Archive {pkg_path.name} missing required helpers; extracted={sorted(extracted)}"
        )


def run_upstream_dry_run_sandbox(
    *,
    work_dir: Path,
    pkg_path: Path | None = None,
    helpers_dir: Path | None = None,
) -> DryRunReport:
    """Exercise upstream pico4-fan & battery-guard software-only --dry-run modes in bwrap --unshare-all.

    Runs only helpers matching the pinned SHA-256 digests. Uses synthetic,
    non-identifying inputs in a sandbox isolated from the network and host
    sysfs, devices, and procfs. Cleans up its own scratch subdir.
    """
    return _run_upstream_dry_run_sandbox(
        work_dir=work_dir,
        pkg_path=pkg_path,
        helpers_dir=helpers_dir,
        helper_pins=PICO4_POWER_STAGED_HELPER_SHA256,
        _extract_helpers_from_pkg=_extract_helpers_from_pkg,
        _run_in_isolated_bwrap=_run_in_isolated_bwrap,
    )


def _format_text(
    payload: MatrixReport | KernelReport | OverlayReport | TreeReport | DryRunReport,
) -> str:
    if "upstream_pins" in payload:
        matrix = cast("MatrixReport", payload)
        lines = [
            (
                f"PICO 4 Power & Cooling Prerequisites Matrix (packages {matrix['upstream_pins']['packages_tag']} / "
                f"kernel {matrix['upstream_pins']['kernel']['tag']})"
            ),
            "  Kernel-only protections:",
        ]
        for item in matrix["kernel_only_protections"]:
            lines.append(f"    - {item['id']}: {item['mechanism']}")
        lines.append(
            "  Mandatory userspace protections (required before immersive XR session):"
        )
        for item in matrix["mandatory_userspace_protections"]:
            lines.append(
                f"    - {item['id']}: {item['helper']} ({item['upstream_unit']})"
            )
        lines.append("  Flagged gaps / unsafe assumptions:")
        for gap in matrix["known_gaps_and_unsafe_assumptions"]:
            lines.append(f"    ! {gap}")
        return "\n".join(lines)

    report = payload
    wire = cast("dict[str, object]", report)
    kind = report["audit_kind"]
    status = wire.get("status") or ("PASS" if wire.get("passed") else "FAIL")
    lines = [
        f"[{kind}] status={status} real_hardware_safety_verified={report['real_hardware_safety_verified']}"
    ]
    for c in cast("list[PowerCheck]", wire.get("checks", [])):
        mark = "OK" if c["ok"] else "BLOCK"
        lines.append(f"  [{mark}] {c['check']}: {c['detail']}")
    for s in cast("list[DryRunScenario]", wire.get("scenarios", [])):
        mark = "OK" if s["passed"] else "FAIL"
        lines.append(f"  [{mark}] ({s['category']}) {s['scenario']}: {s['observed']}")
    for w in cast("list[str]", wire.get("warnings", [])):
        lines.append(f"  [WARN] {w}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_power_prereqs.py",
        description="Offline PICO 4 power, cooling, and battery safety prerequisite assessor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_mat = sub.add_parser(
        "matrix",
        help="Print the pinned kernel-vs-userspace power/cooling prerequisite matrix.",
    )
    p_mat.add_argument("--format", choices=("text", "json"), default="text")

    p_kern = sub.add_parser(
        "audit-kernel", help="Audit a local kernel .config and/or .dtb/.dts read-only."
    )
    p_kern.add_argument("--config", type=Path, default=None)
    p_kern.add_argument("--dtb", type=Path, default=None)
    p_kern.add_argument("--verify-pinned-hashes", action="store_true")
    p_kern.add_argument("--format", choices=("text", "json"), default="text")

    p_ov = sub.add_parser(
        "check-overlay",
        help="Inspect a staged overlay and/or pico4-power .pkg.tar.zst read-only.",
    )
    p_ov.add_argument("--overlay-dir", type=Path, default=None)
    p_ov.add_argument("--pkg", type=Path, default=None)
    p_ov.add_argument(
        "--no-verify-hashes",
        action="store_true",
        help="Inspect structure without authenticating inputs.",
    )
    p_ov.add_argument("--format", choices=("text", "json"), default="text")

    p_tree = sub.add_parser(
        "assess-tree",
        help="Assess cooling & battery safety gate on an offline private tree.",
    )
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
    result: MatrixReport | KernelReport | OverlayReport | TreeReport | DryRunReport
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
