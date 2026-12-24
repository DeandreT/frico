# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Run explicitly requested upstream power checks on isolated synthetic inputs."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
from typing import Protocol, TypedDict

from power_contract import (
    UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES,
    PowerPrereqError,
    _ensure_private_offline_path,
    _read_bounded_bytes,
)


class DryRunProcessResult(TypedDict):
    returncode: int
    stdout: str
    stderr: str
    stopped_by_signal: bool


class _ScenarioNote(TypedDict, total=False):
    safety_implication: str


class DryRunScenario(_ScenarioNote):
    scenario: str
    category: str
    passed: bool
    observed: str


class DryRunReport(TypedDict):
    schema_version: int
    audit_kind: str
    passed: bool
    sandbox_isolated: bool
    network_disabled: bool
    host_interfaces_accessed: bool
    real_hardware_safety_verified: bool
    note: str
    scenarios: list[DryRunScenario]


class RunDryRunCommand(Protocol):
    def __call__(
        self,
        *,
        bwrap_bin: str,
        synthetic_sys: Path,
        helpers_dir: Path,
        argv: list[str],
        stdin_bytes: bytes | None = None,
        run_duration_s: float | None = None,
        timeout_s: float = 5.0,
    ) -> DryRunProcessResult: ...


def _run_in_isolated_bwrap(
    *,
    bwrap_bin: str,
    synthetic_sys: Path,
    helpers_dir: Path,
    argv: list[str],
    stdin_bytes: bytes | None = None,
    run_duration_s: float | None = None,
    timeout_s: float = 5.0,
) -> DryRunProcessResult:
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
    helper_pins: dict[str, str],
    _extract_helpers_from_pkg: Callable[[Path, Path], None],
    _run_in_isolated_bwrap: RunDryRunCommand,
) -> DryRunReport:
    """Exercise upstream pico4-fan & battery-guard software-only --dry-run modes in bwrap --unshare-all.

    Runs only helpers matching the pinned SHA-256 digests. Uses synthetic,
    non-identifying inputs in a sandbox isolated from the network and host
    sysfs, devices, and procfs. Cleans up its own scratch subdir.
    """
    if (pkg_path is None) == (helpers_dir is None):
        raise PowerPrereqError("Supply exactly one of pkg_path or helpers_dir")

    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        raise PowerPrereqError(
            "Host 'bwrap' is required for isolated dry-run sandbox execution"
        )

    work_abs = _ensure_private_offline_path(
        work_dir, label="work_dir", allow_nonexistent=True
    )
    work_abs.mkdir(parents=True, exist_ok=True)
    run_root = Path(tempfile.mkdtemp(prefix="frico-power-dryrun-", dir=work_abs))

    try:
        staged_helpers = run_root / "helpers"
        if pkg_path is not None:
            pkg_abs = _ensure_private_offline_path(
                pkg_path, label="pico4-power package"
            )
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
                    raise PowerPrereqError(
                        f"Cannot read {name!r} within the {max_bytes}-byte helper size limit"
                    )
                if hashlib.sha256(data).hexdigest() != helper_pins[rel]:
                    raise PowerPrereqError(
                        f"Helper {name!r} SHA-256 mismatch against pinned 2026.12.6"
                    )
                dst = staged_helpers / name
                dst.write_bytes(data)
                os.chmod(dst, 0o755)

        scenarios: list[DryRunScenario] = []

        # 1. pico4-fan normal synthetic (14 zones at 62.0 C -> early profile 30% duty)
        s1_sys = run_root / "s1_fan_normal"
        _populate_synthetic_thermal(
            s1_sys, {z: 62000 for z in UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES}
        )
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
        ok1 = (
            "14 sensors:" in r1["stderr"]
            and "duty 30 % (table;" in r1["stderr"]
            and "[dry run]" in r1["stderr"]
        )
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
        ok2 = (
            "duty 100 % (boost;" in r2["stderr"]
            and "gpu-top-thermal" in r2["stderr"]
            and "[dry run]" in r2["stderr"]
        )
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
        ok3 = (
            "0 sensors: none (failsafe)" in r3["stderr"]
            and "duty 100 % (failsafe;" in r3["stderr"]
        )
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
        _populate_synthetic_battery(
            s5_sys, capacity="72", status="Discharging", temp="320", bl_power="0"
        )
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
        _populate_synthetic_battery(
            s6_sys, capacity="80", status="Charging", temp="595", bl_power="0"
        )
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
        _populate_synthetic_battery(
            s7_sys, capacity="0", status="Charging", temp="300", bl_power="0"
        )
        r7 = _run_in_isolated_bwrap(
            bwrap_bin=bwrap_bin,
            synthetic_sys=s7_sys,
            helpers_dir=staged_helpers,
            argv=["/usr/bin/python3", "/work/helpers/battery-guard", "--dry-run"],
            run_duration_s=0.25,
        )
        ok7 = (
            "battery at 0 %, charging: powering off" in r7["stdout"]
            and r7["stderr"].strip() == ""
        )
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
        _populate_synthetic_battery(
            s8_sys, capacity=None, status="Discharging", temp="620", bl_power="0"
        )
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
        _populate_synthetic_battery(
            s9_sys, capacity="80", status="Discharging", temp=None, bl_power="0"
        )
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
                "observed": r9["stdout"].strip()
                or "(silent: overtemp protection inactive without temp)",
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
