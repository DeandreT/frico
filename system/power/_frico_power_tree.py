# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Assess power and cooling readiness from an offline target tree."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any

from _frico_power_contract import (
    BATTERY_TEMP_MIN_PLAUSIBLE_DC,
    FORBIDDEN_DT_SUBSTRINGS,
    REQUIRED_DT_COMPATIBLES,
    UPSTREAM_BATTERY_EMPTY_PCT,
    UPSTREAM_BATTERY_HOT_NOTICE_DC,
    UPSTREAM_BATTERY_HOT_SHUTDOWN_DC,
    UPSTREAM_BATTERY_SCREEN_OFF_PCT,
    UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES,
    UPSTREAM_EXPECTED_PMIC_ZONES,
    UPSTREAM_FAN_OVERHEAT_MC,
    UPSTREAM_FAN_SENSORS_RE,
    UPSTREAM_FAN_STALL_DUTY,
    UPSTREAM_FAN_STATE_STALE_S,
    UPSTREAM_FAN_VALID_MC,
    VALID_POWER_SUPPLY_STATUSES,
    PowerPrereqError,
    _check_record,
    _ensure_private_offline_path,
    _parse_int_strict,
    _read_bounded_bytes,
    _read_bounded_text,
)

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
        if (
            arg.startswith("-")
            and len(arg) >= 2
            and not arg.startswith("--")
            and all(ch in _PYTHON_SAFE_FLAG_CHARS for ch in arg[1:])
        ):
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
                return (
                    False,
                    f"pico4-fan global option {arg!r} missing value ({argv!r})",
                )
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


def _find_script_processes(
    root: Path, expected_script: str
) -> list[tuple[int, list[str]]]:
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
    compat_raw = _read_bounded_bytes(
        root / "proc/device-tree/compatible", max_bytes=4096
    )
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
        tokens = [
            t.decode("utf-8", errors="replace").strip()
            for t in compat_raw.split(b"\x00")
            if t.strip()
        ]
        missing_req = [r for r in REQUIRED_DT_COMPATIBLES if r not in tokens]
        bad_dt = [
            t
            for t in tokens
            if any(sub in t.lower() for sub in FORBIDDEN_DT_SUBSTRINGS)
        ]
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
            if (
                not hp.is_file()
                or os.path.islink(hp)
                or not os.access(hp, os.R_OK | os.X_OK)
            ):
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
            temp_val = _parse_int_strict(
                _read_bounded_text(zone / "temp", max_bytes=64)
            )
            if UPSTREAM_FAN_SENSORS_RE.fullmatch(ztype):
                if temp_val is None or not (
                    UPSTREAM_FAN_VALID_MC[0] <= temp_val <= UPSTREAM_FAN_VALID_MC[1]
                ):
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
        thermal_errs.append(
            f"unreadable/out-of-range TSENS sensors: {', '.join(invalid_sensors)}"
        )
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
        state_text = _read_bounded_text(
            root / "run/pico4-fan/state.json", max_bytes=32768
        )
        if state_text is None:
            fan_errs.append(
                "missing or unreadable /run/pico4-fan/state.json (pico4-fan not running)"
            )
        else:
            try:
                fstate = json.loads(state_text)
            except ValueError as exc:
                fan_errs.append(f"invalid JSON in /run/pico4-fan/state.json: {exc}")
                fstate = None
            else:
                if not isinstance(fstate, dict):
                    fan_errs.append(
                        "invalid JSON in /run/pico4-fan/state.json: expected a JSON object"
                    )
            if isinstance(fstate, dict):
                written = fstate.get("time")
                if type(written) not in (int, float):
                    fan_errs.append("state.json missing numeric 'time' timestamp")
                elif (
                    not eval_now - UPSTREAM_FAN_STATE_STALE_S
                    <= written
                    <= eval_now + UPSTREAM_FAN_STATE_STALE_S
                ):
                    fan_errs.append(
                        f"state.json timestamp is stale or invalid (upstream STATE_STALE={UPSTREAM_FAN_STATE_STALE_S:.1f} s)"
                    )
                fpid = fstate.get("pid")
                if type(fpid) is not int or fpid <= 0:
                    fan_errs.append(f"state.json has invalid pid={fpid!r}")
                else:
                    raw_cmd = _read_bounded_bytes(
                        root / f"proc/{fpid}/cmdline", max_bytes=4096
                    )
                    if not raw_cmd:
                        fan_errs.append(f"pico4-fan pid {fpid} is not alive in /proc")
                    else:
                        argv = [
                            p.decode("utf-8", errors="replace")
                            for p in raw_cmd.split(b"\x00")
                            if p
                        ]
                        cmd_ok, cmd_reason = _classify_pico4_fan_argv(argv)
                        if not cmd_ok:
                            fan_errs.append(f"pid {fpid}: {cmd_reason}")

                if "sleep" not in fstate:
                    fan_errs.append(
                        "state.json missing required 'sleep' field (expected false)"
                    )
                elif fstate["sleep"] is not False:
                    fan_errs.append(
                        f"pico4-fan state must report sleep=false (got {fstate['sleep']!r})"
                    )

                if "error" not in fstate:
                    fan_errs.append(
                        "state.json missing required 'error' field (expected null)"
                    )
                elif fstate["error"] is not None:
                    fan_errs.append(
                        f"pico4-fan reports MCU/UART error: {fstate['error']!r}"
                    )

                duty = fstate.get("duty")
                if type(duty) is not int or not (0 <= duty <= 100):
                    fan_errs.append(
                        f"pico4-fan has no acknowledged MCU duty (duty={duty!r})"
                    )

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
    cap_val = _parse_int_strict(
        _read_bounded_text(batt_dir / "capacity", max_bytes=64, allow_prefix=False)
    )
    status_raw = _read_bounded_text(
        batt_dir / "status", max_bytes=64, allow_prefix=False
    )
    status_val = (status_raw or "").strip() or None
    temp_val = _parse_int_strict(
        _read_bounded_text(batt_dir / "temp", max_bytes=64, allow_prefix=False)
    )
    health_val = (
        _read_bounded_text(batt_dir / "health", max_bytes=64) or ""
    ).strip() or None

    if cap_val is None or not (0 <= cap_val <= 100):
        batt_errs.append(
            f"missing or invalid /sys/class/power_supply/battery/capacity ({cap_val!r})"
        )
    if status_val not in VALID_POWER_SUPPLY_STATUSES:
        batt_errs.append(
            f"missing or invalid /sys/class/power_supply/battery/status ({status_val!r})"
        )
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
        warnings.append(
            f"Battery JEITA health reports {health_val!r} (non-Good thermal zone)."
        )

    bl_raw = _read_bounded_text(
        root / "sys/class/backlight/pico4-panel/bl_power", max_bytes=64
    )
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
        active_bg = [
            (pid, sargs) for pid, sargs in bg_procs if "--dry-run" not in sargs
        ]
        dry_bg = [(pid, sargs) for pid, sargs in bg_procs if "--dry-run" in sargs]
        if not active_bg:
            if dry_bg:
                batt_errs.append(
                    f"battery-guard is running only in --dry-run mode (pid={dry_bg[0][0]}); shutdown guard inactive"
                )
            else:
                batt_errs.append(
                    f"no active {_BATTERY_GUARD_BIN} process found in /proc"
                )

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
        assert temp_val is not None  # Invalid temperature adds a blocking error above.
        bg_note = (
            ""
            if check_live_daemons
            else " (static-only; live battery-guard daemon NOT checked)"
        )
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
        status = (
            "offline-tree-prerequisites-satisfied"
            if launch_allowed
            else "blocked-unmet-prerequisites"
        )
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
