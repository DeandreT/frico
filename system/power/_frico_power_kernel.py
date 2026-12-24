# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Assess kernel configuration, thermal trips, and battery DT prerequisites."""

from __future__ import annotations

from pathlib import Path
import re
import struct
from typing import Any, cast

from _frico_power_contract import (
    FORBIDDEN_DT_SUBSTRINGS,
    PHOENIX_KERNEL_PIN,
    REQUIRED_BATTERY_CHARGE_END_DT_PROPS,
    REQUIRED_BATTERY_JEITA_DT_PROPS,
    REQUIRED_DT_COMPATIBLES,
    REQUIRED_KERNEL_KCONFIGS,
    UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES,
    UPSTREAM_EXPECTED_PMIC_ZONES,
    UPSTREAM_STEP_THROTTLE_ZONES,
    PowerPrereqError,
    _check_record,
    _ensure_private_offline_path,
)
from frico_board.fdt import DeviceTreeDocument, DtNode, FdtParseError, load_devicetree
from frico_board.kconfig import KernelConfig, load_kconfig, summarize_config_evidence
from frico_system.integrity import (
    sha256_file_bounded,
)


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
        return cast("str", m.group(1)) if m else prop_val.strip()
    if (
        isinstance(prop_val, list)
        and prop_val
        and all(isinstance(x, int) for x in prop_val)
    ):
        raw = b"".join(struct.pack(">I", x & 0xFFFFFFFF) for x in prop_val)
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return ""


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
        cfg_sha, cfg_size = sha256_file_bounded(
            cfg_abs, max_bytes=16 * 1024 * 1024, follow_symlinks=False
        )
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
        dt_sha, dt_size = sha256_file_bounded(
            dt_abs, max_bytes=16 * 1024 * 1024, follow_symlinks=False
        )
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
            raise PowerPrereqError(
                f"Failed to parse devicetree {dt_abs}: {exc}"
            ) from exc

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
            c
            for c in doc.root_compatibles
            if any(bad in c.lower() for bad in FORBIDDEN_DT_SUBSTRINGS)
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

        missing_fan_zones = [
            z for z in UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES if z not in tz_by_name
        ]
        missing_pmic_zones = [
            z for z in UPSTREAM_EXPECTED_PMIC_ZONES if z not in tz_by_name
        ]
        zones_missing_crit = [
            z
            for z in (
                *UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES,
                *UPSTREAM_EXPECTED_PMIC_ZONES,
            )
            if z in tz_by_name
            and not any(
                ttype == "critical" and ttemp is not None
                for _tname, ttype, ttemp in tz_trips.get(z, [])
            )
        ]
        if missing_fan_zones or missing_pmic_zones or zones_missing_crit:
            detail_parts = []
            if missing_fan_zones:
                detail_parts.append(
                    f"missing CPU/GPU zones: {', '.join(missing_fan_zones)}"
                )
            if missing_pmic_zones:
                detail_parts.append(
                    f"missing PMIC zones: {', '.join(missing_pmic_zones)}"
                )
            if zones_missing_crit:
                detail_parts.append(
                    f"missing critical trip on: {', '.join(zones_missing_crit)}"
                )
            if doc.source_kind == "dts":
                detail_parts.append(
                    "(unpreprocessed .dts omits included sm8250/pm8150*.dtsi zones)"
                )
            checks.append(
                _check_record(
                    "dt_thermal_zones",
                    False,
                    "; ".join(detail_parts),
                    remediation="Compile sm8250-pico4-phoenix.dtb with sm8250.dtsi and pm8150{,b,l}.dtsi thermal zones.",
                )
            )
        else:
            step_present = sum(
                1 for z in UPSTREAM_STEP_THROTTLE_ZONES if tz_maps_count.get(z, 0) > 0
            )
            checks.append(
                _check_record(
                    "dt_thermal_zones",
                    True,
                    f"Verified 14 CPU/GPU TSENS zones, 3 PMIC zones (pm8150/b/l), critical trips, "
                    f"and {step_present}/{len(UPSTREAM_STEP_THROTTLE_ZONES)} subsystem step-throttle cooling maps.",
                )
            )

        # 3. PM8150B battery node & full JEITA/charge-termination properties
        batt_nodes = [
            n
            for n in doc.nodes
            if "pico,phoenix-pm8150b-battery" in n.compatibles and n.is_enabled
        ]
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
                    batt_errs.append(
                        f"{prop} (got {len(cells)} cells, expected {expected_len})"
                    )
            fv_ranges = _extract_u32_cells(bn.properties.get("qcom,jeita-fv-ranges"))
            if not fv_ranges or (len(fv_ranges) % 3) != 0:
                batt_errs.append(
                    f"qcom,jeita-fv-ranges (got {len(fv_ranges)} cells, expected non-empty multiple of 3)"
                )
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
                fv_max = _extract_u32_cells(bn.properties["pico,float-voltage-max-uv"])[
                    0
                ]
                rechg_soc = _extract_u32_cells(bn.properties["qcom,auto-recharge-soc"])[
                    0
                ]
                checks.append(
                    _check_record(
                        "dt_pm8150b_battery_jeita",
                        True,
                        f"Verified pico,phoenix-pm8150b-battery JEITA & charge-end properties "
                        f"(float_max={fv_max} uV, auto_recharge_soc={rechg_soc}%, fv_ranges={len(fv_ranges) // 3}).",
                    )
                )

        # 4. USB-C PD thermal regulation (pm8150b_typec), GD32 fan UART (serial1 -> uart1), panel backlight
        has_typec = any(
            "qcom,pm8150b-typec" in n.compatibles and n.is_enabled for n in doc.nodes
        ) or ("pm8150b_typec" in doc.node_refs)
        has_caps = any(n.name == "caps-0" for n in doc.nodes) and any(
            n.name == "caps-1" for n in doc.nodes
        )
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
        has_panel = any(
            "pico,phoenix-ls026b3sa" in n.compatibles and n.is_enabled
            for n in doc.nodes
        )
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
        has_bcl = any(
            "bcl" in n.name.lower() or "limits-dcvs" in n.name.lower()
            for n in doc.nodes
        )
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
