# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic offline kconfig, devicetree, and target-tree fixtures for power tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

POWER_DIR = Path(__file__).resolve().parent
if str(POWER_DIR) not in sys.path:
    sys.path.insert(0, str(POWER_DIR))

import check_power_prereqs as mod


def _make_complete_kconfig_text() -> str:
    lines = [
        "# Linux/arm64 7.2.0 Kernel Configuration",
        "CONFIG_ARM64=y",
        "CONFIG_CC_IS_GCC=y",
        "CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000",
        "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y",
        "CONFIG_SENSORS_PWM_FAN=y",
    ]
    for group in mod.REQUIRED_KERNEL_KCONFIGS.values():
        for sym in group:
            lines.append(f"{sym}=y")
    return "\n".join(lines) + "\n"


def _make_complete_dts_text(
    *, drop_prop: str | None = None, drop_pmic_crit: bool = False
) -> str:
    tz_blocks: list[str] = []
    for z in mod.UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES:
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                trip-point0 {{ temperature = <90000>; type = "passive"; }};
                cpu-crit {{ temperature = <110000>; type = "critical"; }};
            }};
        }};"""
        )
    for z in mod.UPSTREAM_STEP_THROTTLE_ZONES:
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                trip-step {{ temperature = <100000>; type = "passive"; }};
            }};
            cooling-maps {{
                map-step {{ trip = <&trip_step>; }};
            }};
        }};"""
        )
    for z in mod.UPSTREAM_EXPECTED_PMIC_ZONES:
        crit_line = (
            ""
            if (drop_pmic_crit and z == "pm8150-thermal")
            else '                trip2 { temperature = <145000>; type = "critical"; };'
        )
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                trip0 {{ temperature = <95000>; type = "passive"; }};
                trip1 {{ temperature = <115000>; type = "hot"; }};
{crit_line}
            }};
        }};"""
        )

    batt_props = [
        'compatible = "pico,phoenix-pm8150b-battery";',
        "reg = <0x4000>, <0x1000>, <0x1300>, <0x4300>;",
        "qcom,jeita-hard-thresholds = <0x58cd 0x1c22>;",
        "qcom,jeita-soft-thresholds = <0x4ccc 0x20b8>;",
        "qcom,jeita-soft-hys-thresholds = <0x48d4 0x23c0>;",
        "qcom,jeita-fv-ranges = <0 100 4400000>, <101 200 4400000>, <201 450 4400000>, <451 500 4200000>;",
        "qcom,jeita-soft-fv-uv = <4400000 4200000>;",
        "pico,float-voltage-max-uv = <4350000>;",
        "qcom,chg-term-src = <1>;",
        "qcom,chg-term-current-ma = <(-200)>;",
        "qcom,auto-recharge-soc = <98>;",
    ]
    if drop_prop:
        batt_props = [line for line in batt_props if not line.startswith(drop_prop)]

    return f"""/dts-v1/;
/ {{
    model = "PICO 4 (phoenix)";
    compatible = "pico,phoenix", "qcom,sm8250";
    aliases {{
        serial1 = "/soc@0/geniqup@9c0000/serial@984000";
    }};
    thermal-zones {{
        {"".join(tz_blocks)}
    }};
    soc@0 {{
        geniqup@9c0000 {{
            uart1: serial@984000 {{
                compatible = "qcom,geni-uart";
                status = "okay";
            }};
        }};
        dsi@ae94000 {{
            panel@0 {{
                compatible = "pico,phoenix-ls026b3sa";
                status = "okay";
            }};
        }};
        spmi@c440000 {{
            pmic@2 {{
                battery@4000 {{
                    {" ".join(batt_props)}
                }};
                typec@1500 {{
                    compatible = "qcom,pm8150b-typec";
                    status = "okay";
                    connector {{
                        compatible = "usb-c-connector";
                        capabilities {{
                            caps-0 {{ op-sink-microwatt = <15000000>; }};
                            caps-1 {{ op-sink-microwatt = <15000000>; }};
                        }};
                    }};
                }};
            }};
        }};
    }};
}};
"""


def _build_healthy_offline_tree(root: Path, *, now: float = 1700000100.0) -> None:
    """Create a complete synthetic PICO 4 offline target tree (zero host interaction)."""
    dt = root / "proc/device-tree"
    dt.mkdir(parents=True)
    (dt / "compatible").write_bytes(b"pico,phoenix\x00qcom,sm8250\x00")

    for rel in ("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        os.chmod(p, 0o755)
    sleep_hook = root / "usr/lib/systemd/system-sleep/pico4-fan"
    sleep_hook.parent.mkdir(parents=True, exist_ok=True)
    sleep_hook.write_text("#!/bin/sh\n", encoding="utf-8")
    os.chmod(sleep_hook, 0o755)

    # 14 CPU/GPU TSENS thermal zones + 3 PMIC zones
    thermal = root / "sys/class/thermal"
    thermal.mkdir(parents=True)
    idx = 0
    for z in mod.UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES:
        zd = thermal / f"thermal_zone{idx}"
        zd.mkdir()
        (zd / "type").write_text(f"{z}\n", encoding="ascii")
        (zd / "temp").write_text("58000\n", encoding="ascii")
        idx += 1
    for z in mod.UPSTREAM_EXPECTED_PMIC_ZONES:
        zd = thermal / f"thermal_zone{idx}"
        zd.mkdir()
        (zd / "type").write_text(f"{z}\n", encoding="ascii")
        (zd / "temp").write_text("42000\n", encoding="ascii")
        idx += 1

    # GD32 UART1 presence (plain synthetic markers, never real device nodes)
    (root / "sys/class/tty/ttyHS1").mkdir(parents=True)
    (root / "dev").mkdir(parents=True)
    (root / "dev/ttyHS1").write_text("", encoding="ascii")

    # Synthetic /proc entries for live pico4-fan and battery-guard
    (root / "proc/201").mkdir(parents=True)
    (root / "proc/201/cmdline").write_bytes(
        b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00"
    )
    (root / "proc/202").mkdir(parents=True)
    (root / "proc/202/cmdline").write_bytes(
        b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00"
    )

    # Fresh pico4-fan state.json
    state_path = root / "run/pico4-fan/state.json"
    state_path.parent.mkdir(parents=True)
    state_path.write_text(
        json.dumps(
            {
                "pid": 201,
                "time": now - 1.0,
                "profile": "early",
                "duty": 30,
                "target": 30,
                "reason": "table",
                "boost": False,
                "hottest": "gpu-top-thermal",
                "hottest_mean_c": 58.0,
                "hottest_now_c": 58.0,
                "rpm": 5120,
                "error": None,
                "sleep": False,
            }
        ),
        encoding="utf-8",
    )

    # Synthetic PM8150B battery & panel backlight
    batt = root / "sys/class/power_supply/battery"
    batt.mkdir(parents=True)
    (batt / "capacity").write_text("74\n", encoding="ascii")
    (batt / "status").write_text("Discharging\n", encoding="ascii")
    (batt / "temp").write_text("315\n", encoding="ascii")
    (batt / "health").write_text("Good\n", encoding="ascii")
    bl = root / "sys/class/backlight/pico4-panel"
    bl.mkdir(parents=True)
    (bl / "bl_power").write_text("0\n", encoding="ascii")
