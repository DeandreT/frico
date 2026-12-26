# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Durable expectations for the 56 standalone preflight scenarios."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
from typing import NamedTuple
from unittest import TestCase

from _standalone_fixture import StandaloneFixture, _build_complete_pico4_sandbox

NOW = 1700000100.0
BATTERY = "sys/class/power_supply/battery/"
FAN_STATE = "run/pico4-fan/state.json"
ZAP = "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt"
WRAPPER = "/usr/libexec/pico4/monado-service"

EXPECTED_ENV = {
    "PATH": "/usr/local/bin:/usr/bin",
    "VK_DRIVER_FILES": "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
    "PICO4_SLAM": "1",
    "PICO4_SLAM_BACKEND": "basalt",
    "PICO4_SLAM_VIO_CONFIG": "/usr/share/pico4-basalt/pico4-vio.json",
    "VIT_SYSTEM_LIBRARY_PATH": "/usr/lib/libbasalt.so",
    "PICO4_CALIBRATION_DIR": "/usr/share/qcom/pico4/calibration",
    "XR_RUNTIME_JSON": "/usr/share/openxr/1/openxr_monado.json",
    "SIMULATED_ENABLE": "false",
    "QWERTY_ENABLE": "false",
    "XRT_NO_STDIN": "1",
}
FALLBACK_NOTICE = (
    "SIMULATED_ENABLE=false and QWERTY_ENABLE=false disable explicit simulated/qwerty "
    "builders, but released pico4-monado (built with XRT_BUILD_DRIVER_SIMULATED=ON) retains an unconditional "
    "fallback simulated_prober if PICO 4 probing fails at runtime."
)

Mutate = Callable[[Path, dict[str, str]], None]


class Scenario(NamedTuple):
    name: str
    check: str | None
    change: Mutate
    diagnostic: str | None = None


def write(path: str, value: bytes) -> Mutate:
    def mutate(root: Path, _env: dict[str, str]) -> None:
        output = root / path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(value)

    return mutate


def remove(path: str) -> Mutate:
    def mutate(root: Path, _env: dict[str, str]) -> None:
        (root / path).unlink()

    return mutate


def env_override(key: str, value: str) -> Mutate:
    def mutate(_root: Path, env: dict[str, str]) -> None:
        env[key] = value

    return mutate


def fan_field(key: str, value: object) -> Mutate:
    def mutate(root: Path, _env: dict[str, str]) -> None:
        file = root / FAN_STATE
        state = json.loads(file.read_bytes())
        state[key] = value
        file.write_text(json.dumps(state), encoding="utf-8")

    return mutate


def link(path: str, dest: str) -> Mutate:
    def mutate(root: Path, _env: dict[str, str]) -> None:
        (root / path).unlink()
        (root / path).symlink_to(dest)

    return mutate


def mode(path: str, value: int) -> Mutate:
    def mutate(root: Path, _env: dict[str, str]) -> None:
        (root / path).chmod(value)

    return mutate


def noop(_root: Path, _env: dict[str, str]) -> None:
    pass


def legacy_firmware(root: Path, _env: dict[str, str]) -> None:
    firmware = root / "usr/lib/firmware"
    for name in ("a650_sqe.fw", "a650_gmu.bin"):
        (firmware / "qcom" / name).rename(firmware / name)


def battery_screen_off(root: Path, env: dict[str, str]) -> None:
    write(BATTERY + "capacity", b"4")(root, env)
    write("sys/class/backlight/pico4-panel/bl_power", b"1")(root, env)


def matrix() -> list[Scenario]:
    runtime = "runtime_files"
    gpu = "gpu_and_panel"
    fan = "cooling_fan_protection"
    battery = "battery_protection"
    policy = "environment_policy"
    return [
        Scenario("positive", None, noop),
        Scenario("legacy-firmware-layout", None, legacy_firmware),
        Scenario("explicit-basalt", None, env_override("PICO4_SLAM_BACKEND", "basalt")),
        Scenario("battery-minimum", None, write(BATTERY + "temp", b"-500\n")),
        Scenario("battery-hot-notice", None, write(BATTERY + "temp", b"580\n")),
        Scenario("battery-shutdown-boundary", None, write(BATTERY + "temp", b"590\n")),
        Scenario("root", "ordinary_user", noop, "euid=0"),
        Scenario("x86", "architecture", noop, "requires native 'aarch64'"),
        Scenario(
            "no-dt",
            "board_identity",
            remove("proc/device-tree/compatible"),
            "refusing ambiguous host/board",
        ),
        Scenario(
            "virtual-dt",
            "board_identity",
            write("proc/device-tree/model", b"QEMU\n"),
            "virtualized/QEMU marker",
        ),
        Scenario(
            "steamframe-dt",
            "board_identity",
            write("proc/device-tree/compatible", b"valve,deckard\x00qcom,sm8650\x00"),
            "forbidden/ambiguous DT",
        ),
        Scenario(
            "simulated",
            policy,
            env_override("SIMULATED_ENABLE", "true"),
            "simulated/qwerty driver",
        ),
        Scenario(
            "unknown-backend",
            policy,
            env_override("PICO4_SLAM_BACKEND", "stock"),
            "requires 'basalt'",
        ),
        Scenario(
            "slam-disabled",
            policy,
            env_override("PICO4_SLAM", "off"),
            "disables 6DoF SLAM",
        ),
        Scenario(
            "icd-override",
            policy,
            env_override("VK_ICD_FILENAMES", "/wrong.json"),
            "overrides pinned Turnip ICD",
        ),
        Scenario(
            "icd-select",
            policy,
            env_override("VK_LOADER_DRIVERS_SELECT", "*"),
            "pins Turnip ICD only",
        ),
        Scenario(
            "openxr-override",
            policy,
            env_override("XR_RUNTIME_JSON", "/unsafe"),
            "overrides pinned path",
        ),
        Scenario(
            "shared-xdg", "runtime_dir", mode("run/user/1000", 0o755), "exact mode 0700"
        ),
        Scenario(
            "escaping-xdg",
            "runtime_dir",
            env_override("XDG_RUNTIME_DIR", "/../out"),
            "not a canonical absolute path",
        ),
        Scenario(
            "system-xdg",
            "runtime_dir",
            env_override("XDG_RUNTIME_DIR", "/run/pico4-monado"),
            "is forbidden",
        ),
        Scenario(
            "competing-process",
            "exclusive_runtime",
            write("proc/42/comm", b"vrserver\n"),
            "running process",
        ),
        Scenario(
            "competing-ipc",
            "exclusive_runtime",
            write("run/user/1000/monado_comp_ipc", b""),
            "existing user IPC socket",
        ),
        Scenario(
            "bad-wrapper-mode",
            runtime,
            mode("usr/libexec/pico4/monado-service", 0o644),
            "missing or non-executable",
        ),
        Scenario(
            "wrong-openxr",
            runtime,
            link(
                "etc/openxr/1/active_runtime.json",
                "/usr/share/pico4-basalt/pico4-vio.json",
            ),
            "active OpenXR link",
        ),
        Scenario(
            "bad-basalt-elf",
            runtime,
            write("usr/lib/libbasalt.so.2.0.1", b"fixture"),
            "not an ELF shared object",
        ),
        Scenario(
            "bad-vio",
            runtime,
            write("usr/share/pico4-basalt/pico4-vio.json", b"[]"),
            "root JSON must be an object",
        ),
        Scenario(
            "missing-turnip",
            runtime,
            remove("usr/lib/libvulkan_freedreno.so"),
            "ICD.library_path",
        ),
        Scenario(
            "missing-fan-bin",
            runtime,
            remove("usr/bin/pico4-fan"),
            "missing or invalid",
        ),
        Scenario(
            "slpi-offline",
            "slpi_sensor_dsp",
            write("sys/class/remoteproc/remoteproc0/state", b"offline\n"),
            "expected 'running'",
        ),
        Scenario("missing-zap", gpu, remove(ZAP), "DT zap-shader firmware-name"),
        Scenario("loop-zap", gpu, link(ZAP, "a650_zap.mdt"), "symlink_loop"),
        Scenario(
            "escape-zap",
            gpu,
            link(ZAP, "../../../../../../../../../outside"),
            "escaping_symlink",
        ),
        Scenario(
            "missing-gmu",
            gpu,
            remove("usr/lib/firmware/qcom/a650_gmu.bin"),
            "required alongside",
        ),
        Scenario(
            "missing-card", gpu, remove("dev/dri/card0"), "missing path /dev/dri/card0"
        ),
        Scenario(
            "wrong-dsi-mode",
            gpu,
            write("sys/class/drm/card0-DSI-1/modes", b"2160x2160"),
            "4320x2160",
        ),
        Scenario(
            "missing-camera", "basalt_6dof_hardware", remove("dev/video3"), "found 3"
        ),
        Scenario(
            "calibration-escape",
            "basalt_6dof_hardware",
            env_override("PICO4_CALIBRATION_DIR", "/../out"),
            "invalid PICO4_CALIBRATION_DIR",
        ),
        Scenario(
            "invalid-thermal",
            "thermal_zones",
            write("sys/class/thermal/thermal_zone0/temp", b"0"),
            "out-of-range/unreadable",
        ),
        Scenario(
            "thermal-limit",
            "thermal_zones",
            write("sys/class/thermal/thermal_zone0/temp", b"95100"),
            "at/above upstream overheat threshold",
        ),
        Scenario("stale-fan", fan, fan_field("time", NOW - 5.1), "freshness window"),
        Scenario("future-fan", fan, fan_field("time", NOW + 5.1), "freshness window"),
        Scenario("fan-pid", fan, fan_field("pid", 999), "does not match live"),
        Scenario("fan-stall", fan, fan_field("rpm", 0), "fan stall"),
        Scenario("fan-boost", fan, fan_field("boost", 1), "non-boolean boost"),
        Scenario("fan-sleep", fan, fan_field("sleep", True), "sleep=false"),
        Scenario(
            "fan-state-link",
            fan,
            link(FAN_STATE, "/outside"),
            "refusing symlink component",
        ),
        Scenario(
            "fan-dry-run",
            fan,
            write("proc/201/cmdline", b"/usr/bin/pico4-fan\x00run\x00--dry-run\x00"),
            "--dry-run",
        ),
        Scenario(
            "fan-user-cgroup",
            fan,
            write(
                "proc/201/cgroup", b"0::/user.slice/system.slice/pico4-fan.service\n"
            ),
            "system.slice",
        ),
        Scenario(
            "zombie-guard",
            battery,
            write("proc/202/status", b"State:\tZ (zombie)\n"),
            "zombie/dead",
        ),
        Scenario(
            "missing-battery-temp", battery, remove(BATTERY + "temp"), "silently skips"
        ),
        Scenario(
            "battery-too-cold",
            battery,
            write(BATTERY + "temp", b"-502\n"),
            "below the plausible minimum",
        ),
        Scenario(
            "battery-too-hot",
            battery,
            write(BATTERY + "temp", b"591\n"),
            "overheat shutdown threshold",
        ),
        Scenario(
            "battery-empty",
            battery,
            write(BATTERY + "capacity", b"0\n"),
            "empty shutdown threshold",
        ),
        Scenario("battery-panel-off", battery, battery_screen_off, "with screen off"),
        Scenario(
            "battery-status",
            battery,
            write(BATTERY + "status", b"confused"),
            "missing or invalid",
        ),
        Scenario(
            "battery-oversized",
            battery,
            write(BATTERY + "temp", b"123" + b" " * 65),
            "missing or invalid",
        ),
    ]


def _expected_warnings(case: str, temp: str) -> list[str]:
    if case in {"battery-hot-notice", "battery-shutdown-boundary"}:
        return [
            f"Battery temp {temp} C reached upstream hot notice threshold (58.0 C; shutdown above 59.0 C)."
        ]
    if case == "battery-empty":
        return [
            (
                "Battery capacity 0% is at/below 4% while not charging "
                "(upstream battery-guard shuts down if screen turns off)."
            )
        ]
    return []


def _positive_details(case: str, temp: str) -> dict[str, str]:
    mode = "legacy_flat" if case == "legacy-firmware-layout" else "qcom"
    firmware_dir = (
        "/usr/lib/firmware" if mode == "legacy_flat" else "/usr/lib/firmware/qcom"
    )
    return {
        "ordinary_user": f"Running as unprivileged user (euid={os.geteuid()}).",
        "architecture": "Native aarch64 architecture verified.",
        "environment_policy": "No simulated, non-Basalt, or non-Turnip environment overrides set.",
        "board_identity": "Verified PICO 4 SM8250 DT compatible (pico,phoenix, qcom,sm8250).",
        "runtime_dir": "Private mode-0700 user XDG_RUNTIME_DIR verified (/run/user/1000).",
        "exclusive_runtime": "No competing Monado or SteamVR runtime detected.",
        "runtime_files": (
            "Monado wrapper, active OpenXR link -> Monado, AArch64 libbasalt.so + pico4-vio.json, pinned Turnip ICD -> "
            "AArch64 libvulkan_freedreno.so, and pico4-power helpers present (file/ELF checks only; does not prove runtime rendering)."
        ),
        "slpi_sensor_dsp": (
            "SLPI firmware present, 5c00000.remoteproc (remoteproc0) reports state='running' and recovery='enabled', "
            "and FastRPC SDSP channel matches /dev/fastrpc-sdsp (10:122) (prerequisite check only; "
            "operator-run hexagonrpcd readiness and live QRTR IMU streaming are unverified, and upstream Monado "
            "can still fall back to simulated_prober on runtime probe failure)."
        ),
        "gpu_and_panel": (
            f"Adreno 650 firmware presence (zap=/{ZAP}, ucode={mode} [{firmware_dir}/a650_sqe.fw, {firmware_dir}/a650_gmu.bin]; "
            "contents, split segments, and signatures unverified). Caller read/write access verified for DPU primary "
            "card0 (226:0) and render renderD128 (226:128); connected card0-DSI-1 advertises 4320x2160. "
            "Phoenix Adreno and bonded DSI panel bindings observed; GPU initialization, active mode, refresh rate, rendering, and scanout are unverified."
        ),
        "basalt_6dof_hardware": (
            "4 readable nonempty regular camera calibration files "
            "(/usr/share/qcom/pico4/calibration; metadata and access only), spidev0.0 (153:0), ttyHS1 (240:1), "
            "4 CAMSS video nodes, media0 (241:0), and 4 bound OV7251 tracking sensors verified "
            "(prerequisite check only; does not prove 6DoF tracking)."
        ),
        "thermal_zones": "All 14 CPU/GPU TSENS zones readable below 95.1 C (hottest cpu0-thermal=58.0 C).",
        "cooling_fan_protection": (
            "Observed active pico4-fan.service (pid=201), fresh state.json (duty=30%, rpm=5120, error=null, sleep=false), "
            "and bound GD32 UART1 /dev/ttyHS1 (240:1) without opening serial node (observation only; does not prove physical airflow/cooling)."
        ),
        "battery_protection": (
            f"Observed active pico4-battery-guard.service (pid=202) and battery telemetry (capacity=74%, status=Discharging, temp={temp} C) "
            "(observation only; does not prove physical battery safety)."
        ),
    }


def assert_preflight_matrix(test: TestCase, directory: Path) -> None:
    scenarios = matrix()
    test.assertEqual(len(scenarios), 56)
    fixture = StandaloneFixture()
    for case in scenarios:
        with test.subTest(scenario=case.name):
            root = directory / case.name
            _, env = _build_complete_pico4_sandbox(root, now=NOW)
            case.change(root, env)
            report = fixture.run_preflight(
                root=root,
                env=env,
                machine="x86_64" if case.name == "x86" else "aarch64",
                euid=0 if case.name == "root" else os.geteuid(),
                self_pid=777,
                now=NOW,
                forwarded=["--fixture"],
            )
            failures = {case.check} if case.check is not None else set()
            if case.name == "root":
                failures.add("runtime_dir")
            temp = {
                "battery-minimum": "-50.0",
                "battery-hot-notice": "58.0",
                "battery-shutdown-boundary": "59.0",
            }.get(case.name, "31.5")
            expected_details = _positive_details(case.name, temp)
            test.assertEqual(
                [row["check"] for row in report["checks"]], list(expected_details)
            )
            test.assertEqual(
                {row["check"] for row in report["checks"] if not row["ok"]}, failures
            )
            test.assertEqual(report["ready"], not failures)
            if case.check is not None and case.diagnostic is not None:
                check = next(
                    row for row in report["checks"] if row["check"] == case.check
                )
                test.assertIn(case.diagnostic, check["detail"])
            if not failures:
                test.assertEqual(
                    {row["check"]: row["detail"] for row in report["checks"]},
                    expected_details,
                )
            expected_env = dict(EXPECTED_ENV)
            if case.name != "escaping-xdg":
                expected_env["XDG_RUNTIME_DIR"] = (
                    "/run/pico4-monado"
                    if case.name == "system-xdg"
                    else "/run/user/1000"
                )
            test.assertEqual(report["launch_env"], expected_env)
            test.assertEqual(report["warnings"], _expected_warnings(case.name, temp))
            test.assertEqual(report["schema_version"], 1)
            test.assertEqual(report["exec_wrapper"], WRAPPER)
            test.assertEqual(
                report["upstream_simulated_fallback_note"], FALLBACK_NOTICE
            )
            test.assertFalse(report["proves_runtime_rendering_or_tracking"])
            test.assertFalse(report["proves_physical_thermal_or_battery_safety"])
            test.assertEqual(
                report["_fixture_exec"],
                None
                if failures
                else {
                    "wrapper": WRAPPER,
                    "argv": [WRAPPER, "--fixture"],
                    "env": expected_env,
                },
            )
