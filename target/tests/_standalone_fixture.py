# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic PICO 4 roots for standalone session tests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import time
from types import ModuleType
from typing import Protocol, TypedDict, cast

from fixtures import make_minimal_elf64
from frico_target.standalone_session import (
    STANDALONE_HELPER_REL,
    render_standalone_helper,
)

_TURNIP_ICD_JSON = (
    json.dumps(
        {
            "file_format_version": "1.0.1",
            "ICD": {
                "api_version": "1.4.318",
                "library_arch": "64",
                "library_path": "/usr/lib/libvulkan_freedreno.so",
            },
        },
        indent=2,
    )
    + "\n"
).encode("utf-8")

_OPENXR_MONADO_JSON = (
    json.dumps(
        {
            "file_format_version": "1.0.0",
            "runtime": {
                "library_path": "/usr/lib/libopenxr_monado.so",
            },
        },
        indent=2,
    )
    + "\n"
).encode("utf-8")

_MAINLINE_FAN_ZONES = (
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


class _Check(TypedDict):
    check: str
    ok: bool
    detail: str


class PreflightReport(TypedDict):
    schema_version: int
    ready: bool
    proves_runtime_rendering_or_tracking: bool
    proves_physical_thermal_or_battery_safety: bool
    upstream_simulated_fallback_note: str
    exec_wrapper: str
    launch_env: dict[str, str]
    checks: list[_Check]
    warnings: list[str]


class StandaloneHelper(Protocol):
    """Interface exercised on the generated helper, without wrapping its patch points."""

    ADRENO_650_FIRMWARE_CONTRACT: dict[str, str]
    os: ModuleType
    subprocess: ModuleType
    sys: ModuleType

    def run_preflight(
        self,
        *,
        root: Path,
        env: dict[str, str] | None = None,
        euid: int | None = None,
        machine: str | None = None,
        self_pid: int | None = None,
        now: float | None = None,
        unit_observer: Callable[[str], dict[str, str] | None] | None = None,
    ) -> PreflightReport: ...

    def build_exec_spec(
        self, report: PreflightReport, extra_args: list[str] | None = None
    ) -> tuple[str, list[str], dict[str, str]]: ...

    def main(self, argv: list[str] | None = None) -> int: ...

    def _parse_systemctl_show_properties(self, text: str) -> dict[str, str]: ...

    def _validate_systemd_unit_properties(
        self, unit_name: str, props: dict[str, str]
    ) -> tuple[int | None, str | None]: ...

    def _probe_firmware_file_in_root(
        self, root: Path, rel_path: str
    ) -> tuple[str, str | None, str | None]: ...

    def _check_adreno650_firmware(
        self, root: Path
    ) -> tuple[list[str], str | None, str | None, str | None]: ...


def _load_helper_module(helper_path: Path) -> StandaloneHelper:
    loader = importlib.machinery.SourceFileLoader(
        "_frico_standalone_helper_under_test", str(helper_path)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return cast("StandaloneHelper", mod)


def _failed_checks(rep: PreflightReport) -> set[str]:
    return {c["check"] for c in rep["checks"] if not c["ok"]}


def _write_fan_state(sandbox: Path, state: Mapping[str, object]) -> Path:
    p = sandbox / "run/pico4-fan/state.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state) + "\n", encoding="utf-8")
    return p


def _build_complete_pico4_sandbox(
    sandbox: Path, *, now: float | None = None
) -> tuple[Path, dict[str, str]]:
    """Create a realistic, controlled read-only PICO 4 fixture root (no host files touched)."""
    eval_now = time.time() if now is None else float(now)

    # 1. Device tree & proc
    dt = sandbox / "proc/device-tree"
    dt.mkdir(parents=True)
    (dt / "compatible").write_bytes(b"pico,phoenix\x00qcom,sm8250\x00")
    (dt / "model").write_text("PICO 4\n", encoding="utf-8")
    (sandbox / "proc/cpuinfo").write_text(
        "Processor : ARMv8\nFeatures : fp asimd\n", encoding="utf-8"
    )

    # 2. Private user XDG_RUNTIME_DIR (exact mode 0700)
    xdg = sandbox / "run/user/1000"
    xdg.mkdir(parents=True)
    os.chmod(xdg, 0o700)

    # 3. Staged standalone helper, upstream wrapper/binary, OpenXR, Basalt, Turnip ICD, and pico4-power helpers
    helper_dst = sandbox / STANDALONE_HELPER_REL
    helper_dst.parent.mkdir(parents=True, exist_ok=True)
    helper_dst.write_text(render_standalone_helper(), encoding="utf-8")
    os.chmod(helper_dst, 0o755)

    aarch64_so = make_minimal_elf64(e_type=3, e_machine=183)

    wrapper = sandbox / "usr/libexec/pico4/monado-service"
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    wrapper.write_text(
        "#!/bin/sh\n"
        "export XRT_COMPOSITOR_FORCE_VK_DISPLAY=0 XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT=3 XRT_COMPOSITOR_COMPUTE=0\n"
        'exec /usr/bin/monado-service "$@"\n',
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)

    monado_bin = sandbox / "usr/bin/monado-service"
    monado_bin.parent.mkdir(parents=True, exist_ok=True)
    monado_bin.write_bytes(aarch64_so)
    os.chmod(monado_bin, 0o755)

    for rel, content, mode in (
        ("usr/lib/libopenxr_monado.so", aarch64_so, 0o755),
        ("usr/share/openxr/1/openxr_monado.json", _OPENXR_MONADO_JSON, 0o644),
        ("usr/lib/libbasalt.so.2.0.1", aarch64_so, 0o755),
        ("usr/share/pico4-basalt/pico4-vio.json", b'{"value0":{}}\n', 0o644),
        ("usr/lib/libvulkan_freedreno.so", aarch64_so, 0o755),
        ("usr/share/vulkan/icd.d/freedreno_icd.aarch64.json", _TURNIP_ICD_JSON, 0o644),
        (
            "usr/bin/pico4-fan",
            b"#!/usr/bin/python3\n# synthetic pico4-fan stub\n",
            0o755,
        ),
        (
            "usr/libexec/pico4/battery-guard",
            b"#!/usr/bin/python3\n# synthetic battery-guard stub\n",
            0o755,
        ),
        ("usr/lib/firmware/slpi.mdt", b"SLPI", 0o644),
        ("usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP", 0o644),
        ("usr/lib/firmware/qcom/a650_sqe.fw", b"SQE", 0o644),
        ("usr/lib/firmware/qcom/a650_gmu.bin", b"GMU", 0o644),
    ):
        p = sandbox / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        os.chmod(p, mode)

    # Mirror upstream pico4-basalt soname symlink
    (sandbox / "usr/lib/libbasalt.so").symlink_to("libbasalt.so.2.0.1")

    active_link = sandbox / "etc/openxr/1/active_runtime.json"
    active_link.parent.mkdir(parents=True, exist_ok=True)
    active_link.symlink_to("/usr/share/openxr/1/openxr_monado.json")

    # 4. Live SLPI remoteproc + connected bonded DSI panel advertising 4320x2160
    slpi_rp = sandbox / "sys/class/remoteproc/remoteproc0"
    slpi_rp.mkdir(parents=True)
    (slpi_rp / "name").write_text("slpi\n", encoding="utf-8")
    (slpi_rp / "state").write_text("running\n", encoding="utf-8")

    dsi_conn = sandbox / "sys/class/drm/card0-DSI-1"
    dsi_conn.mkdir(parents=True)
    (dsi_conn / "status").write_text("connected\n", encoding="utf-8")
    (dsi_conn / "modes").write_text("4320x2160\n4320x2160\n", encoding="utf-8")

    # 5. User-accessible device nodes + GD32 UART1 sysfs marker
    (sandbox / "sys/class/tty/ttyHS1").mkdir(parents=True)
    for dev_rel in (
        "dev/dri/card0",
        "dev/dri/renderD128",
        "dev/spidev0.0",
        "dev/ttyHS1",
        "dev/video0",
        "dev/video1",
        "dev/video2",
        "dev/video3",
        "dev/media0",
    ):
        dp = sandbox / dev_rel
        dp.parent.mkdir(parents=True, exist_ok=True)
        dp.write_bytes(b"")
        os.chmod(dp, 0o600)

    # 6. 4-camera Basalt calibration
    for i in range(4):
        cam = sandbox / f"usr/share/qcom/pico4/calibration/pvr/mav0/cam{i}/sensor.yaml"
        cam.parent.mkdir(parents=True, exist_ok=True)
        cam.write_text("sensor_type: camera\n", encoding="utf-8")

    # 7. All 14 mainline CPU/GPU TSENS thermal zones (< 95.1 C)
    thermal_dir = sandbox / "sys/class/thermal"
    thermal_dir.mkdir(parents=True)
    for idx, zname in enumerate(_MAINLINE_FAN_ZONES):
        zd = thermal_dir / f"thermal_zone{idx}"
        zd.mkdir()
        (zd / "type").write_text(f"{zname}\n", encoding="ascii")
        (zd / "temp").write_text("58000\n", encoding="ascii")

    # 8. Live system-managed pico4-fan.service (pid 201) & pico4-battery-guard.service (pid 202)
    p_fan = sandbox / "proc/201"
    p_fan.mkdir(parents=True)
    (p_fan / "cmdline").write_bytes(
        b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00"
    )
    (p_fan / "cgroup").write_text(
        "0::/system.slice/pico4-fan.service\n", encoding="ascii"
    )
    (p_fan / "status").write_text(
        "Name:\tpico4-fan\nState:\tS (sleeping)\n", encoding="ascii"
    )

    p_bg = sandbox / "proc/202"
    p_bg.mkdir(parents=True)
    (p_bg / "cmdline").write_bytes(
        b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00"
    )
    (p_bg / "cgroup").write_text(
        "0::/system.slice/pico4-battery-guard.service\n", encoding="ascii"
    )
    (p_bg / "status").write_text(
        "Name:\tbattery-guard\nState:\tS (sleeping)\n", encoding="ascii"
    )

    _write_fan_state(
        sandbox,
        {
            "pid": 201,
            "time": round(eval_now - 1.0, 1),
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
        },
    )

    # 9. PM8150B battery telemetry & panel backlight
    batt = sandbox / "sys/class/power_supply/battery"
    batt.mkdir(parents=True)
    (batt / "capacity").write_text("74\n", encoding="ascii")
    (batt / "status").write_text("Discharging\n", encoding="ascii")
    (batt / "temp").write_text("315\n", encoding="ascii")

    bl = sandbox / "sys/class/backlight/pico4-panel"
    bl.mkdir(parents=True)
    (bl / "bl_power").write_text("0\n", encoding="ascii")

    env = {
        "PATH": "/usr/local/bin:/usr/bin",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "HOME": "/nonexistent-home-must-not-be-touched",
    }
    return helper_dst, env
