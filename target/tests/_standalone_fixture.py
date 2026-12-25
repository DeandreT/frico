# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic PICO 4 roots for standalone session tests."""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import platform
import subprocess
import time
from typing import TypedDict, cast

from fixtures import make_minimal_elf64
from frico_target.standalone_session import (
    STANDALONE_HELPER_REL,
    load_trusted_standalone_helper,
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

DRM_NODES = {"/dev/dri/card0": (226, 0), "/dev/dri/renderD128": (226, 128)}
CHAR_NODES = {
    **DRM_NODES,
    "/dev/ttyHS1": (240, 1),
    "/dev/spidev0.0": (153, 0),
    "/dev/video0": (81, 0),
    "/dev/video1": (81, 1),
    "/dev/video2": (81, 2),
    "/dev/video3": (81, 3),
    "/dev/media0": (241, 0),
    "/dev/fastrpc-sdsp": (10, 122),
}


class _Check(TypedDict):
    check: str
    ok: bool
    detail: str


class ExecSpec(TypedDict):
    wrapper: str
    argv: list[str]
    env: dict[str, str]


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
    _fixture_exec: ExecSpec | None


class FirmwareReport(TypedDict):
    errors: list[str]
    layout: str | None
    probes: dict[str, tuple[str, str | None, str | None]]


def arm_runner() -> list[str]:
    if platform.machine() in {"aarch64", "arm64"}:
        return []
    return ["/usr/bin/qemu-aarch64", "-cpu", "cortex-a76"]


class StandaloneFixture:
    """Run the real Rust checks through the private libtest executable."""

    @staticmethod
    def _request(
        root: Path,
        action: dict[str, object],
        *,
        env: dict[str, str] | None = None,
        euid: int | None = None,
        machine: str = "aarch64",
        self_pid: int | None = None,
        now: float | None = None,
    ) -> object:
        path = os.environ.get("STANDALONE_SESSION_TEST_BIN")
        if not path:
            raise RuntimeError(
                "Set STANDALONE_SESSION_TEST_BIN to the private Rust libtest executable."
            )
        binary = Path(path)
        with binary.open("rb") as stream:
            is_arm = stream.read(20)[18:20] == b"\xb7\x00"
        args = [
            *(arm_runner() if is_arm else []),
            str(binary),
            "--exact",
            "session::tests::python_fixture::run_python_fixture",
            "--ignored",
            "--nocapture",
        ]
        request = {
            "root": str(root.resolve(strict=True)),
            "action": action,
            "env": {} if env is None else env,
            "uid": os.geteuid() if euid is None else euid,
            "machine": machine,
            "pid": os.getpid() if self_pid is None else self_pid,
            "now": time.time() if now is None else now,
        }
        proc = subprocess.run(
            args,
            env={"PATH": "/usr/bin", "STANDALONE_FIXTURE_REQUEST": "1"},
            input=json.dumps(request),
            text=True,
            capture_output=True,
            check=True,
            timeout=20,
        )
        for line in proc.stdout.splitlines():
            if line.startswith("STANDALONE_FIXTURE_JSON="):
                return json.loads(line.split("=", 1)[1])
        raise AssertionError(
            f"Rust test executable did not return a fixture result: {proc.stdout}"
        )

    def run_preflight(
        self,
        *,
        root: Path,
        env: dict[str, str] | None = None,
        euid: int | None = None,
        machine: str | None = None,
        self_pid: int | None = None,
        now: float | None = None,
        forwarded: list[str] | None = None,
        blocked_services: bool = False,
        char_nodes: dict[str, tuple[int, int]] | None = None,
    ) -> PreflightReport:
        return cast(
            "PreflightReport",
            self._request(
                root,
                {
                    "kind": "inspect",
                    "char_nodes": CHAR_NODES if char_nodes is None else char_nodes,
                    "forwarded": forwarded or [],
                    "blocked_services": blocked_services,
                },
                env=env,
                euid=euid,
                machine=machine or "aarch64",
                self_pid=self_pid,
                now=now,
            ),
        )

    def firmware(self, root: Path) -> FirmwareReport:
        return cast("FirmwareReport", self._request(root, {"kind": "firmware"}))

    def services(
        self,
        root: Path,
        fan: dict[str, str] | None,
        battery: dict[str, str] | None,
        *,
        failed: str | None = None,
    ) -> dict[str, dict[str, int | str]]:
        return cast(
            "dict[str, dict[str, int | str]]",
            self._request(
                root,
                {"kind": "services", "fan": fan, "battery": battery, "failed": failed},
            ),
        )


def _failed_checks(rep: PreflightReport) -> set[str]:
    return {c["check"] for c in rep["checks"] if not c["ok"]}


def _write_fan_state(sandbox: Path, state: Mapping[str, object]) -> Path:
    p = sandbox / "run/pico4-fan/state.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state) + "\n", encoding="utf-8")
    return p


def _build_drm_fixture(root: Path) -> None:
    def link(name: Path, target: Path) -> None:
        name.parent.mkdir(parents=True, exist_ok=True)
        name.symlink_to(os.path.relpath(target, name.parent))

    soc = root / "sys/devices/platform/soc@0"
    mdss = soc / "ae00000.display-subsystem"
    dpu = mdss / "ae01000.display-controller"
    dsi0 = mdss / "ae94000.dsi"
    dsi1 = mdss / "ae96000.dsi"
    gpu = soc / "3d00000.gpu"
    panel = dsi0 / "ae94000.dsi.0"
    for device, bus, driver in (
        (mdss, "platform", "msm-mdss"),
        (dpu, "platform", "msm_dpu"),
        (dsi0, "platform", "msm_dsi"),
        (dsi1, "platform", "msm_dsi"),
        (gpu, "platform", "adreno"),
        (panel, "mipi-dsi", "panel-pico4-ls026b3sa"),
        (dsi1 / "ae96000.dsi.0", "mipi-dsi", None),
    ):
        device.mkdir(parents=True, exist_ok=True)
        bus_dir = root / "sys/bus" / bus
        link(bus_dir / "devices" / device.name, device)
        if driver is not None:
            driver_dir = bus_dir / "drivers" / driver
            driver_dir.mkdir(parents=True, exist_ok=True)
            link(device / "driver", driver_dir)
    of_soc = root / "sys/firmware/devicetree/base/soc@0"
    of_mdss = of_soc / "display@ae00000"
    of_dsi = of_mdss / "dsi@ae94000"
    for device, node, compatible in (
        (dpu, of_mdss / "dpu@ae01000", b"qcom,sm8250-dpu\0"),
        (gpu, of_soc / "gpu@3d00000", b"qcom,adreno-650.2\0"),
        (panel, of_dsi / "panel@0", b"pico,phoenix-ls026b3sa\0"),
    ):
        node.mkdir(parents=True, exist_ok=True)
        (node / "compatible").write_bytes(compatible)
        link(device / "of_node", node)
    link(dsi0 / "of_node", of_dsi)

    drm_class = root / "sys/class/drm"
    for path, (major, minor) in DRM_NODES.items():
        name = Path(path).name
        number = f"{major}:{minor}"
        entry = dpu / "drm" / name
        entry.mkdir(parents=True)
        (entry / "dev").write_text(number + "\n", encoding="ascii")
        link(entry / "device", dpu)
        link(drm_class / name, entry)
        link(root / "sys/dev/char" / number, entry)
    card = dpu / "drm/card0"
    connector = card / "card0-DSI-1"
    connector.mkdir()
    (connector / "status").write_text("connected\n", encoding="ascii")
    (connector / "modes").write_text("4320x2160\n4320x2160\n", encoding="ascii")
    link(connector / "device", card)
    link(drm_class / connector.name, connector)


def _build_device_fixtures(root: Path) -> None:
    def link(name: Path, target: Path) -> None:
        name.parent.mkdir(parents=True, exist_ok=True)
        name.symlink_to(os.path.relpath(target, name.parent))

    def bind_bus(device: Path, bus: str, driver_name: str) -> None:
        device.mkdir(parents=True, exist_ok=True)
        bus_dir = root / "sys/bus" / bus
        driver_dir = bus_dir / "drivers" / driver_name
        driver_dir.mkdir(parents=True, exist_ok=True)
        link(bus_dir / "devices" / device.name, device)
        link(device / "subsystem", bus_dir)
        link(device / "driver", driver_dir)

    dt_base = root / "sys/firmware/devicetree/base"
    aliases = dt_base / "aliases"
    aliases.mkdir(parents=True, exist_ok=True)
    soc = root / "sys/devices/platform/soc@0"
    of_soc = dt_base / "soc@0"

    # GD32 UART1 (serial1 -> 984000.serial, Linux 7.2 serial-base hierarchy, 240:1)
    uart_of = of_soc / "geniqup@9c0000/serial@984000"
    uart_of.mkdir(parents=True, exist_ok=True)
    (uart_of / "compatible").write_bytes(b"qcom,geni-uart\0")
    (aliases / "serial1").write_bytes(b"/soc@0/geniqup@9c0000/serial@984000\0")
    uart_dev = soc / "9c0000.geniqup/984000.serial"
    bind_bus(uart_dev, "platform", "qcom_geni_serial")
    link(uart_dev / "of_node", uart_of)
    serial_base = root / "sys/bus/serial-base"
    serial_base.mkdir(parents=True, exist_ok=True)
    uart_port = uart_dev / "984000.serial:0/984000.serial:0.0"
    uart_port.mkdir(parents=True, exist_ok=True)
    link(uart_port / "subsystem", serial_base)
    tty_dir = uart_port / "tty/ttyHS1"
    tty_dir.mkdir(parents=True, exist_ok=True)
    (tty_dir / "dev").write_text("240:1\n", encoding="ascii")
    link(tty_dir / "device", uart_port)
    link(root / "sys/class/tty/ttyHS1", tty_dir)
    link(root / "sys/dev/char/240:1", tty_dir)

    # nRF52832 station SPI (spi0 & spi19 coexisting aliases -> 894000.spi -> spi0.0 -> spidev0.0, 153:0)
    spi_of = of_soc / "geniqup@8c0000/spi@894000"
    station_of = spi_of / "station@0"
    station_of.mkdir(parents=True, exist_ok=True)
    (spi_of / "compatible").write_bytes(b"qcom,geni-spi\0")
    (spi_of / "status").write_bytes(b"okay\0")
    (station_of / "compatible").write_bytes(b"linux,spidev\0")
    (station_of / "reg").write_bytes((0).to_bytes(4, "big"))
    (aliases / "spi0").write_bytes(b"/soc@0/geniqup@8c0000/spi@894000\0")
    (aliases / "spi19").write_bytes(b"/soc@0/geniqup@8c0000/spi@894000\0")
    spi_ctrl = soc / "8c0000.geniqup/894000.spi"
    bind_bus(spi_ctrl, "platform", "geni_spi")
    link(spi_ctrl / "of_node", spi_of)
    spi_dev = spi_ctrl / "spi_master/spi0/spi0.0"
    bind_bus(spi_dev, "spi", "spidev")
    link(spi_dev / "of_node", station_of)
    spidev_dir = spi_dev / "spidev/spidev0.0"
    spidev_dir.mkdir(parents=True, exist_ok=True)
    (spidev_dir / "dev").write_text("153:0\n", encoding="ascii")
    link(spidev_dir / "device", spi_dev)
    link(root / "sys/class/spidev/spidev0.0", spidev_dir)
    link(root / "sys/dev/char/153:0", spidev_dir)

    # CAMSS + 4x video nodes + media0 graph node + 4x bound OV7251 sensors with v4l-subdev0..3
    camss_of = of_soc / "camss@ac6a000"
    camss_of.mkdir(parents=True, exist_ok=True)
    (camss_of / "compatible").write_bytes(b"qcom,sm8250-camss\0")
    (camss_of / "status").write_bytes(b"okay\0")
    camss_dev = soc / "ac6a000.camss"
    bind_bus(camss_dev, "platform", "qcom-camss")
    link(camss_dev / "of_node", camss_of)
    for idx in range(4):
        vname = f"video{idx}"
        vdir = camss_dev / "video4linux" / vname
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "dev").write_text(f"81:{idx}\n", encoding="ascii")
        link(vdir / "device", camss_dev)
        link(root / "sys/class/video4linux" / vname, vdir)
        link(root / f"sys/dev/char/81:{idx}", vdir)

    media_dir = camss_dev / "media0"
    media_dir.mkdir(parents=True, exist_ok=True)
    (media_dir / "dev").write_text("241:0\n", encoding="ascii")
    link(root / "sys/bus/media/devices/media0", media_dir)
    link(root / "sys/dev/char/241:0", media_dir)

    for slot in range(4):
        cam_of = dt_base / f"camera-{slot}"
        cam_of.mkdir(parents=True, exist_ok=True)
        (cam_of / "compatible").write_bytes(b"pico,phoenix-ov7251\0")
        (cam_of / "pico,camera-slot").write_bytes(slot.to_bytes(4, "big"))
        cam_dev = root / f"sys/devices/platform/camera-{slot}"
        bind_bus(cam_dev, "platform", "pico4-ov7251")
        link(cam_dev / "of_node", cam_of)
        subdev = f"v4l-subdev{slot}"
        sdir = cam_dev / "video4linux" / subdev
        sdir.mkdir(parents=True, exist_ok=True)
        minor = 10 + slot
        (sdir / "dev").write_text(f"81:{minor}\n", encoding="ascii")
        link(sdir / "device", cam_dev)
        link(root / "sys/class/video4linux" / subdev, sdir)
        link(root / f"sys/dev/char/81:{minor}", sdir)

    # SLPI remoteproc (5c00000.remoteproc -> remoteproc0) + FastRPC SDSP rpmsg + virtual misc fastrpc-sdsp (10:122)
    slpi_of = of_soc / "remoteproc@5c00000"
    fastrpc_of = slpi_of / "glink-edge/fastrpc"
    fastrpc_of.mkdir(parents=True, exist_ok=True)
    (slpi_of / "compatible").write_bytes(b"qcom,sm8250-slpi-pas\0")
    (slpi_of / "status").write_bytes(b"okay\0")
    (fastrpc_of / "compatible").write_bytes(b"qcom,fastrpc\0")
    (fastrpc_of / "label").write_bytes(b"sdsp\0")
    (fastrpc_of / "qcom,non-secure-domain").write_bytes(b"")
    slpi_dev = soc / "5c00000.remoteproc"
    bind_bus(slpi_dev, "platform", "qcom_q6v5_pas")
    link(slpi_dev / "of_node", slpi_of)
    slpi_rp = slpi_dev / "remoteproc/remoteproc0"
    slpi_rp.mkdir(parents=True, exist_ok=True)
    (slpi_rp / "name").write_text("slpi\n", encoding="utf-8")
    (slpi_rp / "state").write_text("running\n", encoding="utf-8")
    (slpi_rp / "recovery").write_text("enabled\n", encoding="utf-8")
    link(slpi_rp / "device", slpi_dev)
    link(root / "sys/class/remoteproc/remoteproc0", slpi_rp)
    slpi_rpmsg = (
        slpi_rp
        / "5c00000.remoteproc:glink-edge"
        / "5c00000.remoteproc:glink-edge.fastrpcglink-apps-dsp.-1.-1"
    )
    bind_bus(slpi_rpmsg, "rpmsg", "qcom,fastrpc")
    link(slpi_rpmsg / "of_node", fastrpc_of)
    fastrpc_misc = root / "sys/devices/virtual/misc/fastrpc-sdsp"
    fastrpc_misc.mkdir(parents=True, exist_ok=True)
    (fastrpc_misc / "dev").write_text("10:122\n", encoding="ascii")
    link(root / "sys/class/misc/fastrpc-sdsp", fastrpc_misc)
    link(root / "sys/dev/char/10:122", fastrpc_misc)


def _build_complete_pico4_sandbox(
    sandbox: Path, *, now: float | None = None, installed_elf: bytes | None = None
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
    helper_dst.write_bytes(
        load_trusted_standalone_helper() if installed_elf is None else installed_elf
    )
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

    # 4. Correlated DRM, UART1, SPI, CAMSS/OV7251, and SLPI/FastRPC sysfs + DT trees
    _build_drm_fixture(sandbox)
    _build_device_fixtures(sandbox)

    # 5. Synthetic device placeholders (kernel char metadata injected via libtest or guest CPIO)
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
        "dev/fastrpc-sdsp",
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
