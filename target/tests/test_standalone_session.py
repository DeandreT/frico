# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Unit, regression, preflight, opt-in staging, and local-stub lifecycle tests for standalone Monado."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from frico_target.catalog import CURATED_BY_NAME, PROFILES, PackageSelection, resolve_package_selection
from frico_target.safety import check_path_safety, scan_file_content_safety
from frico_target.stager import StageError, stage_pico4_target
from frico_target.standalone_session import (
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    render_standalone_helper,
    render_standalone_user_unit,
    validate_standalone_helper_content,
    validate_standalone_unit_content,
)
from frico_target.verifier import verify_staged_target
from fixtures import build_arch_pkg, make_minimal_elf64, valid_steamvr_contract_blobs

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


def _load_helper_module(helper_path: Path):
    loader = importlib.machinery.SourceFileLoader("_frico_standalone_helper_under_test", str(helper_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _failed_checks(rep: dict) -> set[str]:
    return {c["check"] for c in rep["checks"] if not c["ok"]}


def _write_fan_state(sandbox: Path, state: dict) -> Path:
    p = sandbox / "run/pico4-fan/state.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state) + "\n", encoding="utf-8")
    return p


def _build_complete_pico4_sandbox(sandbox: Path, *, now: float | None = None) -> tuple[Path, dict[str, str]]:
    """Create a realistic, controlled read-only PICO 4 fixture root (no host files touched)."""
    eval_now = time.time() if now is None else float(now)

    # 1. Device tree & proc
    dt = sandbox / "proc/device-tree"
    dt.mkdir(parents=True)
    (dt / "compatible").write_bytes(b"pico,phoenix\x00qcom,sm8250\x00")
    (dt / "model").write_text("PICO 4\n", encoding="utf-8")
    (sandbox / "proc/cpuinfo").write_text("Processor : ARMv8\nFeatures : fp asimd\n", encoding="utf-8")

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
        ("usr/bin/pico4-fan", b"#!/usr/bin/python3\n# synthetic pico4-fan stub\n", 0o755),
        ("usr/libexec/pico4/battery-guard", b"#!/usr/bin/python3\n# synthetic battery-guard stub\n", 0o755),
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
    (p_fan / "cmdline").write_bytes(b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00")
    (p_fan / "cgroup").write_text("0::/system.slice/pico4-fan.service\n", encoding="ascii")
    (p_fan / "status").write_text("Name:\tpico4-fan\nState:\tS (sleeping)\n", encoding="ascii")

    p_bg = sandbox / "proc/202"
    p_bg.mkdir(parents=True)
    (p_bg / "cmdline").write_bytes(b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00")
    (p_bg / "cgroup").write_text("0::/system.slice/pico4-battery-guard.service\n", encoding="ascii")
    (p_bg / "status").write_text("Name:\tbattery-guard\nState:\tS (sleeping)\n", encoding="ascii")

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


class TestStandaloneOpenMonadoSession(unittest.TestCase):
    def test_unit_and_helper_pass_static_safety_and_syntax_validation(self) -> None:
        unit_text = render_standalone_user_unit()
        helper_text = render_standalone_helper()

        self.assertEqual(validate_standalone_unit_content(unit_text), [])
        self.assertEqual(validate_standalone_helper_content(helper_text), [])
        self.assertIn("ConditionPathExists=/usr/bin/pico4-fan", unit_text)
        self.assertIn("ConditionPathExists=/usr/libexec/pico4/battery-guard", unit_text)

        # Distributed helper must NOT advertise or accept --sandbox-root, .sandbox-arch, or unit mutation
        self.assertNotIn("--sandbox-root", helper_text)
        self.assertNotIn(".sandbox-arch", helper_text)
        self.assertTrue(validate_standalone_helper_content(helper_text + '\nflag = "--sandbox-root"\n'))
        self.assertTrue(validate_standalone_helper_content(helper_text + '\ncmd = "systemctl enable foo"\n'))

        # Safety policy blocks both by default and allows only under explicit opt-in
        self.assertTrue(check_path_safety(STANDALONE_UNIT_REL, allow_opt_in_standalone_session=False))
        self.assertTrue(check_path_safety(STANDALONE_HELPER_REL, allow_opt_in_standalone_session=False))
        self.assertEqual(check_path_safety(STANDALONE_UNIT_REL, allow_opt_in_standalone_session=True), [])
        self.assertEqual(check_path_safety(STANDALONE_HELPER_REL, allow_opt_in_standalone_session=True), [])
        self.assertTrue(
            check_path_safety("usr/lib/systemd/user/other-evil.service", allow_opt_in_standalone_session=True)
        )

        # Negative unit content checks
        self.assertTrue(validate_standalone_unit_content(unit_text + "\n[Install]\nWantedBy=default.target\n"))
        self.assertTrue(validate_standalone_unit_content(unit_text.replace("NoNewPrivileges=yes", "NoNewPrivileges=no")))
        self.assertTrue(validate_standalone_unit_content(unit_text.replace("Restart=no", "Restart=always")))
        self.assertTrue(
            scan_file_content_safety(
                STANDALONE_UNIT_REL,
                (unit_text + "\n[Install]\nWantedBy=default.target\n").encode("utf-8"),
                allow_opt_in_standalone_session=True,
            )
        )

    def test_preflight_positive_baseline_and_honesty_contract(self) -> None:
        """Realistic controlled PICO 4 fixture passes preflight while disclaiming runtime & physical safety proof."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-pos-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertTrue(rep["ready"], rep["checks"])
            self.assertFalse(rep["proves_runtime_rendering_or_tracking"])
            self.assertFalse(rep["proves_physical_thermal_or_battery_safety"])
            self.assertIn("simulated_prober", rep["upstream_simulated_fallback_note"])
            self.assertEqual(rep["exec_wrapper"], "/usr/libexec/pico4/monado-service")
            self.assertEqual(rep["launch_env"]["VK_DRIVER_FILES"], "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json")
            self.assertEqual(rep["launch_env"]["PICO4_SLAM"], "1")
            self.assertEqual(rep["launch_env"]["PICO4_SLAM_BACKEND"], "basalt")
            self.assertEqual(rep["launch_env"]["SIMULATED_ENABLE"], "false")
            self.assertEqual(rep["launch_env"]["QWERTY_ENABLE"], "false")
            self.assertEqual(rep["launch_env"]["XRT_NO_STDIN"], "1")
            self.assertEqual(rep["launch_env"]["XDG_RUNTIME_DIR"], "/run/user/1000")
            self.assertNotIn("HOME", rep["launch_env"])

            # Explicit matching pinned VK_DRIVER_FILES is accepted
            env_pin = dict(base_env, VK_DRIVER_FILES="/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json")
            self.assertTrue(mod.run_preflight(root=sandbox, env=env_pin, machine="aarch64", now=fixed_now)["ready"])

            # Relative in-root OpenXR active_runtime.json symlink is also accepted
            active_link = sandbox / "etc/openxr/1/active_runtime.json"
            active_link.unlink()
            active_link.symlink_to("../../../usr/share/openxr/1/openxr_monado.json")
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])

    def test_regression_cooling_fan_state_pid_dryrun_rpm_and_ttyhs1_never_opened(self) -> None:
        """Verify all cooling fan preflight checks fail closed and /dev/ttyHS1 is never opened."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-fan-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            # 1. Explicitly prove os.open() is NEVER called on /dev/ttyHS1 during preflight
            opened_paths: list[str] = []
            real_open = os.open

            def _tracking_open(path, flags, *args, **kwargs):
                opened_paths.append(os.fspath(path))
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(mod.os, "open", side_effect=_tracking_open):
                rep_ok = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertTrue(rep_ok["ready"], rep_ok["checks"])
            self.assertFalse(
                any("ttyHS1" in p for p in opened_paths),
                f"Preflight must never call open() on ttyHS1; opened: {opened_paths}",
            )

            base_state = json.loads((sandbox / "run/pico4-fan/state.json").read_text(encoding="utf-8"))

            # 2. Stale (>5s past or >5s future), missing, corrupt, or symlinked state.json must fail
            for bad_time in (fixed_now - 5.1, fixed_now + 5.1, "1700000100", None, True):
                st = dict(base_state, time=bad_time)
                _write_fan_state(sandbox, st)
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected failure for time={bad_time!r}")
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Fresh within +/-5s boundary passes
            _write_fan_state(sandbox, dict(base_state, time=fixed_now - 4.9))
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])

            # 3. False/mismatched PID in state.json fails
            _write_fan_state(sandbox, dict(base_state, pid=999))
            rep_bad_pid = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertFalse(rep_bad_pid["ready"])
            self.assertIn("cooling_fan_protection", _failed_checks(rep_bad_pid))

            # 4. Explicit error:null, sleep:false, duty int 0..100, rpm > 0 at duty>=30, valid daemon fields
            bad_state_mutations = [
                {"error": "MCU timeout"},
                {"sleep": True},
                {"duty": True},
                {"duty": 30.0},
                {"duty": -1},
                {"duty": 101},
                {"duty": None},
                {"duty": 30, "rpm": 0},
                {"duty": 30, "rpm": None},
                {"duty": 50, "rpm": -5},
                {"reason": "failsafe"},
                {"reason": "sleep"},
                {"boost": "false"},
                {"target": 150},
            ]
            for mut in bad_state_mutations:
                st = dict(base_state)
                st.update(mut)
                _write_fan_state(sandbox, st)
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected failure for state mutation {mut}")
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Missing required keys (error, sleep, rpm) must fail
            for drop_key in ("error", "sleep", "rpm"):
                st = dict(base_state)
                del st[drop_key]
                _write_fan_state(sandbox, st)
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected failure when {drop_key!r} is omitted")
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Duty < 30 with rpm=0 is allowed (below upstream STALL_DUTY=30%)
            _write_fan_state(sandbox, dict(base_state, duty=20, target=20, rpm=0))
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])
            _write_fan_state(sandbox, base_state)

            # Symlinked state.json refused
            state_p = sandbox / "run/pico4-fan/state.json"
            alt_state = sandbox / "run/pico4-fan/alt.json"
            alt_state.write_text(state_p.read_text(encoding="utf-8"), encoding="utf-8")
            state_p.unlink()
            state_p.symlink_to("/run/pico4-fan/alt.json")
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            state_p.unlink()
            _write_fan_state(sandbox, base_state)

            # 5. pico4-fan --dry-run, --no-state, wrong subcommand, redirected --device/--thermal, user.slice, zombie
            cmd_p = sandbox / "proc/201/cmdline"
            for bad_argv in (
                b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00--dry-run\x00",
                b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00--no-state\x00",
                b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00status\x00",
                b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00--device\x00/dev/null\x00run\x00",
                b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00--thermal=/tmp/fake\x00run\x00",
            ):
                cmd_p.write_bytes(bad_argv)
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected failure for pico4-fan argv {bad_argv!r}")
                self.assertIn("cooling_fan_protection", _failed_checks(rep))
            cmd_p.write_bytes(b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00")

            # Process in user.slice (not system.slice/pico4-fan.service) refused
            cg_p = sandbox / "proc/201/cgroup"
            cg_p.write_text("0::/user.slice/user-1000.slice/session-1.scope\n", encoding="ascii")
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            cg_p.write_text("0::/system.slice/pico4-fan.service\n", encoding="ascii")

            # Zombie process refused
            st_p = sandbox / "proc/201/status"
            st_p.write_text("Name:\tpico4-fan\nState:\tZ (zombie)\n", encoding="ascii")
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            st_p.write_text("Name:\tpico4-fan\nState:\tS (sleeping)\n", encoding="ascii")

            # 6. Missing /sys/class/tty/ttyHS1 or /dev/ttyHS1 fails
            (sandbox / "sys/class/tty/ttyHS1").rmdir()
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (sandbox / "sys/class/tty/ttyHS1").mkdir()

            (sandbox / "dev/ttyHS1").unlink()
            failed_tty = _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now))
            self.assertIn("cooling_fan_protection", failed_tty)
            self.assertIn("basalt_6dof_hardware", failed_tty)

    def test_regression_thermal_zones_all_14_valid_and_below_overheat(self) -> None:
        """Require all 14 mainline CPU/GPU TSENS zones in 1..110000 mdegC below 95100 mdegC."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-tz-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            tz0_type = sandbox / "sys/class/thermal/thermal_zone0/type"
            tz0_temp = sandbox / "sys/class/thermal/thermal_zone0/temp"

            # Missing 1 of 14 zones (duplicate zone name must not mask missing zone)
            tz0_type.write_text("cpu1-thermal\n", encoding="ascii")
            self.assertIn(
                "thermal_zones",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            tz0_type.write_text("cpu0-thermal\n", encoding="ascii")

            # Out-of-range (0, 110001, non-int) and overheat (>=95100) fail
            for bad_temp in ("0\n", "-1000\n", "110001\n", "95100\n", "96000\n", "bad\n", "\n"):
                tz0_temp.write_text(bad_temp, encoding="ascii")
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected thermal_zones failure for temp={bad_temp!r}")
                self.assertIn("thermal_zones", _failed_checks(rep))

            # Just below overheat (95099 mdegC) passes
            tz0_temp.write_text("95099\n", encoding="ascii")
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])

    def test_regression_battery_telemetry_and_guard_conditions(self) -> None:
        """Missing capacity/temp, >59 C even while charging, <1% charge, screen-off <=4%, and --dry-run fail."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-batt-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            batt = sandbox / "sys/class/power_supply/battery"
            bl_power = sandbox / "sys/class/backlight/pico4-panel/bl_power"
            bg_cmd = sandbox / "proc/202/cmdline"
            bg_cg = sandbox / "proc/202/cgroup"

            # 1. battery-guard --dry-run, unexpected args, or user.slice fails
            for bad_bg in (
                b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00--dry-run\x00",
                b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00--unknown\x00",
            ):
                bg_cmd.write_bytes(bad_bg)
                self.assertIn(
                    "battery_protection",
                    _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
                )
            bg_cmd.write_bytes(b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00")

            bg_cg.write_text("0::/user.slice/user-1000.slice/session-1.scope\n", encoding="ascii")
            self.assertIn(
                "battery_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            bg_cg.write_text("0::/system.slice/pico4-battery-guard.service\n", encoding="ascii")

            # 2. Missing capacity blocks even with live battery-guard
            (batt / "capacity").unlink()
            self.assertIn(
                "battery_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (batt / "capacity").write_text("74\n", encoding="ascii")

            # 3. Missing temp blocks even with live battery-guard
            (batt / "temp").unlink()
            self.assertIn(
                "battery_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (batt / "temp").write_text("315\n", encoding="ascii")

            # 4. Invalid/missing status blocks
            (batt / "status").write_text("Unknown\n", encoding="ascii")
            self.assertIn(
                "battery_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (batt / "status").write_text("Discharging\n", encoding="ascii")

            # 5. Empty (<1%) fails both while Discharging AND while Charging
            for st_val in ("Discharging", "Charging"):
                (batt / "capacity").write_text("0\n", encoding="ascii")
                (batt / "status").write_text(f"{st_val}\n", encoding="ascii")
                self.assertIn(
                    "battery_protection",
                    _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
                )
            (batt / "capacity").write_text("74\n", encoding="ascii")

            # 6. >59.0 C (591) fails both while Discharging AND while Charging (upstream dry-run failure!)
            for st_val in ("Discharging", "Charging"):
                (batt / "status").write_text(f"{st_val}\n", encoding="ascii")
                (batt / "temp").write_text("591\n", encoding="ascii")
                rep_hot = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep_hot["ready"], f"Expected >59C failure while {st_val}")
                self.assertIn("battery_protection", _failed_checks(rep_hot))

            # Both heat notice endpoints are allowed; only readings above 59.0 C block.
            for raw, display in (("580\n", "58.0"), ("590\n", "59.0")):
                with self.subTest(temp=raw):
                    (batt / "temp").write_text(raw, encoding="ascii")
                    rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                    self.assertTrue(rep["ready"], rep["checks"])
                    self.assertTrue(any(f"Battery temp {display} C reached" in w for w in rep["warnings"]))

            # Reject implausibly low and malformed readings, including a valid-looking prefix.
            for raw in ("-502\n", "3_15\n", "+315\n", "３１５\n", "315\n" + " " * 60 + "junk"):
                with self.subTest(temp=raw):
                    (batt / "temp").write_text(raw, encoding="utf-8")
                    rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                    self.assertFalse(rep["ready"])
                    self.assertIn("battery_protection", _failed_checks(rep))
            (batt / "temp").write_text("-500\n", encoding="ascii")
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])
            (batt / "temp").write_text("315\n", encoding="ascii")

            (batt / "capacity").write_text("7_4\n", encoding="ascii")
            rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertIn("battery_protection", _failed_checks(rep))

            # 7. <=4% with screen off (bl_power != 0) fails when not charging, passes when Charging
            (batt / "capacity").write_text("4\n", encoding="ascii")
            (batt / "status").write_text("Discharging\n", encoding="ascii")
            bl_power.write_text("1\n", encoding="ascii")
            self.assertIn(
                "battery_protection",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (batt / "status").write_text("Charging\n", encoding="ascii")
            self.assertTrue(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)["ready"])

            (batt / "status").write_text("Discharging\n", encoding="ascii")
            bl_power.unlink()
            rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertTrue(rep["ready"], rep["checks"])
            self.assertTrue(any("treats panel as on" in warning for warning in rep["warnings"]))

    def test_generated_launcher_does_not_exec_with_implausible_battery_temp(self) -> None:
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-battery-cli-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)
            (sandbox / "sys/class/power_supply/battery/temp").write_text("-502\n", encoding="ascii")
            preflight = mod.run_preflight

            def preflight_in_fixture(*, root: Path) -> dict:
                self.assertEqual(root, Path("/"))
                return preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now, euid=1000)

            with (
                mock.patch.object(mod, "run_preflight", side_effect=preflight_in_fixture),
                mock.patch.object(mod.os, "execve") as execve,
                mock.patch.object(mod.sys, "stderr") as stderr,
            ):
                self.assertEqual(mod.main([]), 2)
                execve.assert_not_called()
                self.assertTrue(any("below the plausible minimum" in str(call) for call in stderr.write.call_args_list))

    def test_regression_systemd_observer_no_host_contact_and_fail_closed(self) -> None:
        """Never invoke host systemctl in tests or on non-PICO hosts; fail closed on bad/ambiguous unit props."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-svc-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            # 1. subprocess.run must NEVER be called on synthetic roots or non-PICO real '/'
            with mock.patch.object(mod.subprocess, "run") as spy_subproc:
                rep_sb = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertTrue(rep_sb["ready"], rep_sb["checks"])
                rep_host_x86 = mod.run_preflight(root=Path("/"), env=base_env, machine="x86_64", now=fixed_now)
                self.assertFalse(rep_host_x86["ready"])
                self.assertIn("cooling_fan_protection", _failed_checks(rep_host_x86))
                self.assertIn("battery_protection", _failed_checks(rep_host_x86))
                spy_subproc.assert_not_called()

            # 2. Parse exact systemctl show output format
            parsed = mod._parse_systemctl_show_properties(
                "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=201\nExecMainPID=201\n"
            )
            pid_ok, err_ok = mod._validate_systemd_unit_properties("pico4-fan.service", parsed)
            self.assertEqual((pid_ok, err_ok), (201, None))

            # 3. Positive unit_observer matching live MainPIDs passes
            good_units = {
                "pico4-fan.service": {
                    "LoadState": "loaded",
                    "ActiveState": "active",
                    "SubState": "running",
                    "MainPID": "201",
                    "ExecMainPID": "201",
                },
                "pico4-battery-guard.service": {
                    "LoadState": "loaded",
                    "ActiveState": "active",
                    "SubState": "running",
                    "MainPID": "202",
                    "ExecMainPID": "202",
                },
            }
            rep_obs_ok = mod.run_preflight(
                root=sandbox,
                env=base_env,
                machine="aarch64",
                now=fixed_now,
                unit_observer=lambda u: good_units.get(u),
            )
            self.assertTrue(rep_obs_ok["ready"], rep_obs_ok["checks"])

            # 4. Inactive unit, wrong MainPID, missing/unavailable, or timeout exception all fail closed
            for bad_fan_props in (
                {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "MainPID": "0"},
                {"LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead", "MainPID": "0"},
                {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "MainPID": "999"},
                None,
            ):
                rep = mod.run_preflight(
                    root=sandbox,
                    env=base_env,
                    machine="aarch64",
                    now=fixed_now,
                    unit_observer=lambda u, fp=bad_fan_props: fp if u == "pico4-fan.service" else good_units[u],
                )
                self.assertFalse(rep["ready"])
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            def _raising_observer(unit_name: str):
                raise TimeoutError("timed out")

            rep_to = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now, unit_observer=_raising_observer
            )
            self.assertFalse(rep_to["ready"])
            self.assertIn("cooling_fan_protection", _failed_checks(rep_to))
            self.assertIn("battery_protection", _failed_checks(rep_to))

    def test_regression_turnip_icd_pinned_and_arbitrary_vk_driver_files_refused(self) -> None:
        """Removing freedreno_icd + setting VK_DRIVER_FILES=lvp_icd (or bad ICD/ELF) must fail closed."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-vk-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            lvp_icd = sandbox / "usr/share/vulkan/icd.d/lvp_icd.aarch64.json"
            lvp_so = sandbox / "usr/lib/libvulkan_lvp.so"
            lvp_so.write_bytes(make_minimal_elf64(e_type=3, e_machine=183))
            lvp_icd.write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.1",
                        "ICD": {"api_version": "1.4.318", "library_arch": "64", "library_path": "/usr/lib/libvulkan_lvp.so"},
                    }
                ),
                encoding="utf-8",
            )
            turnip_icd = sandbox / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
            turnip_icd.unlink()

            env_lvp = dict(base_env, VK_DRIVER_FILES="/usr/share/vulkan/icd.d/lvp_icd.aarch64.json")
            rep_lvp = mod.run_preflight(root=sandbox, env=env_lvp, machine="aarch64", now=fixed_now)
            self.assertFalse(rep_lvp["ready"])
            failed = _failed_checks(rep_lvp)
            self.assertIn("environment_policy", failed)
            self.assertIn("runtime_files", failed)

            turnip_icd.write_bytes(_TURNIP_ICD_JSON)
            for var_name in ("VK_DRIVER_FILES", "VK_ICD_FILENAMES", "VK_ADD_DRIVER_FILES"):
                env_bad = dict(base_env, **{var_name: "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json"})
                rep = mod.run_preflight(root=sandbox, env=env_bad, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"], f"Expected failure for {var_name}")
                self.assertIn("environment_policy", _failed_checks(rep))

            turnip_icd.write_text(
                json.dumps(
                    {
                        "file_format_version": "1.0.1",
                        "ICD": {"api_version": "1.4.318", "library_arch": "64", "library_path": "/usr/lib/libvulkan_lvp.so"},
                    }
                ),
                encoding="utf-8",
            )
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            turnip_icd.write_bytes(_TURNIP_ICD_JSON)
            freedreno_so = sandbox / "usr/lib/libvulkan_freedreno.so"
            freedreno_so.write_bytes(make_minimal_elf64(e_type=3, e_machine=62))
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            freedreno_so.unlink()
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

    def test_regression_active_openxr_link_dangling_wrong_target_or_escape_refused(self) -> None:
        """Dangling /missing.json, wrong runtime, or escaping active_runtime.json symlink must fail."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-oxr-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            active_link = sandbox / "etc/openxr/1/active_runtime.json"

            active_link.unlink()
            active_link.symlink_to("/missing.json")
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            other_oxr = sandbox / "usr/share/openxr/1/other_runtime.json"
            other_oxr.write_bytes(_OPENXR_MONADO_JSON)
            active_link.unlink()
            active_link.symlink_to("/usr/share/openxr/1/other_runtime.json")
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            active_link.unlink()
            active_link.symlink_to("../../../../etc/passwd")
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            active_link.unlink()
            active_link.symlink_to("/usr/share/openxr/1/openxr_monado.json")
            (sandbox / "usr/lib/libopenxr_monado.so").write_bytes(b"NOT_AN_ELF")
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

    def test_regression_connected_dsi_requires_4320x2160_mode(self) -> None:
        """Connected card0-DSI-1 advertising only 1024x768 (or missing modes) must fail gpu_and_panel."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-dsi-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            dsi_modes = sandbox / "sys/class/drm/card0-DSI-1/modes"
            dsi_status = sandbox / "sys/class/drm/card0-DSI-1/status"

            dsi_modes.write_text("1024x768\n", encoding="utf-8")
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            dsi_modes.unlink()
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            dsi_modes.write_text("4320x2160\n", encoding="utf-8")
            dsi_status.write_text("unknown\n", encoding="utf-8")
            self.assertIn(
                "gpu_and_panel",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            dsi_status.write_text("connected\n", encoding="utf-8")
            rep_ok = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertTrue(rep_ok["ready"], rep_ok["checks"])
            gpu_chk = next(c for c in rep_ok["checks"] if c["check"] == "gpu_and_panel")
            self.assertIn("resolution only", gpu_chk["detail"])
            self.assertIn("contents/split segments/signatures not validated", gpu_chk["detail"])

    def test_adreno650_firmware_lookup_layouts_and_confinement(self) -> None:
        """Verify DT zap path, qcom/legacy SQE+GMU latching, unsplit .mdt, and symlink confinement."""
        from frico_target.catalog import (
            ADRENO_650_FIRMWARE_CONTRACT,
            FIRMWARE_PREREQUISITES,
            evaluate_adreno650_firmware_paths,
        )

        # Catalog prerequisite entry matches canonical DT zap + qcom/legacy SQE+GMU contract
        gpu_prereq = next(p for p in FIRMWARE_PREREQUISITES if p["subsystem"] == "gpu-adreno650")
        self.assertEqual(gpu_prereq["adreno_lookup_contract"], ADRENO_650_FIRMWARE_CONTRACT)
        self.assertTrue(
            any("qcom/sm8250/pico/phoenix/a650_zap.mdt" in p for p in gpu_prereq["linux_paths"])
        )

        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-fw-") as td:
            root_tmp = Path(td)
            outside_file = root_tmp / "outside-secret.bin"
            outside_file.write_bytes(b"OUTSIDE")

            def _fresh_sandbox(name: str):
                sb = root_tmp / name
                helper_path, env = _build_complete_pico4_sandbox(sb, now=fixed_now)
                fw_dir = sb / "usr/lib/firmware"
                for p in (
                    fw_dir / "qcom/sm8250/pico/phoenix/a650_zap.mdt",
                    fw_dir / "qcom/a650_sqe.fw",
                    fw_dir / "qcom/a650_gmu.bin",
                ):
                    if p.exists() or p.is_symlink():
                        p.unlink()
                return sb, _load_helper_module(helper_path), env

            def _put_file(sb: Path, rel: str, content: bytes = b"SYNTH", mode: int = 0o644) -> Path:
                p = sb / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
                os.chmod(p, mode)
                return p

            def _put_link(sb: Path, rel: str, target: str) -> Path:
                p = sb / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.symlink_to(target)
                return p

            def _assert_parity(sb: Path, mod, env, expected_ok: bool, expected_mode: str, substr: str | None = None):
                self.assertEqual(mod.ADRENO_650_FIRMWARE_CONTRACT, ADRENO_650_FIRMWARE_CONTRACT)
                rep = mod.run_preflight(root=sb, env=env, machine="aarch64", now=fixed_now)
                gpu_chk = next(c for c in rep["checks"] if c["check"] == "gpu_and_panel")
                cat_res = evaluate_adreno650_firmware_paths(
                    lambda rel: mod._probe_firmware_file_in_root(sb, rel)
                )
                h_errs, h_mode, h_sqe, h_gmu = mod._check_adreno650_firmware(sb)
                self.assertEqual(cat_res["all_present"], expected_ok, cat_res)
                self.assertEqual(cat_res["ucode_location_mode"], expected_mode, cat_res)
                self.assertFalse(cat_res["contents_validated"])
                self.assertEqual(bool(h_errs), not expected_ok, h_errs)
                self.assertEqual(len(h_errs), len(cat_res["errors"]), (h_errs, cat_res["errors"]))
                if expected_ok:
                    self.assertEqual(
                        (h_mode, h_sqe, h_gmu),
                        (
                            cat_res["ucode_location_mode"],
                            cat_res["sqe"]["matched_path"],
                            cat_res["gmu"]["matched_path"],
                        ),
                    )
                self.assertEqual(gpu_chk["ok"], expected_ok, gpu_chk)
                self.assertEqual(rep["ready"], expected_ok, rep["checks"])
                if substr:
                    self.assertIn(substr, gpu_chk["detail"])

            # 1. Preferred qcom/ layout with unsplit .mdt (no .b00..b02) passes
            sb, mod, env = _fresh_sandbox("preferred-qcom-unsplit")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP_UNSPLIT")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, True, "qcom", "ucode=qcom")

            # 2. Permitted co-located legacy flat SQE+GMU fallback + DT zap passes
            sb, mod, env = _fresh_sandbox("legacy-flat-ucode")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, True, "legacy_flat", "ucode=legacy_flat")

            # 3. Safe confined in-root symlinks (overpressure/phoenix relative + absolute in-root chain) pass
            sb, mod, env = _fresh_sandbox("confined-symlinks")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_zap.mdt", b"ZAP")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "var/lib/pico4-stock/usr/lib/firmware/a650_gmu.bin", b"GMU")
            _put_link(sb, "usr/lib/firmware/a650_zap.mdt", "/var/lib/pico4-stock/usr/lib/firmware/a650_zap.mdt")
            _put_link(sb, "usr/lib/firmware/a650_sqe.fw", "/var/lib/pico4-stock/usr/lib/firmware/a650_sqe.fw")
            _put_link(sb, "usr/lib/firmware/a650_gmu.bin", "/var/lib/pico4-stock/usr/lib/firmware/a650_gmu.bin")
            _put_link(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", "../../../../a650_zap.mdt")
            _put_link(sb, "usr/lib/firmware/qcom/a650_sqe.fw", "../a650_sqe.fw")
            _put_link(sb, "usr/lib/firmware/qcom/a650_gmu.bin", "../a650_gmu.bin")
            _assert_parity(sb, mod, env, True, "qcom", "ucode=qcom")

            # 4. Stale flat-only a650_zap.mdt (missing DT path) MUST fail
            sb, mod, env = _fresh_sandbox("stale-flat-zap")
            _put_file(sb, "usr/lib/firmware/a650_zap.mdt", b"ZAP_FLAT")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "bypasses flat fallback")

            # 5. Missing SQE or missing GMU fails
            sb, mod, env = _fresh_sandbox("missing-sqe")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "incomplete", "a650_sqe.fw")

            sb, mod, env = _fresh_sandbox("missing-gmu")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _assert_parity(sb, mod, env, False, "incomplete", "a650_gmu.bin")

            # 6. Mismatched qcom SQE + flat GMU fails (kernel latches fwloc=qcom)
            sb, mod, env = _fresh_sandbox("mixed-qcom-sqe-flat-gmu")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "mismatched", "fwloc=qcom")

            # 7. Reverse mismatched flat SQE + qcom GMU fails (kernel latches fwloc=legacy)
            sb, mod, env = _fresh_sandbox("mixed-flat-sqe-qcom-gmu")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "mismatched", "fwloc=legacy")

            # 8. Dangling symlink, escaping symlink, symlink loop, directory decoy, unreadable file all fail
            sb, mod, env = _fresh_sandbox("dangling-zap")
            _put_link(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", "../../../../missing_zap.mdt")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "dangling_symlink")

            sb, mod, env = _fresh_sandbox("escaping-zap")
            _put_link(
                sb,
                "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt",
                "../../../../../../../../outside-secret.bin",
            )
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("escaping-sqe-no-fallback")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_link(sb, "usr/lib/firmware/qcom/a650_sqe.fw", "../../../../../outside-secret.bin")
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "incomplete", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("escaping-gmu-under-legacy-flat")
            _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP")
            _put_file(sb, "usr/lib/firmware/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/a650_gmu.bin", b"GMU")
            _put_link(sb, "usr/lib/firmware/qcom/a650_gmu.bin", "../../../../../outside-secret.bin")
            _assert_parity(sb, mod, env, False, "incomplete", "escaping_symlink")

            sb, mod, env = _fresh_sandbox("loop-zap")
            _put_link(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", "a650_zap.mdt")
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "symlink_loop")

            sb, mod, env = _fresh_sandbox("dir-decoy-zap")
            (sb / "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt").mkdir(parents=True, exist_ok=True)
            _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
            _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
            _assert_parity(sb, mod, env, False, "qcom", "not_regular_file")

            if os.geteuid() != 0:
                sb, mod, env = _fresh_sandbox("unreadable-zap")
                zap_unr = _put_file(sb, "usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt", b"ZAP", 0o000)
                _put_file(sb, "usr/lib/firmware/qcom/a650_sqe.fw", b"SQE")
                _put_file(sb, "usr/lib/firmware/qcom/a650_gmu.bin", b"GMU")
                try:
                    _assert_parity(sb, mod, env, False, "qcom", "unreadable")
                finally:
                    os.chmod(zap_unr, 0o600)

    def test_sourceless_pyc_import_and_deterministic_helper_parity(self) -> None:
        """Sourceless .pyc-only frico_target import must render byte-identical helper without inspect/pprint."""
        import frico_target.standalone_session as ss_mod

        self.assertNotIn("inspect", ss_mod.__dict__)
        self.assertNotIn("pprint", ss_mod.__dict__)

        expected_helper = render_standalone_helper()
        self.assertEqual(validate_standalone_helper_content(expected_helper), [])

        src_pkg = Path(ss_mod.__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix="frico-sourceless-target-") as td:
            pyc_root = Path(td)
            pkg_dir = pyc_root / "frico_target"
            pkg_dir.mkdir(mode=0o700)
            for mod_name in ("__init__.py", "catalog.py", "standalone_session.py"):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pkg_dir / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_target/{mod_name}",
                    doraise=True,
                )
            self.assertEqual(list(pkg_dir.glob("*.py")), [])

            probe_code = (
                "import json, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_target.standalone_session as ss\n"
                "p = Path(ss.__file__)\n"
                "assert p.suffix == '.pyc', f'expected .pyc, got {p}'\n"
                "assert not p.with_suffix('.py').exists(), 'unexpected .py alongside .pyc'\n"
                "txt = ss.render_standalone_helper()\n"
                "errs = ss.validate_standalone_helper_content(txt)\n"
                "assert errs == [], f'validation errors: {errs}'\n"
                "sys.stdout.write(txt)\n"
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "LC_ALL": "C",
            }
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_code, str(pyc_root)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
            self.assertEqual(proc.stdout, expected_helper)

    def test_regression_xdg_runtime_dir_requires_exact_0700_non_symlink(self) -> None:
        """XDG_RUNTIME_DIR with chmod 0500 (or 0600/0755/symlink/wrong uid) must fail runtime_dir."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-xdg-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            xdg_dir = sandbox / "run/user/1000"
            try:
                for bad_mode in (0o500, 0o600, 0o750, 0o755, 0o777):
                    os.chmod(xdg_dir, bad_mode)
                    rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                    self.assertFalse(rep["ready"], f"Expected failure for mode {bad_mode:04o}")
                    self.assertIn("runtime_dir", _failed_checks(rep))
                os.chmod(xdg_dir, 0o700)

                rep_uid = mod.run_preflight(
                    root=sandbox, env=base_env, euid=os.geteuid() + 1, machine="aarch64", now=fixed_now
                )
                self.assertIn("runtime_dir", _failed_checks(rep_uid))

                for bad_xdg in ("", "/", "/run/pico4-monado", "/run/user/../user/1000", "relative/dir"):
                    rep = mod.run_preflight(
                        root=sandbox,
                        env=dict(base_env, XDG_RUNTIME_DIR=bad_xdg),
                        machine="aarch64",
                        now=fixed_now,
                    )
                    self.assertIn("runtime_dir", _failed_checks(rep))

                alt_dir = sandbox / "run/user/real1000"
                alt_dir.mkdir()
                os.chmod(alt_dir, 0o700)
                xdg_dir.rmdir()
                xdg_dir.symlink_to("/run/user/real1000")
                self.assertIn(
                    "runtime_dir",
                    _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
                )
            finally:
                if xdg_dir.exists() and not xdg_dir.is_symlink():
                    os.chmod(xdg_dir, 0o700)

    def test_regression_simulated_and_non_basalt_env_overrides_refused(self) -> None:
        """Caller env requesting simulated/qwerty drivers or non-basalt SLAM must fail preflight."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-env-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            for extra in (
                {"SIMULATED_ENABLE": "1"},
                {"SIMULATED_ENABLE": "true"},
                {"SIMULATED_ROTATE": "1"},
                {"QWERTY_ENABLE": "1"},
                {"QWERTY_COMBINE": "true"},
                {"PICO4_SLAM": "0"},
                {"PICO4_SLAM_BACKEND": "stock"},
                {"XR_RUNTIME_JSON": "/tmp/fake.json"},
                {"VIT_SYSTEM_LIBRARY_PATH": "/tmp/fake.so"},
                {"PICO4_SLAM_VIO_CONFIG": "/tmp/fake.json"},
            ):
                rep = mod.run_preflight(
                    root=sandbox, env=dict(base_env, **extra), machine="aarch64", now=fixed_now
                )
                self.assertFalse(rep["ready"], f"Expected failure for env override {extra}")
                self.assertIn("environment_policy", _failed_checks(rep))

    def test_preflight_negative_board_runtime_slpi_and_6dof_hardware(self) -> None:
        """Verify negative safety checks across user, arch, DT/QEMU, competing runtimes, SLPI, and 6DoF."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-neg-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            self.assertIn(
                "ordinary_user",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, euid=0, machine="aarch64", now=fixed_now)),
            )
            self.assertIn(
                "architecture",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="x86_64", now=fixed_now)),
            )

            dt_compat = sandbox / "proc/device-tree/compatible"
            for bad_dt in (
                b"valve,deckard\x00qcom,sm8650\x00",
                b"qcom,kona-mtp\x00qcom,kona\x00",
                b"linux,dummy-virt\x00",
                b"pico,phoenix\x00qcom,sm8250\x00qemu,virt\x00",
            ):
                dt_compat.write_bytes(bad_dt)
                rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
                self.assertFalse(rep["ready"])
                self.assertIn("board_identity", _failed_checks(rep))
            dt_compat.write_bytes(b"pico,phoenix\x00qcom,sm8250\x00")

            (sandbox / "proc/device-tree/model").write_text("QEMU Virtual Machine\n", encoding="utf-8")
            self.assertIn(
                "board_identity",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (sandbox / "proc/device-tree/model").write_text("PICO 4\n", encoding="utf-8")

            fake_proc = sandbox / "proc/424242"
            fake_proc.mkdir(parents=True)
            (fake_proc / "comm").write_text("vrserver\n", encoding="utf-8")
            self.assertIn(
                "exclusive_runtime",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            (fake_proc / "comm").unlink()
            fake_proc.rmdir()

            sys_sock = sandbox / "run/pico4-monado/monado_comp_ipc"
            sys_sock.parent.mkdir(parents=True)
            sys_sock.write_bytes(b"")
            self.assertIn(
                "exclusive_runtime",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            sys_sock.unlink()

            slpi_state = sandbox / "sys/class/remoteproc/remoteproc0/state"
            slpi_state.write_text("offline\n", encoding="utf-8")
            self.assertIn(
                "slpi_sensor_dsp",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            slpi_state.write_text("running\n", encoding="utf-8")

            cam2 = sandbox / "usr/share/qcom/pico4/calibration/pvr/mav0/cam2/sensor.yaml"
            cam2.unlink()
            self.assertIn(
                "basalt_6dof_hardware",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )
            cam2.write_text("sensor_type: camera\n", encoding="utf-8")

            (sandbox / "dev/video3").unlink()
            self.assertIn(
                "basalt_6dof_hardware",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

            # Missing pico4-fan or battery-guard executables on disk fails runtime_files
            (sandbox / "usr/bin/pico4-fan").unlink()
            self.assertIn(
                "runtime_files",
                _failed_checks(mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)),
            )

    def test_installed_cli_refuses_sandbox_root_and_checks_real_host_safely(self) -> None:
        """Installed helper CLI must reject --sandbox-root and stay strictly read-only on --check."""
        with tempfile.TemporaryDirectory(prefix="frico-standalone-cli-") as td:
            helper_path = Path(td) / "pico4-monado-standalone"
            helper_path.write_text(render_standalone_helper(), encoding="utf-8")
            os.chmod(helper_path, 0o755)

            proc_bad_flag = subprocess.run(
                [str(helper_path), "--sandbox-root", td],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bad_flag.returncode, 2)
            self.assertIn("unrecognized arguments: --sandbox-root", proc_bad_flag.stderr)

            proc_check = subprocess.run(
                [str(helper_path), "--check", "--format", "json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_check.returncode, 2)
            payload = json.loads(proc_check.stdout)
            self.assertFalse(payload["ready"])
            self.assertFalse(payload["proves_runtime_rendering_or_tracking"])
            self.assertFalse(payload["proves_physical_thermal_or_battery_safety"])
            self.assertEqual(payload["exec_wrapper"], "/usr/libexec/pico4/monado-service")

    def test_local_controlled_stub_exec_lifecycle_independent_of_installed_cli(self) -> None:
        """Test build_exec_spec and wrapper/signal lifecycle strictly on local test stubs (never via CLI)."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-life-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(sandbox, now=fixed_now)
            mod = _load_helper_module(helper_path)

            bad_rep = mod.run_preflight(root=sandbox, env=base_env, machine="x86_64", now=fixed_now)
            with self.assertRaises(RuntimeError):
                mod.build_exec_spec(bad_rep, ["--arg"])

            ok_rep = mod.run_preflight(root=sandbox, env=base_env, machine="aarch64", now=fixed_now)
            self.assertTrue(ok_rep["ready"], ok_rep["checks"])
            wrapper, exec_argv, exec_env = mod.build_exec_spec(ok_rep, ["--stub-arg"])
            self.assertEqual(wrapper, "/usr/libexec/pico4/monado-service")
            self.assertEqual(exec_argv, ["/usr/libexec/pico4/monado-service", "--stub-arg"])

            receipt_path = sandbox / "stub-exec-receipt.json"
            stub_monado = sandbox / "test-stub-monado"
            stub_monado.write_text(
                f"""#!{sys.executable}
import json, os, signal, sys
from pathlib import Path

Path({str(receipt_path)!r}).write_text(
    json.dumps({{"pid": os.getpid(), "argv": sys.argv, "env": dict(os.environ)}}),
    encoding="utf-8",
)
stop = False
def _handle(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _handle)
while not stop:
    signal.pause()
raise SystemExit(0)
""",
                encoding="utf-8",
            )
            os.chmod(stub_monado, 0o755)

            stub_wrapper = sandbox / "test-stub-wrapper"
            stub_wrapper.write_text(
                "#!/bin/sh\n"
                "export XRT_COMPOSITOR_FORCE_VK_DISPLAY=0 XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT=3 XRT_COMPOSITOR_COMPUTE=0\n"
                f'exec "{stub_monado}" "$@"\n',
                encoding="utf-8",
            )
            os.chmod(stub_wrapper, 0o755)

            with subprocess.Popen(
                [str(stub_wrapper), *exec_argv[1:]],
                env=exec_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not receipt_path.exists():
                    time.sleep(0.05)
                self.assertTrue(receipt_path.exists(), "Local test stub never wrote receipt")

                proc.send_signal(signal.SIGTERM)
                _, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, f"Expected clean exit 0 on SIGTERM, got {proc.returncode}")

            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["argv"][1:], ["--stub-arg"])
            got_env = receipt["env"]
            self.assertEqual(got_env["XRT_COMPOSITOR_FORCE_VK_DISPLAY"], "0")
            self.assertEqual(got_env["XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT"], "3")
            self.assertEqual(got_env["XRT_COMPOSITOR_COMPUTE"], "0")
            self.assertEqual(got_env["VK_DRIVER_FILES"], "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json")
            self.assertEqual(got_env["PICO4_SLAM"], "1")
            self.assertEqual(got_env["PICO4_SLAM_BACKEND"], "basalt")
            self.assertEqual(got_env["SIMULATED_ENABLE"], "false")
            self.assertEqual(got_env["QWERTY_ENABLE"], "false")
            self.assertEqual(got_env["XRT_NO_STDIN"], "1")
            self.assertNotIn("HOME", got_env)

    def test_opt_in_staging_requires_pico4_power_supports_xr_core_and_assembles_ext4(self) -> None:
        """Opt-in standalone session requires monado+basalt+session+power, supports xr-core, and preserves default."""
        # Profile resolution keeps PROFILES unchanged while augmenting xr-core when opt-in is selected
        self.assertEqual(CURATED_BY_NAME["pico4-power"].runtime_depends, ("python", "systemd"))
        self.assertNotIn("upower", CURATED_BY_NAME["pico4-power"].runtime_depends)
        self.assertNotIn("pico4-power", PROFILES["xr-core"])
        self.assertIn("pico4-power", PROFILES["default"])
        xr_plain = [p.pkgname for p in resolve_package_selection(profile="xr-core")]
        xr_standalone = [
            p.pkgname for p in resolve_package_selection(profile="xr-core", include_standalone_session=True)
        ]
        self.assertNotIn("pico4-power", xr_plain)
        self.assertIn("pico4-power", xr_standalone)

        with tempfile.TemporaryDirectory(prefix="frico-standalone-stage-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            blobs = valid_steamvr_contract_blobs()

            p_monado, sha_monado = build_arch_pkg(
                pkg_dir / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
                pkgname="pico4-monado",
                pkgver="25.1.0-41",
                arch="aarch64",
                licenses=["BSL-1.0"],
                entries=[
                    {"name": "etc/openxr/1/active_runtime.json", "kind": "symlink", "target": "/usr/share/openxr/1/openxr_monado.json"},
                    {"name": "usr/share/openxr/1/openxr_monado.json", "kind": "file", "data": blobs["openxr_manifest"]},
                    {"name": "usr/bin/monado-service", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755},
                    {"name": "usr/lib/libopenxr_monado.so", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755},
                    {"name": "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755},
                    {"name": "usr/share/steamvr-monado/driver.vrdrivermanifest", "kind": "file", "data": blobs["driver_manifest"]},
                    {"name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json", "kind": "symlink", "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json"},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json", "kind": "file", "data": blobs["profile"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json", "kind": "file", "data": blobs["bindings"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json", "kind": "file", "data": blobs["bindings"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json", "kind": "file", "data": blobs["hmd_profile"]},
                    {"name": "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json", "kind": "file", "data": blobs["hmd_bindings"]},
                    {"name": "usr/share/licenses/pico4-monado/BSL-1.0.txt", "kind": "file", "data": b"BSL-1.0\n"},
                ],
            )
            p_basalt, sha_basalt = build_arch_pkg(
                pkg_dir / "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
                pkgname="pico4-basalt",
                pkgver="2.0.1-3",
                arch="aarch64",
                licenses=["BSD-3-Clause"],
                entries=[
                    {"name": "usr/lib/libbasalt.so.2.0.1", "kind": "file", "data": make_minimal_elf64(), "mode": 0o755},
                    {"name": "usr/lib/libbasalt.so", "kind": "symlink", "target": "libbasalt.so.2.0.1"},
                    {"name": "usr/share/pico4-basalt/pico4-vio.json", "kind": "file", "data": b'{"value0":{}}\n'},
                    {"name": "usr/share/licenses/pico4-basalt/LICENSE", "kind": "file", "data": b"BSD-3-Clause\n"},
                ],
            )
            p_session, sha_session = build_arch_pkg(
                pkg_dir / "pico4-session-2026.12.7-1-any.pkg.tar.zst",
                pkgname="pico4-session",
                pkgver="2026.12.7-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {"name": "usr/libexec/pico4/monado-service", "kind": "file", "data": b"#!/bin/sh\nexec /usr/bin/monado-service \"$@\"\n", "mode": 0o755},
                    {"name": "usr/share/pico4/openvrpaths.vrpath", "kind": "file", "data": blobs["openvrpaths"]},
                    {"name": "usr/share/pico4/steamvr.vrsettings", "kind": "file", "data": blobs["vrsettings"]},
                    {"name": "usr/share/pico4/frame-controller-remapping.json", "kind": "file", "data": blobs["remapping"]},
                ],
            )
            p_power, sha_power = build_arch_pkg(
                pkg_dir / "pico4-power-2026.12.4-1-any.pkg.tar.zst",
                pkgname="pico4-power",
                pkgver="2026.12.4-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {"name": "usr/bin/pico4-fan", "kind": "file", "data": b"#!/usr/bin/python3\n", "mode": 0o755},
                    {"name": "usr/libexec/pico4/battery-guard", "kind": "file", "data": b"#!/usr/bin/python3\n", "mode": 0o755},
                    {"name": "usr/libexec/pico4/powerkey", "kind": "file", "data": b"#!/usr/bin/python3\n", "mode": 0o755},
                    {"name": "usr/libexec/pico4/status-led", "kind": "file", "data": b"#!/usr/bin/python3\n", "mode": 0o755},
                ],
            )
            p_power_incomplete, sha_power_inc = build_arch_pkg(
                pkg_dir / "pico4-power-incomplete-any.pkg.tar.zst",
                pkgname="pico4-power",
                pkgver="2026.12.4-1",
                arch="any",
                licenses=["Unlicense"],
                entries=[
                    {"name": "usr/libexec/pico4/status-led", "kind": "file", "data": b"#!/usr/bin/python3\n", "mode": 0o755},
                ],
            )

            sels_full = [
                PackageSelection(
                    pkgname="pico4-monado",
                    filename=p_monado.name,
                    sha256=sha_monado,
                    repo_layer="overpressure-phoenix",
                    arch="aarch64",
                    upstream_license="BSL-1.0",
                    subsystem="xr",
                    purpose="Monado",
                    allow_exact=(
                        "etc/openxr/1/active_runtime.json",
                        "usr/share/openxr/1/openxr_monado.json",
                        "usr/bin/monado-service",
                        "usr/lib/libopenxr_monado.so",
                        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                        "usr/share/steamvr-monado/driver.vrdrivermanifest",
                        "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                    ),
                    allow_prefixes=("usr/share/steamvr-monado/resources/",),
                    required_paths=("usr/bin/monado-service",),
                ),
                PackageSelection(
                    pkgname="pico4-basalt",
                    filename=p_basalt.name,
                    sha256=sha_basalt,
                    repo_layer="overpressure-phoenix",
                    arch="aarch64",
                    upstream_license="BSD-3-Clause",
                    subsystem="xr",
                    purpose="Basalt",
                    allow_exact=(
                        "usr/lib/libbasalt.so",
                        "usr/lib/libbasalt.so.2.0.1",
                        "usr/share/pico4-basalt/pico4-vio.json",
                        "usr/share/licenses/pico4-basalt/LICENSE",
                    ),
                    required_paths=("usr/lib/libbasalt.so",),
                ),
                PackageSelection(
                    pkgname="pico4-session",
                    filename=p_session.name,
                    sha256=sha_session,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="session-config",
                    purpose="Session",
                    allow_exact=(
                        "usr/libexec/pico4/monado-service",
                        "usr/share/pico4/openvrpaths.vrpath",
                        "usr/share/pico4/steamvr.vrsettings",
                        "usr/share/pico4/frame-controller-remapping.json",
                    ),
                    required_paths=("usr/libexec/pico4/monado-service",),
                ),
                PackageSelection(
                    pkgname="pico4-power",
                    filename=p_power.name,
                    sha256=sha_power,
                    repo_layer="overpressure-phoenix",
                    arch="any",
                    upstream_license="Unlicense",
                    subsystem="power",
                    purpose="Power",
                    allow_exact=(
                        "usr/bin/pico4-fan",
                        "usr/libexec/pico4/battery-guard",
                        "usr/libexec/pico4/powerkey",
                        "usr/libexec/pico4/status-led",
                    ),
                    required_paths=("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"),
                ),
            ]

            # 1. Opt-in without pico4-basalt or without pico4-power must fail closed
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-missing-basalt",
                    selections_override=[sels_full[0], sels_full[2], sels_full[3]],
                    include_standalone_session=True,
                )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-missing-power",
                    selections_override=[sels_full[0], sels_full[1], sels_full[2]],
                    include_standalone_session=True,
                )

            # Opt-in with pico4-power missing pico4-fan/battery-guard must also fail closed
            sel_power_inc = PackageSelection(
                pkgname="pico4-power",
                filename=p_power_incomplete.name,
                sha256=sha_power_inc,
                repo_layer="overpressure-phoenix",
                arch="any",
                upstream_license="Unlicense",
                subsystem="power",
                purpose="Incomplete Power",
                allow_exact=("usr/libexec/pico4/status-led",),
                required_paths=("usr/libexec/pico4/status-led",),
            )
            with self.assertRaises(StageError):
                stage_pico4_target(
                    pkg_dir,
                    root / "out-incomplete-power",
                    selections_override=[sels_full[0], sels_full[1], sels_full[2], sel_power_inc],
                    include_standalone_session=True,
                )

            # 2. Default stage omits standalone session files
            out_def = root / "stage-default"
            man_def = stage_pico4_target(pkg_dir, out_def, selections_override=sels_full)
            self.assertFalse(man_def["include_standalone_session"])
            self.assertFalse((out_def / "overlay" / STANDALONE_HELPER_REL).exists())
            self.assertFalse((out_def / "overlay" / STANDALONE_UNIT_REL).exists())

            # 3. Opt-in stage adds both MIT files + power helpers, verifies cleanly, and assembles via frico_system
            out_opt = root / "stage-optin"
            man_opt = stage_pico4_target(
                pkg_dir,
                out_opt,
                selections_override=sels_full,
                include_standalone_session=True,
            )
            self.assertTrue(man_opt["include_standalone_session"])
            self.assertTrue((out_opt / "overlay" / STANDALONE_HELPER_REL).is_file())
            self.assertTrue((out_opt / "overlay" / STANDALONE_UNIT_REL).is_file())
            self.assertTrue((out_opt / "overlay/usr/bin/pico4-fan").is_file())
            self.assertTrue((out_opt / "overlay/usr/libexec/pico4/battery-guard").is_file())
            self.assertEqual(stat.S_IMODE((out_opt / "overlay" / STANDALONE_HELPER_REL).stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((out_opt / "overlay" / STANDALONE_UNIT_REL).stat().st_mode), 0o644)

            ver = verify_staged_target(out_opt, validate_xr=True)
            self.assertTrue(ver["verified"], ver["errors"])
            self.assertTrue(ver["include_standalone_session"])
            self.assertTrue(ver["xr_contract_validation"]["passed"])

            repo_root = Path(__file__).resolve().parents[2]
            sys_src = str(repo_root / "system" / "src")
            if sys_src not in sys.path:
                sys.path.insert(0, sys_src)
            from frico_system.assembler import AssemblyConfig, DirectoryLayerSpec, assemble_ext4

            base_dir = root / "base"
            (base_dir / "etc").mkdir(parents=True)
            (base_dir / "etc/os-release").write_text("ID=steamos\n", encoding="utf-8")
            ext4_path = root / "optin.ext4"
            asm = assemble_ext4(
                AssemblyConfig(
                    name="frico-optin-standalone-handoff",
                    layout="usr-merge",
                    require_aarch64_elf=True,
                    base_dir=DirectoryLayerSpec(path=base_dir, layer_kind="base_dir"),
                    overlays=[DirectoryLayerSpec(path=out_opt / "overlay", layer_kind="overlay")],
                ),
                ext4_path,
                work_dir=root / "work",
                verify=True,
                check_all_bytes=True,
            )
            self.assertTrue(asm["verification"]["verified"])
            self.assertTrue(asm["verification"]["e2fsck_clean"])
            paths = {e["path"] for e in asm["entries"]}
            self.assertIn("/" + STANDALONE_HELPER_REL, paths)
            self.assertIn("/" + STANDALONE_UNIT_REL, paths)
            self.assertIn("/usr/bin/pico4-fan", paths)
            self.assertIn("/usr/libexec/pico4/battery-guard", paths)


if __name__ == "__main__":
    unittest.main()
