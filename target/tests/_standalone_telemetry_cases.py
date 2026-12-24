# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Standalone fan, battery, thermal, and systemd observation cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import NoReturn
import unittest
from unittest import mock

from _standalone_fixture import (
    PreflightReport,
    _build_complete_pico4_sandbox,
    _failed_checks,
    _load_helper_module,
    _write_fan_state,
)


class StandaloneTelemetryCases(unittest.TestCase):
    def test_regression_cooling_fan_state_pid_dryrun_rpm_and_ttyhs1_never_opened(
        self,
    ) -> None:
        """Verify all cooling fan preflight checks fail closed and /dev/ttyHS1 is never opened."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-fan-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
            mod = _load_helper_module(helper_path)

            # 1. Explicitly prove os.open() is NEVER called on /dev/ttyHS1 during preflight
            opened_paths: list[str] = []
            real_open = os.open

            def _tracking_open(
                path: str | os.PathLike[str],
                flags: int,
                mode: int = 0o777,
                *,
                dir_fd: int | None = None,
            ) -> int:
                opened_paths.append(os.fspath(path))
                return real_open(path, flags, mode, dir_fd=dir_fd)

            with mock.patch.object(mod.os, "open", side_effect=_tracking_open):
                rep_ok = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
            self.assertTrue(rep_ok["ready"], rep_ok["checks"])
            self.assertFalse(
                any("ttyHS1" in p for p in opened_paths),
                f"Preflight must never call open() on ttyHS1; opened: {opened_paths}",
            )

            base_state = json.loads(
                (sandbox / "run/pico4-fan/state.json").read_text(encoding="utf-8")
            )

            # 2. Stale (>5s past or >5s future), missing, corrupt, or symlinked state.json must fail
            for bad_time in (
                fixed_now - 5.1,
                fixed_now + 5.1,
                "1700000100",
                None,
                True,
            ):
                st = dict(base_state, time=bad_time)
                _write_fan_state(sandbox, st)
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep["ready"], f"Expected failure for time={bad_time!r}"
                )
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Fresh within +/-5s boundary passes
            _write_fan_state(sandbox, dict(base_state, time=fixed_now - 4.9))
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )

            # 3. False/mismatched PID in state.json fails
            _write_fan_state(sandbox, dict(base_state, pid=999))
            rep_bad_pid = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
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
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep["ready"], f"Expected failure for state mutation {mut}"
                )
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Missing required keys (error, sleep, rpm) must fail
            for drop_key in ("error", "sleep", "rpm"):
                st = dict(base_state)
                del st[drop_key]
                _write_fan_state(sandbox, st)
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep["ready"], f"Expected failure when {drop_key!r} is omitted"
                )
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            # Duty < 30 with rpm=0 is allowed (below upstream STALL_DUTY=30%)
            _write_fan_state(sandbox, dict(base_state, duty=20, target=20, rpm=0))
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )
            _write_fan_state(sandbox, base_state)

            # Symlinked state.json refused
            state_p = sandbox / "run/pico4-fan/state.json"
            alt_state = sandbox / "run/pico4-fan/alt.json"
            alt_state.write_text(state_p.read_text(encoding="utf-8"), encoding="utf-8")
            state_p.unlink()
            state_p.symlink_to("/run/pico4-fan/alt.json")
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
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
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep["ready"], f"Expected failure for pico4-fan argv {bad_argv!r}"
                )
                self.assertIn("cooling_fan_protection", _failed_checks(rep))
            cmd_p.write_bytes(b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00")

            # Process in user.slice (not system.slice/pico4-fan.service) refused
            cg_p = sandbox / "proc/201/cgroup"
            cg_p.write_text(
                "0::/user.slice/user-1000.slice/session-1.scope\n", encoding="ascii"
            )
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            cg_p.write_text("0::/system.slice/pico4-fan.service\n", encoding="ascii")

            # Zombie process refused
            st_p = sandbox / "proc/201/status"
            st_p.write_text("Name:\tpico4-fan\nState:\tZ (zombie)\n", encoding="ascii")
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            st_p.write_text(
                "Name:\tpico4-fan\nState:\tS (sleeping)\n", encoding="ascii"
            )

            # 6. Missing /sys/class/tty/ttyHS1 or /dev/ttyHS1 fails
            (sandbox / "sys/class/tty/ttyHS1").rmdir()
            self.assertIn(
                "cooling_fan_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (sandbox / "sys/class/tty/ttyHS1").mkdir()

            (sandbox / "dev/ttyHS1").unlink()
            failed_tty = _failed_checks(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
            )
            self.assertIn("cooling_fan_protection", failed_tty)
            self.assertIn("basalt_6dof_hardware", failed_tty)

    def test_regression_thermal_zones_all_14_valid_and_below_overheat(self) -> None:
        """Require all 14 mainline CPU/GPU TSENS zones in 1..110000 mdegC below 95100 mdegC."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-tz-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
            mod = _load_helper_module(helper_path)

            tz0_type = sandbox / "sys/class/thermal/thermal_zone0/type"
            tz0_temp = sandbox / "sys/class/thermal/thermal_zone0/temp"

            # Missing 1 of 14 zones (duplicate zone name must not mask missing zone)
            tz0_type.write_text("cpu1-thermal\n", encoding="ascii")
            self.assertIn(
                "thermal_zones",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            tz0_type.write_text("cpu0-thermal\n", encoding="ascii")

            # Out-of-range (0, 110001, non-int) and overheat (>=95100) fail
            for bad_temp in (
                "0\n",
                "-1000\n",
                "110001\n",
                "95100\n",
                "96000\n",
                "bad\n",
                "\n",
            ):
                tz0_temp.write_text(bad_temp, encoding="ascii")
                rep = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep["ready"],
                    f"Expected thermal_zones failure for temp={bad_temp!r}",
                )
                self.assertIn("thermal_zones", _failed_checks(rep))

            # Just below overheat (95099 mdegC) passes
            tz0_temp.write_text("95099\n", encoding="ascii")
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )

    def test_regression_battery_telemetry_and_guard_conditions(self) -> None:
        """Missing capacity/temp, >59 C even while charging, <1% charge, screen-off <=4%, and --dry-run fail."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-batt-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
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
                    _failed_checks(
                        mod.run_preflight(
                            root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                        )
                    ),
                )
            bg_cmd.write_bytes(
                b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00"
            )

            bg_cg.write_text(
                "0::/user.slice/user-1000.slice/session-1.scope\n", encoding="ascii"
            )
            self.assertIn(
                "battery_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            bg_cg.write_text(
                "0::/system.slice/pico4-battery-guard.service\n", encoding="ascii"
            )

            # 2. Missing capacity blocks even with live battery-guard
            (batt / "capacity").unlink()
            self.assertIn(
                "battery_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (batt / "capacity").write_text("74\n", encoding="ascii")

            # 3. Missing temp blocks even with live battery-guard
            (batt / "temp").unlink()
            self.assertIn(
                "battery_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (batt / "temp").write_text("315\n", encoding="ascii")

            # 4. Invalid/missing status blocks
            (batt / "status").write_text("Unknown\n", encoding="ascii")
            self.assertIn(
                "battery_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (batt / "status").write_text("Discharging\n", encoding="ascii")

            # 5. Empty (<1%) fails both while Discharging AND while Charging
            for st_val in ("Discharging", "Charging"):
                (batt / "capacity").write_text("0\n", encoding="ascii")
                (batt / "status").write_text(f"{st_val}\n", encoding="ascii")
                self.assertIn(
                    "battery_protection",
                    _failed_checks(
                        mod.run_preflight(
                            root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                        )
                    ),
                )
            (batt / "capacity").write_text("74\n", encoding="ascii")

            # 6. >59.0 C (591) fails both while Discharging AND while Charging (upstream dry-run failure!)
            for st_val in ("Discharging", "Charging"):
                (batt / "status").write_text(f"{st_val}\n", encoding="ascii")
                (batt / "temp").write_text("591\n", encoding="ascii")
                rep_hot = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertFalse(
                    rep_hot["ready"], f"Expected >59C failure while {st_val}"
                )
                self.assertIn("battery_protection", _failed_checks(rep_hot))

            # Both heat notice endpoints are allowed; only readings above 59.0 C block.
            for raw, display in (("580\n", "58.0"), ("590\n", "59.0")):
                with self.subTest(temp=raw):
                    (batt / "temp").write_text(raw, encoding="ascii")
                    rep = mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                    self.assertTrue(rep["ready"], rep["checks"])
                    self.assertTrue(
                        any(
                            f"Battery temp {display} C reached" in w
                            for w in rep["warnings"]
                        )
                    )

            # Reject implausibly low and malformed readings, including a valid-looking prefix.
            for raw in (
                "-502\n",
                "3_15\n",
                "+315\n",
                "３１５\n",
                "315\n" + " " * 60 + "junk",
            ):
                with self.subTest(temp=raw):
                    (batt / "temp").write_text(raw, encoding="utf-8")
                    rep = mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                    self.assertFalse(rep["ready"])
                    self.assertIn("battery_protection", _failed_checks(rep))
            (batt / "temp").write_text("-500\n", encoding="ascii")
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )
            (batt / "temp").write_text("315\n", encoding="ascii")

            (batt / "capacity").write_text("7_4\n", encoding="ascii")
            rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
            self.assertIn("battery_protection", _failed_checks(rep))

            # 7. <=4% with screen off (bl_power != 0) fails when not charging, passes when Charging
            (batt / "capacity").write_text("4\n", encoding="ascii")
            (batt / "status").write_text("Discharging\n", encoding="ascii")
            bl_power.write_text("1\n", encoding="ascii")
            self.assertIn(
                "battery_protection",
                _failed_checks(
                    mod.run_preflight(
                        root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                    )
                ),
            )
            (batt / "status").write_text("Charging\n", encoding="ascii")
            self.assertTrue(
                mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )["ready"]
            )

            (batt / "status").write_text("Discharging\n", encoding="ascii")
            bl_power.unlink()
            rep = mod.run_preflight(
                root=sandbox, env=base_env, machine="aarch64", now=fixed_now
            )
            self.assertTrue(rep["ready"], rep["checks"])
            self.assertTrue(
                any("treats panel as on" in warning for warning in rep["warnings"])
            )

    def test_generated_launcher_does_not_exec_with_implausible_battery_temp(
        self,
    ) -> None:
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-battery-cli-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
            mod = _load_helper_module(helper_path)
            (sandbox / "sys/class/power_supply/battery/temp").write_text(
                "-502\n", encoding="ascii"
            )
            preflight = mod.run_preflight

            def preflight_in_fixture(*, root: Path) -> PreflightReport:
                self.assertEqual(root, Path("/"))
                return preflight(
                    root=sandbox,
                    env=base_env,
                    machine="aarch64",
                    now=fixed_now,
                    euid=1000,
                )

            with (
                mock.patch.object(
                    mod, "run_preflight", side_effect=preflight_in_fixture
                ),
                mock.patch.object(mod.os, "execve") as execve,
                mock.patch.object(mod.sys, "stderr") as stderr,
            ):
                self.assertEqual(mod.main([]), 2)
                execve.assert_not_called()
                self.assertTrue(
                    any(
                        "below the plausible minimum" in str(call)
                        for call in stderr.write.call_args_list
                    )
                )

    def test_regression_systemd_observer_no_host_contact_and_fail_closed(self) -> None:
        """Never invoke host systemctl in tests or on non-PICO hosts; fail closed on bad/ambiguous unit props."""
        fixed_now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-standalone-svc-") as td:
            sandbox = Path(td)
            helper_path, base_env = _build_complete_pico4_sandbox(
                sandbox, now=fixed_now
            )
            mod = _load_helper_module(helper_path)

            # 1. subprocess.run must NEVER be called on synthetic roots or non-PICO real '/'
            with mock.patch.object(mod.subprocess, "run") as spy_subproc:
                rep_sb = mod.run_preflight(
                    root=sandbox, env=base_env, machine="aarch64", now=fixed_now
                )
                self.assertTrue(rep_sb["ready"], rep_sb["checks"])
                rep_host_x86 = mod.run_preflight(
                    root=Path("/"), env=base_env, machine="x86_64", now=fixed_now
                )
                self.assertFalse(rep_host_x86["ready"])
                self.assertIn("cooling_fan_protection", _failed_checks(rep_host_x86))
                self.assertIn("battery_protection", _failed_checks(rep_host_x86))
                spy_subproc.assert_not_called()

            # 2. Parse exact systemctl show output format
            parsed = mod._parse_systemctl_show_properties(
                "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=201\nExecMainPID=201\n"
            )
            pid_ok, err_ok = mod._validate_systemd_unit_properties(
                "pico4-fan.service", parsed
            )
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
                {
                    "LoadState": "loaded",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "MainPID": "0",
                },
                {
                    "LoadState": "not-found",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "MainPID": "0",
                },
                {
                    "LoadState": "loaded",
                    "ActiveState": "active",
                    "SubState": "running",
                    "MainPID": "999",
                },
                None,
            ):
                rep = mod.run_preflight(
                    root=sandbox,
                    env=base_env,
                    machine="aarch64",
                    now=fixed_now,
                    unit_observer=lambda u, fp=bad_fan_props: (
                        fp if u == "pico4-fan.service" else good_units[u]
                    ),
                )
                self.assertFalse(rep["ready"])
                self.assertIn("cooling_fan_protection", _failed_checks(rep))

            def _raising_observer(unit_name: str) -> NoReturn:
                raise TimeoutError("timed out")

            rep_to = mod.run_preflight(
                root=sandbox,
                env=base_env,
                machine="aarch64",
                now=fixed_now,
                unit_observer=_raising_observer,
            )
            self.assertFalse(rep_to["ready"])
            self.assertIn("cooling_fan_protection", _failed_checks(rep_to))
            self.assertIn("battery_protection", _failed_checks(rep_to))
