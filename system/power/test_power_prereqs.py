# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline unit and regression tests for PICO 4 power/cooling prerequisite assessment.

Strictly offline: zero network I/O, zero host sysfs/device/service/proc access,
and strictly synthetic non-identifying test fixtures.
"""

from __future__ import annotations

import contextlib
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

POWER_DIR = Path(__file__).resolve().parent
REPO_ROOT = POWER_DIR.parents[1]
if str(POWER_DIR) not in sys.path:
    sys.path.insert(0, str(POWER_DIR))

import check_power_prereqs as mod  # noqa: E402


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


def _make_complete_dts_text(*, drop_prop: str | None = None, drop_pmic_crit: bool = False) -> str:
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
    (root / "proc/201/cmdline").write_bytes(b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00")
    (root / "proc/202").mkdir(parents=True)
    (root / "proc/202/cmdline").write_bytes(b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00")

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


class MatrixAndPinTests(unittest.TestCase):
    def test_matrix_aligns_with_sibling_target_catalog_and_vm_manifest(self) -> None:
        matrix = mod.build_prerequisite_matrix()
        pkg_pin = matrix["upstream_pins"]["pico4_power_package"]
        self.assertEqual(pkg_pin["pkgname"], "pico4-power")
        self.assertEqual(
            pkg_pin["sha256"],
            "abb1514d3c88219625ede1b01eaeaf0181bff7bd40ee1a12834130704c749ef6",
        )
        self.assertFalse(pkg_pin["included_in_xr_core_profile"])
        self.assertTrue(pkg_pin["required_by_standalone_session"])
        self.assertEqual(pkg_pin["actual_pkginfo_depends"], ["python", "systemd"])
        self.assertEqual(pkg_pin["target_catalog_runtime_depends"], ["python", "systemd"])
        self.assertEqual(
            pkg_pin["standalone_required_power_files"],
            ["usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"],
        )
        preflight_meta = pkg_pin["standalone_session_preflight"]
        self.assertTrue(preflight_meta["checks_staged_power_helpers"])
        self.assertTrue(preflight_meta["checks_live_fan_service_and_state_json"])
        self.assertTrue(preflight_meta["checks_live_battery_guard_and_sysfs_telemetry"])
        self.assertFalse(preflight_meta["proves_physical_thermal_or_battery_safety"])

        vm_manifest = json.loads((REPO_ROOT / "vm/manifests/holo_core_aarch64_preview.json").read_text("utf-8"))
        kjson = vm_manifest["primary_sources"]["overpressure_phoenix_kernel_json"]
        self.assertEqual(matrix["upstream_pins"]["kernel"]["commit"], kjson["commit"])
        self.assertEqual(matrix["upstream_pins"]["kernel"]["config_sha256"], kjson["config_sha256"])
        self.assertGreaterEqual(len(matrix["kernel_only_protections"]), 4)
        self.assertEqual(len(matrix["mandatory_userspace_protections"]), 2)
        gaps = matrix["known_gaps_and_unsafe_assumptions"]
        self.assertGreaterEqual(len(gaps), 5)
        gaps_blob = "\n".join(gaps)
        self.assertNotIn("zero cooling or battery safety checks", gaps_blob)
        self.assertNotIn("labels pico4-fan and battery-guard as 'Optional'", gaps_blob)
        self.assertNotIn("omits pico4-power from STANDALONE_REQUIRED_PACKAGES", gaps_blob)
        self.assertNotIn("upower", gaps_blob)
        self.assertIn("do not prove physical cooling or battery safety", gaps_blob)
        self.assertIn("system-sleep/pico4-fan", gaps_blob)
        self.assertIn("flock(LOCK_EX)", gaps_blob)
        self.assertIn("CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000", gaps_blob)
        self.assertIn("PMIC BCL", gaps_blob)

    def test_matrix_dynamically_flags_catalog_depends_or_standalone_drift(self) -> None:
        drifted_pin = replace(
            mod.CURATED_BY_NAME["pico4-power"],
            runtime_depends=("python", "upower"),
        )
        with (
            mock.patch.dict(mod.CURATED_BY_NAME, {"pico4-power": drifted_pin}),
            mock.patch.object(mod, "STANDALONE_REQUIRED_PACKAGES", frozenset({"pico4-monado"})),
        ):
            matrix = mod.build_prerequisite_matrix()
        gaps_blob = "\n".join(matrix["known_gaps_and_unsafe_assumptions"])
        self.assertIn("upower", gaps_blob)
        self.assertIn("omits pico4-power from STANDALONE_REQUIRED_PACKAGES", gaps_blob)
        self.assertFalse(matrix["upstream_pins"]["pico4_power_package"]["required_by_standalone_session"])


class KernelArtifactAuditTests(unittest.TestCase):
    def test_complete_synthetic_config_and_dts_pass_with_documented_caveats(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-kern-") as tmp:
            td = Path(tmp)
            cfg_p = td / "phoenix.config"
            dts_p = td / "pico4.dts"
            cfg_p.write_text(_make_complete_kconfig_text(), encoding="utf-8")
            dts_p.write_text(_make_complete_dts_text(), encoding="utf-8")

            res = mod.assess_kernel_artifacts(config_path=cfg_p, dtb_path=dts_p)
            self.assertTrue(res["passed"], res["blocking_reasons"])
            self.assertFalse(res["kernel_protections_sufficient_alone"])
            self.assertEqual(res["userspace_daemons_still_required"], ["pico4-fan", "battery-guard"])
            self.assertFalse(res["real_hardware_safety_verified"])
            warn_blob = "\n".join(res["warnings"])
            self.assertIn("CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS=30000", warn_blob)
            self.assertIn("CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE=y", warn_blob)
            self.assertIn("pwm-fan", warn_blob)
            self.assertIn("BCL", warn_blob)

    def test_missing_kconfig_and_missing_jeita_dt_props_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-kern-bad-") as tmp:
            td = Path(tmp)
            bad_cfg = td / "bad.config"
            bad_cfg.write_text(
                _make_complete_kconfig_text().replace(
                    "CONFIG_BATTERY_PICO4_PM8150B=y",
                    "# CONFIG_BATTERY_PICO4_PM8150B is not set",
                ),
                encoding="utf-8",
            )
            bad_dts = td / "bad-jeita.dts"
            bad_dts.write_text(_make_complete_dts_text(drop_prop="pico,float-voltage-max-uv"), encoding="utf-8")

            res = mod.assess_kernel_artifacts(config_path=bad_cfg, dtb_path=bad_dts)
            self.assertFalse(res["passed"])
            failed_ids = {c["check"] for c in res["checks"] if not c["ok"]}
            self.assertIn("kconfig_pm8150b_battery_jeita", failed_ids)
            self.assertIn("dt_pm8150b_battery_jeita", failed_ids)

    def test_missing_critical_trip_is_not_masked_by_hot_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-crit-") as tmp:
            td = Path(tmp)
            dts_p = td / "no-pmic-crit.dts"
            dts_p.write_text(_make_complete_dts_text(drop_pmic_crit=True), encoding="utf-8")
            res = mod.assess_kernel_artifacts(dtb_path=dts_p)
            self.assertFalse(res["passed"])
            failed_ids = {c["check"] for c in res["checks"] if not c["ok"]}
            self.assertIn("dt_thermal_zones", failed_ids)


class StagedOverlayTests(unittest.TestCase):
    def _build_synthetic_pkg_and_overlay(
        self,
        root: Path,
        *,
        pkginfo_depends: tuple[str, ...] = ("python", "systemd"),
    ) -> tuple[Path, Path]:
        overlay = root / "overlay"
        for rel in mod.PICO4_POWER_STAGED_HELPER_SHA256:
            p = overlay / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"#!/usr/bin/python3\n# {rel}\n", encoding="utf-8")
            os.chmod(p, 0o755)

        pkg_tar = root / "pico4-power-test.tar"
        with tarfile.open(pkg_tar, mode="w") as tf:
            dep_lines = "".join(f"depend = {d}\n" for d in pkginfo_depends)
            pkginfo = f"pkgname = pico4-power\n{dep_lines}".encode("utf-8")
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(pkginfo)
            tf.addfile(ti, io.BytesIO(pkginfo))
            for rel in mod.PICO4_POWER_STAGED_HELPER_SHA256:
                data = (overlay / rel).read_bytes()
                mi = tarfile.TarInfo(rel)
                mi.size = len(data)
                mi.mode = 0o755
                tf.addfile(mi, io.BytesIO(data))
        return overlay, pkg_tar

    def test_verify_dry_run_checks_member_pins_after_package_pin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-package-") as tmp:
            root = Path(tmp)
            _, package = self._build_synthetic_pkg_and_overlay(root)
            fixture_pin = replace(
                mod.CURATED_BY_NAME["pico4-power"],
                sha256=hashlib.sha256(package.read_bytes()).hexdigest(),
            )
            with (
                mock.patch.dict(mod.CURATED_BY_NAME, {"pico4-power": fixture_pin}),
                mock.patch.object(mod.shutil, "which", return_value="/usr/bin/bwrap"),
                mock.patch.object(mod, "_run_in_isolated_bwrap") as run,
            ):
                with self.assertRaisesRegex(mod.PowerPrereqError, "Digest mismatch extracting usr/bin/pico4-fan"):
                    mod.run_upstream_dry_run_sandbox(work_dir=root / "work", pkg_path=package)
                run.assert_not_called()

    def test_clean_staged_overlay_passes_with_unactivated_services_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-ov-") as tmp:
            overlay, pkg_tar = self._build_synthetic_pkg_and_overlay(Path(tmp))
            res = mod.assess_staged_overlay(overlay_dir=overlay, pkg_path=pkg_tar, verify_hashes=False)
            self.assertTrue(res["passed"], res["blocking_reasons"])
            self.assertFalse(res["services_activated"])
            self.assertFalse(res["session_launch_ready"])
            self.assertTrue(any("Pin verification skipped" in w for w in res["warnings"]))
            self.assertFalse(any("differ from target/src/frico_target/catalog.py" in w for w in res["warnings"]))

    def test_overlay_warns_when_pkginfo_depends_drift_from_catalog(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-ov-drift-") as tmp:
            overlay, pkg_tar = self._build_synthetic_pkg_and_overlay(
                Path(tmp),
                pkginfo_depends=("python", "upower"),
            )
            res = mod.assess_staged_overlay(overlay_dir=overlay, pkg_path=pkg_tar, verify_hashes=False)
            self.assertTrue(res["passed"], res["blocking_reasons"])
            self.assertTrue(
                any(
                    "differ from target/src/frico_target/catalog.py" in w and "upower" in w
                    for w in res["warnings"]
                )
            )

    def test_overlay_rejects_unexpected_service_unit_and_bad_permissions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-ov-bad-") as tmp:
            overlay, _ = self._build_synthetic_pkg_and_overlay(Path(tmp))
            unit = overlay / "usr/lib/systemd/system/pico4-fan.service"
            unit.parent.mkdir(parents=True, exist_ok=True)
            unit.write_text("[Unit]\n", encoding="utf-8")
            os.chmod(overlay / "usr/bin/pico4-fan", 0o777)

            res = mod.assess_staged_overlay(overlay_dir=overlay, verify_hashes=False)
            self.assertFalse(res["passed"])
            failed_ids = {c["check"] for c in res["checks"] if not c["ok"]}
            self.assertIn("overlay_staged_helpers", failed_ids)
            self.assertIn("overlay_no_activated_services", failed_ids)

    def test_overlay_keeps_archive_and_member_pins_separate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-overlay-pin-") as tmp:
            overlay, archive = self._build_synthetic_pkg_and_overlay(Path(tmp))
            rejected = mod.assess_staged_overlay(overlay_dir=overlay, pkg_path=archive)
            self.assertEqual(
                [check["check"] for check in rejected["checks"]], ["package_sha256"]
            )
            self.assertFalse(rejected["passed"])
            self.assertIsNone(rejected["observed"]["overlay_dir"])
            fixture_pin = replace(
                mod.CURATED_BY_NAME["pico4-power"],
                sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            )
            with mock.patch.dict(mod.CURATED_BY_NAME, {"pico4-power": fixture_pin}):
                report = mod.assess_staged_overlay(overlay_dir=overlay, pkg_path=archive)
            self.assertEqual(
                [check["check"] for check in report["checks"] if not check["ok"]],
                ["package_helper_contents", "overlay_staged_helpers"],
            )
            self.assertFalse(report["session_launch_ready"])


class OfflineTargetTreeSafetyGateTests(unittest.TestCase):
    def test_requires_paired_engine_without_python_verdict_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-no-engine-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root)
            with mock.patch.dict(os.environ, FRICO_RS_BIN=str(root / "missing/frico-rs")):
                with self.assertRaisesRegex(mod.PowerPrereqError, "engine is unavailable"):
                    mod.assess_offline_target_tree(root, now=1700000100.0)

    def test_refuses_host_root_and_live_host_interface_paths(self) -> None:
        for bad in (Path("/"), Path("/sys"), Path("/proc"), Path("/dev"), Path("/run"), Path("/etc"), Path("/mnt/vendor")):
            with self.assertRaises(mod.PowerPrereqError):
                mod.assess_offline_target_tree(bad)

        with tempfile.TemporaryDirectory(prefix="frico-pwr-sym-") as tmp:
            td = Path(tmp)
            real = td / "real"
            real.mkdir()
            link = td / "link"
            os.symlink(real, link)
            with self.assertRaises(mod.PowerPrereqError):
                mod.assess_offline_target_tree(link)

    def test_healthy_synthetic_tree_allows_launch_with_offline_honesty_flags(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-pwr-ok-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            res = mod.assess_offline_target_tree(root, now=now)
            self.assertTrue(res["launch_allowed"], res["blocking_reasons"])
            self.assertEqual(res["status"], "offline-tree-prerequisites-satisfied")
            self.assertTrue(res["simulated_or_offline_only"])
            self.assertFalse(res["real_hardware_safety_verified"])
            self.assertEqual(res["warnings"], [])

    def test_fan_faults_block_launch_fail_closed(self) -> None:
        now = 1700000100.0
        cases: list[tuple[str, object]] = [
            ("missing_state", lambda r: (r / "run/pico4-fan/state.json").unlink()),
            (
                "stale_state",
                lambda r: (r / "run/pico4-fan/state.json").write_text(
                    json.dumps({"pid": 201, "time": now - 10.0, "duty": 30, "rpm": 5000, "error": None, "sleep": False}),
                    encoding="utf-8",
                ),
            ),
            (
                "unacked_duty_none",
                lambda r: (r / "run/pico4-fan/state.json").write_text(
                    json.dumps({"pid": 201, "time": now - 1.0, "duty": None, "rpm": None, "error": None, "sleep": False}),
                    encoding="utf-8",
                ),
            ),
            (
                "mcu_f1_error",
                lambda r: (r / "run/pico4-fan/state.json").write_text(
                    json.dumps(
                        {"pid": 201, "time": now - 1.0, "duty": 30, "rpm": 0, "error": "no reply to 0x0e (f1)", "sleep": False}
                    ),
                    encoding="utf-8",
                ),
            ),
            (
                "fan_stalled_zero_rpm",
                lambda r: (r / "run/pico4-fan/state.json").write_text(
                    json.dumps({"pid": 201, "time": now - 1.0, "duty": 45, "rpm": 0, "error": None, "sleep": False}),
                    encoding="utf-8",
                ),
            ),
            (
                "fan_asleep",
                lambda r: (r / "run/pico4-fan/state.json").write_text(
                    json.dumps({"pid": 201, "time": now - 1.0, "duty": 0, "rpm": None, "error": None, "sleep": True}),
                    encoding="utf-8",
                ),
            ),
            (
                "fan_dry_run_mode",
                lambda r: (r / "proc/201/cmdline").write_bytes(
                    b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00--dry-run\x00"
                ),
            ),
            ("missing_ttyhs1", lambda r: (r / "dev/ttyHS1").unlink()),
            (
                "missing_thermal_zone",
                lambda r: shutil.rmtree(r / "sys/class/thermal/thermal_zone0"),
            ),
            (
                "soc_overheat",
                lambda r: (r / "sys/class/thermal/thermal_zone0/temp").write_text("95500\n", encoding="ascii"),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="frico-pwr-fan-") as tmp:
                root = Path(tmp) / "target"
                _build_healthy_offline_tree(root, now=now)
                mutate(root)  # type: ignore[operator]
                res = mod.assess_offline_target_tree(root, now=now)
                self.assertFalse(res["launch_allowed"], f"{label} unexpectedly allowed launch")

    def test_invalid_fan_state_timestamps_and_null_state_block(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-pwr-clock-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            state_path = root / "run/pico4-fan/state.json"
            healthy = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertTrue(mod.assess_offline_target_tree(root, now=now)["launch_allowed"])
            bad_states = [None]
            bad_states.extend({**healthy, "time": t} for t in (float("nan"), float("inf"), now + 6))
            for state in bad_states:
                with self.subTest(state=state):
                    state_path.write_text(json.dumps(state), encoding="utf-8")
                    res = mod.assess_offline_target_tree(root, now=now)
                    self.assertFalse(res["launch_allowed"])
                    self.assertIn("state.json", " ".join(res["blocking_reasons"]))

    def test_battery_and_policy_faults_block_launch_fail_closed(self) -> None:
        now = 1700000100.0
        cases: list[tuple[str, object]] = [
            ("missing_battery_temp_gap", lambda r: (r / "sys/class/power_supply/battery/temp").unlink()),
            ("missing_battery_capacity", lambda r: (r / "sys/class/power_supply/battery/capacity").unlink()),
            ("invalid_battery_status", lambda r: (r / "sys/class/power_supply/battery/status").write_text("Broken\n")),
            (
                "battery_low_with_screen_off",
                lambda r: (
                    (r / "sys/class/power_supply/battery/capacity").write_text("4\n"),
                    (r / "sys/class/backlight/pico4-panel/bl_power").write_text("1\n"),
                ),
            ),
            (
                "battery_overtemp_while_charging",
                lambda r: (
                    (r / "sys/class/power_supply/battery/status").write_text("Charging\n"),
                    (r / "sys/class/power_supply/battery/temp").write_text("591\n"),
                ),
            ),
            (
                "battery_empty_while_charging",
                lambda r: (
                    (r / "sys/class/power_supply/battery/status").write_text("Charging\n"),
                    (r / "sys/class/power_supply/battery/capacity").write_text("0\n"),
                ),
            ),
            ("battery_guard_not_running", lambda r: shutil.rmtree(r / "proc/202")),
            (
                "battery_guard_dry_run_only",
                lambda r: (r / "proc/202/cmdline").write_bytes(
                    b"/usr/bin/python3\x00/usr/libexec/pico4/battery-guard\x00--dry-run\x00"
                ),
            ),
            (
                "qemu_dt_rejected",
                lambda r: (r / "proc/device-tree/compatible").write_bytes(b"linux,dummy-virt\x00"),
            ),
            (
                "logind_powerkey_conflict",
                lambda r: (
                    (r / "usr/lib/systemd/logind.conf.d").mkdir(parents=True, exist_ok=True),
                    (r / "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf").write_text(
                        "[Login]\nHandlePowerKey=ignore\n", encoding="utf-8"
                    ),
                ),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="frico-pwr-bat-") as tmp:
                root = Path(tmp) / "target"
                _build_healthy_offline_tree(root, now=now)
                mutate(root)  # type: ignore[operator]
                res = mod.assess_offline_target_tree(root, now=now)
                self.assertFalse(res["launch_allowed"], f"{label} unexpectedly allowed launch")

    def test_battery_temperature_and_capacity_telemetry_boundaries(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-pwr-battery-range-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            batt = root / "sys/class/power_supply/battery"
            for raw, expected_ready in (
                ("-502\n", False),
                ("-500\n", True),
                ("580\n", True),
                ("590\n", True),
                ("591\n", False),
                ("3_15\n", False),
                ("+315\n", False),
                ("３１５\n", False),
                ("315\n" + " " * 60 + "junk", False),
            ):
                with self.subTest(temp=raw):
                    (batt / "temp").write_text(raw, encoding="utf-8")
                    res = mod.assess_offline_target_tree(root, now=now)
                    battery_check = next(c for c in res["checks"] if c["check"] == "battery_protection")
                    self.assertEqual(battery_check["ok"], expected_ready, battery_check)
                    self.assertEqual(res["launch_allowed"], expected_ready, res["blocking_reasons"])
                    self.assertEqual(
                        any("reached upstream hot notice" in warning for warning in res["warnings"]),
                        raw in ("580\n", "590\n"),
                    )

            (batt / "temp").write_text("315\n", encoding="ascii")
            (batt / "capacity").write_text("7_4\n", encoding="ascii")
            res = mod.assess_offline_target_tree(root, now=now)
            self.assertFalse(res["launch_allowed"])
            self.assertTrue(any("invalid /sys/class/power_supply/battery/capacity" in r for r in res["blocking_reasons"]))

            (batt / "capacity").write_text("4\n", encoding="ascii")
            (batt / "status").write_text("Charging\n", encoding="ascii")
            bl_power = root / "sys/class/backlight/pico4-panel/bl_power"
            bl_power.write_text("1\n", encoding="ascii")
            self.assertTrue(mod.assess_offline_target_tree(root, now=now)["launch_allowed"])

            (batt / "status").write_text("Discharging\n", encoding="ascii")
            bl_power.unlink()
            res = mod.assess_offline_target_tree(root, now=now)
            self.assertTrue(res["launch_allowed"], res["blocking_reasons"])
            self.assertTrue(any("treats screen as on" in warning for warning in res["warnings"]))

    def test_fan_state_contract_and_daemon_cmdline_regressions_fail_closed(self) -> None:
        now = 1700000100.0

        def _edit_state(root: Path, mutator: object) -> None:
            sp = root / "run/pico4-fan/state.json"
            state = json.loads(sp.read_text(encoding="utf-8"))
            mutator(state)  # type: ignore[operator]
            sp.write_text(json.dumps(state), encoding="utf-8")

        cases: list[tuple[str, object]] = [
            (
                "drop_rpm_at_duty_45",
                lambda r: _edit_state(r, lambda s: (s.update(duty=45), s.pop("rpm", None))),
            ),
            (
                "null_rpm_at_duty_45",
                lambda r: _edit_state(r, lambda s: s.update(duty=45, rpm=None)),
            ),
            (
                "bool_rpm_at_duty_45",
                lambda r: _edit_state(r, lambda s: s.update(duty=45, rpm=True)),
            ),
            (
                "drop_sleep",
                lambda r: _edit_state(r, lambda s: s.pop("sleep", None)),
            ),
            (
                "nonbool_sleep",
                lambda r: _edit_state(r, lambda s: s.update(sleep="false")),
            ),
            (
                "drop_error",
                lambda r: _edit_state(r, lambda s: s.pop("error", None)),
            ),
            (
                "empty_string_error",
                lambda r: _edit_state(r, lambda s: s.update(error="")),
            ),
            (
                "fan_subcommand_batch",
                lambda r: (r / "proc/201/cmdline").write_bytes(
                    b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00batch\x00"
                ),
            ),
            (
                "fan_run_no_state",
                lambda r: (r / "proc/201/cmdline").write_bytes(
                    b"/usr/bin/python3\x00/usr/bin/pico4-fan\x00run\x00--no-state\x00"
                ),
            ),
            (
                "fan_grep_spoof",
                lambda r: (r / "proc/201/cmdline").write_bytes(
                    b"/usr/bin/grep\x00/usr/bin/pico4-fan\x00run\x00"
                ),
            ),
            (
                "battery_guard_grep_spoof",
                lambda r: (r / "proc/202/cmdline").write_bytes(b"/usr/bin/grep\x00battery-guard\x00"),
            ),
            (
                "battery_guard_python_c_spoof",
                lambda r: (r / "proc/202/cmdline").write_bytes(
                    b"/usr/bin/python3\x00-c\x00/usr/libexec/pico4/battery-guard\x00"
                ),
            ),
            (
                "battery_guard_wrong_path",
                lambda r: (r / "proc/202/cmdline").write_bytes(
                    b"/usr/bin/python3\x00/tmp/battery-guard\x00"
                ),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="frico-pwr-reg-") as tmp:
                root = Path(tmp) / "target"
                _build_healthy_offline_tree(root, now=now)
                mutate(root)  # type: ignore[operator]
                res = mod.assess_offline_target_tree(root, now=now)
                self.assertFalse(res["launch_allowed"], f"{label} unexpectedly allowed launch")

        # Valid upstream invocation forms and idle 0% duty/0 rpm remain accepted.
        with tempfile.TemporaryDirectory(prefix="frico-pwr-valid-argv-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            (root / "proc/201/cmdline").write_bytes(
                b"/usr/bin/python3\x00-B\x00/usr/bin/pico4-fan\x00--thermal\x00/sys/class/thermal\x00run\x00--profile\x00early\x00"
            )
            (root / "proc/202/cmdline").write_bytes(b"/usr/libexec/pico4/battery-guard\x00")
            _edit_state(root, lambda s: s.update(duty=0, rpm=0))
            res = mod.assess_offline_target_tree(root, now=now)
            self.assertTrue(res["launch_allowed"], res["blocking_reasons"])

    def test_static_only_no_live_daemons_never_claims_ready(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-pwr-static-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            shutil.rmtree(root / "proc/201")
            shutil.rmtree(root / "proc/202")
            (root / "run/pico4-fan/state.json").unlink()

            res = mod.assess_offline_target_tree(root, now=now, check_live_daemons=False)
            self.assertFalse(res["launch_allowed"])
            self.assertEqual(res["assessment_mode"], "static-only")
            self.assertFalse(res["live_daemons_checked"])
            self.assertTrue(res["static_prerequisites_ok"])
            self.assertEqual(res["status"], "static-only-unverified-daemons")
            self.assertTrue(any("Static-only" in r for r in res["blocking_reasons"]))

            buf_out = io.StringIO()
            with contextlib.redirect_stdout(buf_out):
                rc = mod.main(
                    ["assess-tree", "--root", str(root), "--now", str(now), "--no-live-daemons", "--format", "json"]
                )
            self.assertEqual(rc, 1)
            payload = json.loads(buf_out.getvalue())
            self.assertFalse(payload["launch_allowed"])
            self.assertEqual(payload["assessment_mode"], "static-only")

            (root / "sys/class/power_supply/battery/temp").unlink()
            res_bad = mod.assess_offline_target_tree(root, now=now, check_live_daemons=False)
            self.assertFalse(res_bad["launch_allowed"])
            self.assertFalse(res_bad["static_prerequisites_ok"])
            self.assertEqual(res_bad["status"], "static-only-blocked-unmet-prerequisites")

    def test_non_blocking_warnings_still_surface_clearly(self) -> None:
        now = 1700000100.0
        with tempfile.TemporaryDirectory(prefix="frico-pwr-warn-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=now)
            (root / "usr/lib/systemd/system-sleep/pico4-fan").unlink()
            (root / "sys/class/backlight/pico4-panel/bl_power").unlink()
            (root / "sys/class/power_supply/battery/temp").write_text("582\n", encoding="ascii")
            (root / "sys/class/power_supply/battery/health").write_text("Warm\n", encoding="ascii")
            res = mod.assess_offline_target_tree(root, now=now)
            self.assertTrue(res["launch_allowed"], res["blocking_reasons"])
            wtext = "\n".join(res["warnings"])
            self.assertIn("system-sleep/pico4-fan", wtext)
            self.assertIn("bl_power", wtext)
            self.assertIn("58.2 C", wtext)
            self.assertIn("Warm", wtext)


class IsolatedDryRunSandboxTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bwrap"), "host bwrap required for namespace isolation test")
    def test_bwrap_dry_run_harness_isolated_offline_fixture(self) -> None:
        """Exercise run_upstream_dry_run_sandbox with offline faithful synthetic dry-run fixtures."""
        fan_stub = """#!/usr/bin/python3
import argparse, re, sys, time
from pathlib import Path
SENSORS = re.compile(r"cpu[0-3]-thermal|cpu[4-7]-(top|bottom)-thermal|gpu-(top|bottom)-thermal")
p = argparse.ArgumentParser()
p.add_argument("--thermal", default="/sys/class/thermal")
sub = p.add_subparsers(dest="cmd", required=True)
r = sub.add_parser("run")
r.add_argument("--dry-run", action="store_true")
r.add_argument("--no-state", action="store_true")
b = sub.add_parser("batch")
b.add_argument("serial")
args = p.parse_args()
if args.cmd == "batch":
    data = sys.stdin.buffer.read().strip()
    print("late" if len(data) > 8 and data[8] > ord("G") else "early")
    sys.exit(0)
zones = []
for z in sorted(Path(args.thermal).glob("thermal_zone*")):
    t = (z / "type").read_text().strip()
    if SENSORS.fullmatch(t):
        zones.append((t, int((z / "temp").read_text().strip())))
names = ", ".join(n for n, _ in zones) or "none (failsafe)"
print(f"profile early (configured): ... {len(zones)} sensors: {names}", file=sys.stderr, flush=True)
if not zones:
    print("duty 100 % (failsafe; hottest mean None °C, None) [dry run]", file=sys.stderr, flush=True)
else:
    hot_name, hot_val = max(zones, key=lambda x: x[1])
    if hot_val >= 95000:
        print(f"duty 100 % (boost; hottest mean {hot_val/1000:.1f} °C, {hot_name}) [dry run]", file=sys.stderr, flush=True)
    else:
        print(f"duty 30 % (table; hottest mean {hot_val/1000:.1f} °C, {hot_name}) [dry run]", file=sys.stderr, flush=True)
time.sleep(5)
"""
        bg_stub = """#!/usr/bin/python3
import sys, time
from pathlib import Path
def rd(p):
    try: return Path(p).read_text().strip()
    except OSError: return None
t_raw = rd("/sys/class/power_supply/battery/temp")
temp = int(t_raw) if t_raw and t_raw.lstrip("-").isdigit() else None
if temp is not None and temp >= 580:
    print(f"battery-guard: battery at {temp/10:.1f} °C: PICO OS powers off above 59.0 °C", flush=True)
cap = rd("/sys/class/power_supply/battery/capacity")
st = rd("/sys/class/power_supply/battery/status")
if cap is not None and cap.isdigit() and st is not None:
    c = int(cap)
    chg = ", charging" if st == "Charging" else ""
    if temp is not None and temp > 590:
        print(f"battery-guard: battery at {temp/10:.1f} °C{chg}: powering off", flush=True)
    elif c < 1:
        print(f"battery-guard: battery at {c} %{chg}: powering off", flush=True)
time.sleep(5)
"""
        with tempfile.TemporaryDirectory(prefix="frico-pwr-bwrap-") as tmp:
            td = Path(tmp)
            helpers = td / "helpers"
            helpers.mkdir()
            (helpers / "pico4-fan").write_text(fan_stub, encoding="utf-8")
            (helpers / "battery-guard").write_text(bg_stub, encoding="utf-8")
            os.chmod(helpers / "pico4-fan", 0o755)
            os.chmod(helpers / "battery-guard", 0o755)

            work = td / "work"
            # Substitute fixture pins only inside this test; the production verifier is still exercised.
            fixture_pins = {
                "usr/bin/pico4-fan": hashlib.sha256(fan_stub.encode("utf-8")).hexdigest(),
                "usr/libexec/pico4/battery-guard": hashlib.sha256(bg_stub.encode("utf-8")).hexdigest(),
            }
            with mock.patch.dict(mod.PICO4_POWER_STAGED_HELPER_SHA256, fixture_pins):
                res = mod.run_upstream_dry_run_sandbox(work_dir=work, helpers_dir=helpers)
            self.assertTrue(res["passed"], res)
            self.assertTrue(res["sandbox_isolated"])
            self.assertTrue(res["network_disabled"])
            self.assertFalse(res["host_interfaces_accessed"])
            self.assertFalse(res["real_hardware_safety_verified"])
            self.assertEqual(len(res["scenarios"]), 9)
            # Confirm scratch run subdir was cleaned up
            self.assertEqual(list(work.iterdir()), [])


class CliExitCodeTests(unittest.TestCase):
    def test_verify_dry_run_refuses_unpinned_inputs_before_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-unpinned-") as tmp:
            root = Path(tmp)
            helpers = root / "helpers"
            helpers.mkdir()
            for name in ("pico4-fan", "battery-guard"):
                (helpers / name).write_text("#!/usr/bin/python3\n", encoding="utf-8")
            package = root / "unpinned.tar"
            package.write_bytes(b"not the pinned package")
            work = root / "work"
            cmd = ["verify-dry-run", "--work-dir", str(work)]
            with (
                mock.patch.object(mod.shutil, "which", return_value="/usr/bin/bwrap"),
                mock.patch.object(mod, "_run_in_isolated_bwrap") as run,
                mock.patch.object(mod, "_decompress_pkg_tar_bounded") as decompress,
            ):
                for source in (["--pkg", str(package)], ["--helpers-dir", str(helpers)]):
                    with self.subTest(source=source):
                        err = io.StringIO()
                        with contextlib.redirect_stderr(err):
                            with self.assertRaises(SystemExit) as exc:
                                mod.main([*cmd, *source, "--no-verify-hashes"])
                            self.assertEqual(exc.exception.code, 2)
                            self.assertIn("unrecognized arguments: --no-verify-hashes", err.getvalue())
                        err = io.StringIO()
                        with contextlib.redirect_stderr(err):
                            self.assertEqual(mod.main([*cmd, *source]), 2)
                        self.assertIn("SHA-256 mismatch", err.getvalue())
                run.assert_not_called()
                decompress.assert_not_called()
            self.assertEqual(list(work.iterdir()), [])

    def test_cli_assess_tree_rejects_nonfinite_now(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-pwr-nonfinite-") as tmp:
            for value in ("nan", "inf", "-inf"):
                with self.subTest(now=value), contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(mod.main(["assess-tree", "--root", tmp, f"--now={value}"]), 2)
                    self.assertIn("--now must be a finite Unix timestamp", err.getvalue())

    def test_cli_matrix_and_host_refusal_exit_codes(self) -> None:
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc_mat = mod.main(["matrix", "--format", "json"])
        self.assertEqual(rc_mat, 0)
        self.assertIn("pico4-power", json.loads(buf_out.getvalue())["upstream_pins"]["pico4_power_package"]["pkgname"])

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc_root = mod.main(["assess-tree", "--root", "/"])
        self.assertEqual(rc_root, 2)
        self.assertIn("Refusing live host filesystem root", buf_err.getvalue())

        with tempfile.TemporaryDirectory(prefix="frico-pwr-cli-") as tmp:
            root = Path(tmp) / "target"
            _build_healthy_offline_tree(root, now=1700000100.0)
            buf_out = io.StringIO()
            with contextlib.redirect_stdout(buf_out):
                rc_ok = mod.main(["assess-tree", "--root", str(root), "--now", "1700000100", "--format", "json"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(buf_out.getvalue())["launch_allowed"])

            (root / "sys/class/power_supply/battery/temp").unlink()
            buf_out = io.StringIO()
            with contextlib.redirect_stdout(buf_out):
                rc_blk = mod.main(["assess-tree", "--root", str(root), "--now", "1700000100", "--format", "json"])
            self.assertEqual(rc_blk, 1)
            self.assertFalse(json.loads(buf_out.getvalue())["launch_allowed"])


if __name__ == "__main__":
    unittest.main()
