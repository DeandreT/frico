# SPDX-License-Identifier: MIT
"""Pass an invented OTA through staging and into offline target consumers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import TypedDict, cast

import test_stage

# The firmware suite's import path contains only the staging tools.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "target/src"))
try:
    from frico_target import catalog
finally:
    sys.path.pop(0)


class _DspItemCore(TypedDict):
    item_id: str
    ok: bool
    status: str


class _DspItem(_DspItemCore, total=False):
    count: int
    logical_path: str


class _DspSection(TypedDict):
    required_static: list[_DspItem]
    conditional_inputs: list[_DspItem]


class _DspAdspSection(_DspSection):
    calibration_export_ready: bool


class _DspReport(TypedDict):
    mode: str
    slpi_sensors: _DspSection
    adsp_audio: _DspAdspSection
    confined_synthetic_root: bool
    static_requirements_met: bool
    sensors_root_preparable: bool
    operating_state_signals_active: bool
    hardware_verified: bool


class TargetHandoffTests(test_stage.StageFixtureCase):
    def probe_file(self, relative: str) -> tuple[str, str | None, str | None]:
        """Adapt the already-checked symlink-free stage tree to the catalog API."""
        path = self.output / relative
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return "missing", None, None
        if not stat.S_ISREG(mode):
            return "not_regular_file", None, None
        with path.open("rb") as source:
            if not source.read(1):
                return "unreadable", None, "empty fixture"
        return "present", "/" + relative, None

    @staticmethod
    def items(section: _DspSection) -> dict[str, _DspItem]:
        return {
            item["item_id"]: item
            for category in (section["required_static"], section["conditional_inputs"])
            for item in category
        }

    def dsp_check(self, subsystem: str = "all") -> _DspReport:
        binary = os.environ["DSP_RUNTIME_BIN"]
        runner = os.environ.get("DSP_RUNTIME_RUNNER")
        result = subprocess.run(
            [
                *([runner] if runner else []),
                binary,
                "check",
                "--root",
                str(self.output),
                "--subsystem",
                subsystem,
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        raw: object = json.loads(result.stdout)
        self.assertIsInstance(raw, dict)
        report = cast(_DspReport, raw)
        self.assertEqual(report["mode"], "read_only_check")
        return report

    def test_staged_firmware_is_usable_by_offline_target_checks(self) -> None:
        staged = self.cli(self.fixture(), bluetooth=True)
        self.assertEqual(staged.returncode, 0, staged.stderr)
        self.assertNotIn(str(self.root), staged.stdout)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        for path in (self.output, *self.output.rglob("*")):
            attrs = path.lstat()
            self.assertEqual(attrs.st_uid, os.geteuid())
            self.assertTrue(stat.S_ISDIR(attrs.st_mode) or stat.S_ISREG(attrs.st_mode))
            self.assertEqual(
                stat.S_IMODE(attrs.st_mode), 0o700 if path.is_dir() else 0o600
            )

        gpu = catalog.evaluate_adreno650_firmware_paths(self.probe_file)
        self.assertTrue(gpu["all_present"], gpu["errors"])
        self.assertEqual(gpu["ucode_location_mode"], "qcom")
        self.assertFalse(gpu["contents_validated"])

        for entry in catalog.FIRMWARE_PREREQUISITES:
            if entry["subsystem"] in ("wifi-qca6390", "bluetooth-qca6390"):
                for path in entry["linux_paths"]:
                    with self.subTest(path=path):
                        self.assertEqual(
                            self.probe_file(path.lstrip("/"))[0], "present"
                        )

        report = self.dsp_check()
        slpi = self.items(report["slpi_sensors"])
        adsp = self.items(report["adsp_audio"])
        for records, item_ids in (
            (
                slpi,
                (
                    "slpi_firmware_mdt",
                    "slpi_firmware_b00",
                    "slpi_sensor_config",
                    "slpi_sensor_sns_reg_conf",
                ),
            ),
            (
                adsp,
                (
                    "adsp_firmware_mdt",
                    "adsp_firmware_b00",
                    "audiopd_avs_config",
                    "audiopd_dsp_libs",
                    "sami_audio_config",
                    "pico4_acdb_database",
                ),
            ),
        ):
            for item_id in item_ids:
                with self.subTest(item=item_id):
                    self.assertTrue(records[item_id]["ok"], records[item_id])
        self.assertEqual(adsp["pico4_acdb_database"].get("count"), 2)
        for item in (
            slpi["slpi_sensor_registry"],
            slpi["slpi_sensor_sns_reg_version"],
            adsp["exported_audio_calibration_bin"],
        ):
            self.assertEqual((item["ok"], item["status"]), (False, "absent"))
        self.assertFalse((self.output / "mnt/vendor/persist/pvr").exists())
        self.assertFalse(
            (self.output / "usr/share/qcom/pico4/SDK_Lens_ConfigFile.txt").exists()
        )
        self.assertTrue(report["confined_synthetic_root"])
        self.assertFalse(report["static_requirements_met"])
        self.assertFalse(report["sensors_root_preparable"])
        self.assertFalse(report["adsp_audio"]["calibration_export_ready"])
        self.assertFalse(report["operating_state_signals_active"])
        self.assertFalse(report["hardware_verified"])
        self.assertNotIn(str(self.root), json.dumps(report))

        # A flat zap copy cannot substitute for the DT lookup path.
        zap = self.output / gpu["zap"]["expected_path"].lstrip("/")
        zap.rename(self.output / "usr/lib/firmware" / zap.name)
        gpu = catalog.evaluate_adreno650_firmware_paths(self.probe_file)
        self.assertFalse(gpu["all_present"])
        self.assertTrue(gpu["zap"]["stale_flat_present"])

        # One ACDB category alone is insufficient even with ADSP firmware intact.
        logical_path = adsp["pico4_acdb_database"].get("logical_path")
        self.assertIsInstance(logical_path, str)
        assert isinstance(logical_path, str)
        database = self.output / logical_path.lstrip("/")
        (database / "device.acdb").unlink()
        adsp = self.items(self.dsp_check("adsp")["adsp_audio"])
        self.assertTrue(adsp["adsp_firmware_mdt"]["ok"])
        self.assertFalse(adsp["pico4_acdb_database"]["ok"])
        self.assertEqual(adsp["pico4_acdb_database"]["status"], "missing_device_avdb")
