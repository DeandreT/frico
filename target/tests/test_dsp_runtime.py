# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Exercise the Rust DSP CLI using temporary synthetic trees only."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
from typing import Any
import unittest

STOCK = "var/lib/pico4-stock"
SENSORS = f"{STOCK}/usr/share/qcom/pico4/sensors"
AUDIO = f"{STOCK}/usr/share/qcom/pico4-audio"
ACDB = f"{STOCK}/usr/lib/pico4-audio/acdb"
DT = "proc/device-tree/compatible"
SOC = "sys/kernel/debug/qcom_socinfo"
RPROC = "sys/class/remoteproc"
PLATFORM = "sys/bus/platform"
VA_MACRO_DEV = "3370000.codec"
VA_MACRO_SYS = f"sys/devices/platform/soc@0/{VA_MACRO_DEV}"
Q6_CAL_DEV = "17300000.remoteproc:glink-edge:apr:service@8:calibration"
Q6_CAL_SYS = (
    "sys/devices/platform/soc@0/17300000.remoteproc/"
    "17300000.remoteproc:glink-edge/"
    "17300000.remoteproc:glink-edge.apr.-1.-1/"
    "17300000.remoteproc:glink-edge:apr:service@8/"
    f"{Q6_CAL_DEV}"
)
EXPORT = "run/pico4/audio-calibration.bin"
HONESTY_FLAGS = (
    "hardware_verified",
    "dsp_boot_performed",
    "sysfs_writes_performed",
    "services_activated",
    "live_imu_or_audio_verified",
)


def write(root: Path, relative: str, payload: str | bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload.encode() if isinstance(payload, str) else payload)
    return path


def link(root: Path, relative: str, target: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


def p4ac(*, version: int = 2, mic_port: int = 0xB037) -> bytes:
    topology = b"TOP\0"
    header = struct.pack("<4sIII", b"P4AC", version, 3, 2)
    paths = b"".join(
        struct.pack("<HHIII4s", port, index, 0x20000001, 0x112FC, 3, b"PAR\0")
        for port, index in ((0xB000, 1), (mic_port, 2))
    )
    return header + topology + paths


def acdb(tag: bytes) -> bytes:
    return b"QCMSNDDB" + b"\0" * 8 + tag + b"\0" * 12


def fixture(root: Path, *, var_mnt: bool = False) -> None:
    root.mkdir()
    persist = "var/mnt/vendor/persist" if var_mnt else "mnt/vendor/persist"
    for relative, contents in {
        DT: b"pico,phoenix\0qcom,sm8250\0",
        f"{SOC}/hardware_platform": "8\n",
        f"{SOC}/hardware_platform_subtype": "0\n",
        f"{SOC}/platform_version": "65536\n",
        "sys/devices/soc0/soc_id": "356\n",
        "sys/devices/soc0/revision": "2.1\n",
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf": "Syntax 4\n",
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf": "SectionVerb {}\n",
        "usr/lib/firmware/slpi.mdt": b"SLPI",
        "usr/lib/firmware/adsp.mdt": b"ADSP",
        f"{SENSORS}/config/icm42688.json": '{"s":"SENTINEL_CFG"}\n',
        f"{SENSORS}/sns_reg.conf": "version=1\n",
        f"{persist}/sensors/registry/registry/sns_accel.json": '{"s":"SENTINEL_REG"}\n',
        f"{persist}/sensors/registry/sns_reg_version": "1\n",
        f"{persist}/picoconfig/audiotype": "S2\n",
        f"{AUDIO}/acdb/adsp_avs_config.acdb": acdb(b"GCDB"),
        f"{AUDIO}/dsp/adsp/capi_v2_effectcpp.so": b"CAPI",
        f"{AUDIO}/dsp/adsp/sami_audio_config.json": '{"s":"SENTINEL_SAMI"}\n',
        f"{ACDB}/Global_cal.acdb": acdb(b"GCDB"),
        f"{ACDB}/Speaker_cal.acdb": acdb(b"AVDB"),
        EXPORT: p4ac(),
    }.items():
        write(root, relative, contents)
    if var_mnt:
        link(root, "mnt", "/var/mnt")
    for relative, target in {
        "usr/share/qcom/pico4": f"/{STOCK}/usr/share/qcom/pico4",
        "usr/share/qcom/pico4-audio": f"/{AUDIO}",
        "usr/lib/pico4-audio": f"/{STOCK}/usr/lib/pico4-audio",
        f"{SENSORS}/registry": "/mnt/vendor/persist/sensors/registry/registry",
        f"{SENSORS}/sns_reg_version": "/mnt/vendor/persist/sensors/registry/sns_reg_version",
        "usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin": f"/{EXPORT}",
    }.items():
        link(root, relative, target)

    for relative in (
        "usr/bin/hexagonrpcd",
        "usr/bin/pico4-audiocal",
        "usr/bin/pico4-imu",
    ):
        write(root, relative, b"non-executed synthetic tool").chmod(0o755)
    for number, (subsystem, node) in enumerate((("slpi", "sdsp"), ("adsp", "adsp"))):
        sysfs = f"sys/devices/platform/soc@0/{subsystem}/remoteproc{number}"
        for field, value in (
            ("name", subsystem),
            ("state", "running"),
            ("recovery", "enabled"),
        ):
            write(root, f"{sysfs}/{field}", value + "\n")
        link(
            root,
            f"{RPROC}/remoteproc{number}",
            f"../../devices/platform/soc@0/{subsystem}/remoteproc{number}",
        )
        write(root, f"dev/fastrpc-{node}", b"")
    for driver, device, sys_dev, up in (
        ("va_macro", VA_MACRO_DEV, VA_MACRO_SYS, "../../../../"),
        ("pico4-q6-calibration", Q6_CAL_DEV, Q6_CAL_SYS, "../../../../../../../../"),
    ):
        (root / f"{PLATFORM}/drivers" / driver).mkdir(parents=True, exist_ok=True)
        link(root, f"{sys_dev}/driver", f"{up}bus/platform/drivers/{driver}")
        link(
            root,
            f"{PLATFORM}/devices/{device}",
            f"../../../{sys_dev.removeprefix('sys/')}",
        )
    write(root, "proc/asound/card0/id", "PICO4\n")
    link(root, "proc/asound/PICO4", "card0")


def statuses(
    report: dict[str, Any], section: str, category: str
) -> dict[str, dict[str, Any]]:
    return {item["item_id"]: item for item in report[section][category]}


def snapshot(root: Path) -> list[tuple[Path, int, int]]:
    entries = []
    for path in root.rglob("*"):
        st = path.lstat()
        entries.append((path.relative_to(root), st.st_mode, st.st_size))
    return sorted(entries)


class RustDspRuntimeTests(unittest.TestCase):
    def controller_pair(self, root: Path) -> list[Path]:
        write(root, DT, b"pico,phoenix\0qcom,sm8250\0")
        (root / "run").mkdir()
        tables = []
        for side in (1, 2):
            data = "".join(
                f"[{side}e-3, -0.002, {index / 10000}]\r\n" for index in range(100)
            )
            tables.append(
                write(root, f"mnt/vendor/persist/pvr/TestControllerXX{side}.txt", data)
            )
        return tables

    def controller_handoff(
        self, root: Path, *, success: bool, uid: str | None = None
    ) -> None:
        result = self.run_cli(
            "prepare-controller-tables",
            "--root",
            str(root),
            "--session-uid",
            uid if uid is not None else str(os.geteuid()),
            "--format=json",
            umask=0o777,
        )
        self.assertEqual(
            result.returncode, 0 if success else 2, result.stderr + result.stdout
        )
        for token in (str(root), "TestController", "0.002", "e-3", "PRIVATE"):
            self.assertNotIn(token, result.stdout + result.stderr)
        if uid == "PRIVATE":
            self.assertEqual(result.stdout, "")
            return
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertIs(report["ok"], success)
        self.assertIs(report["hardware_verified"], False)
        if success:
            self.assertEqual(report["tables"], 2)
            self.assertIs(report["live_tracking_verified"], False)

    @unittest.skipIf(
        os.geteuid() == 0, "alternate roots require an unprivileged caller"
    )
    def test_controller_pair_private_atomic_handoff(self) -> None:
        for alias in (False, True):
            with self.subTest(alias=alias), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                inputs = self.controller_pair(root)
                original = [p.read_bytes() for p in inputs]
                for table in inputs:
                    table.chmod(0o400)
                for extra in (
                    "OTHER.txt",
                    "Invalid-SerialXXX.txt",
                    "OpticalCalibrationData.json",
                ):
                    (inputs[0].parent / extra).write_text("PRIVATE")
                if alias:
                    (root / "var").mkdir()
                    (root / "mnt").rename(root / "var/mnt")
                    (root / "mnt").symlink_to("var/mnt")
                self.controller_handoff(root, success=True)
                dest = root / "run/pico4-controllers"
                self.assertEqual(list((root / "run").iterdir()), [dest])
                self.assertEqual(dest.stat().st_uid, os.geteuid())
                self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
                self.assertEqual(
                    sorted(p.name for p in dest.iterdir()), [p.name for p in inputs]
                )
                self.controller_handoff(root, success=False)
                for source, expected in zip(inputs, original, strict=True):
                    table = dest / source.name
                    self.assertTrue(stat.S_ISREG(table.lstat().st_mode))
                    self.assertEqual(table.stat().st_uid, os.geteuid())
                    self.assertEqual(stat.S_IMODE(table.stat().st_mode), 0o400)
                    self.assertFalse(table.samefile(source))
                    self.assertEqual(table.read_bytes(), expected)
                    self.assertEqual(source.read_bytes(), expected)
                    self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o400)

    def test_controller_handoff_refuses_incomplete_or_unsafe_pairs(self) -> None:
        for case in (
            "missing",
            "third",
            "short",
            "extra",
            "nonfinite",
            "empty",
            "oversize",
            "symlink",
            "parent-link",
            "hardlink",
            "fifo",
            "stale",
            "output-link",
            "run-link",
            "writable-run",
            "root-uid",
            "wrong-uid",
            "invalid-uid",
            "board",
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                first, second = self.controller_pair(root)
                dest = root / "run/pico4-controllers"
                uid = None
                if case == "missing":
                    second.unlink()
                elif case == "third":
                    second.with_name("TestControllerXX3.txt").write_bytes(
                        first.read_bytes()
                    )
                elif case == "short":
                    second.write_text("0.01 0 0\n" * 99)
                elif case == "extra":
                    second.write_bytes(second.read_bytes() + b"0")
                elif case == "nonfinite":
                    second.write_text("NaN 0 0\n" * 100)
                elif case == "empty":
                    second.write_bytes(b"")
                elif case == "oversize":
                    second.write_bytes(second.read_bytes() + b" " * 32768)
                elif case in ("symlink", "hardlink", "fifo"):
                    second.unlink()
                    if case == "symlink":
                        second.symlink_to(first.name)
                    elif case == "hardlink":
                        second.hardlink_to(first)
                    else:
                        os.mkfifo(second)
                elif case in ("parent-link", "run-link"):
                    folder = second.parent if case == "parent-link" else dest.parent
                    folder.rename(folder.with_name("other"))
                    folder.symlink_to("other")
                elif case == "stale":
                    dest.mkdir()
                elif case == "output-link":
                    dest.symlink_to("other")
                elif case == "writable-run":
                    dest.parent.chmod(0o777)
                elif case == "root-uid":
                    uid = "0"
                elif case == "wrong-uid":
                    uid = str(os.geteuid() + 1)
                elif case == "invalid-uid":
                    uid = "PRIVATE"
                elif case == "board":
                    write(root, DT, "unsupported")
                before = snapshot(root)
                self.controller_handoff(root, success=False, uid=uid)
                self.assertEqual(snapshot(root), before)

    def run_cli(self, *args: str, umask: int = -1) -> subprocess.CompletedProcess[str]:
        binary = os.environ["DSP_RUNTIME_BIN"]
        runner = os.environ.get("DSP_RUNTIME_RUNNER")
        return subprocess.run(
            [*([runner] if runner else []), binary, *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
            umask=umask,
        )

    def check(
        self, root: Path, subsystem: str = "all", *, code: int = 0
    ) -> dict[str, Any]:
        result = self.run_cli(
            "check", "--root", str(root), "--subsystem", subsystem, "--format=json"
        )
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["mode"], "read_only_check")
        self.assertEqual(report["subsystem"], subsystem)
        self.assertTrue(report["confined_synthetic_root"])
        for field in HONESTY_FLAGS:
            self.assertIs(report[field], False)
        return report

    def prepare(
        self, root: Path, output: Path | str, *, code: int = 0
    ) -> dict[str, Any]:
        result = self.run_cli(
            "prepare-sensors-root",
            "--root",
            str(root),
            "--output",
            str(output),
            "--format=json",
            umask=0o777,
        )
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        if code != 0:
            self.assertIs(report["ok"], False)
            self.assertIs(report["hardware_verified"], False)
            self.assertNotIn(str(root.parent), report["error"])
        return report

    def test_check_and_prepare_happy_paths_without_disclosing_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-ready-") as temp:
            for var_mnt in (False, True):
                root = Path(temp) / f"fixture-{var_mnt}"
                fixture(root, var_mnt=var_mnt)
                original = snapshot(root)
                report = self.check(root)
                for key in (
                    "static_requirements_met",
                    "sensors_root_preparable",
                    "operating_state_signals_active",
                ):
                    self.assertIs(report[key], True)
                self.assertNotIn("adsp_audio", self.check(root, "slpi"))
                self.assertNotIn("slpi_sensors", self.check(root, "adsp"))
                text = self.run_cli("check", "--root", str(root))
                self.assertEqual(text.returncode, 0)
                self.assertIn("[SLPI/Sensors]", text.stdout)
                self.assertIn("[ADSP/Audio]", text.stdout)
                for secret in (
                    "SENTINEL_CFG",
                    "SENTINEL_REG",
                    "SENTINEL_SAMI",
                    "65536",
                    "2.1",
                    temp,
                ):
                    self.assertNotIn(secret, json.dumps(report) + text.stdout)
                self.assertEqual(snapshot(root), original)
                out = root / "run/pico4/private/sensors-root"
                prepared = self.prepare(root, out)
                self.assertEqual(
                    (prepared["mode"], prepared["link_mode"]),
                    ("prepare_sensors_root", "relative_in_root"),
                )
                self.assertTrue(prepared["prepared"])
                self.assertFalse(prepared["vendor_data_copied"])
                for field in HONESTY_FLAGS:
                    self.assertIs(prepared[field], False)
                self.assertNotIn(temp, json.dumps(prepared))
                for directory in (out.parent, out, out / "sensors", out / "socinfo"):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                for name, value in {
                    "hw_platform": "MTP",
                    "platform_subtype": "Unknown",
                    "platform_subtype_id": "0",
                    "platform_version": "65536",
                    "machine": "KONA",
                    "soc_id": "356",
                    "revision": "2.1",
                }.items():
                    path = out / "socinfo" / name
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    self.assertEqual(path.read_text(), value + "\n")
                self.assertEqual(len(prepared["socinfo_files_written"]), 7)
                self.assertEqual(
                    set(prepared["sensor_links_created"]),
                    {
                        "sensors/config",
                        "sensors/sns_reg.conf",
                        "sensors/registry",
                        "sensors/sns_reg_version",
                    },
                )
                for relative in prepared["sensor_links_created"]:
                    path = out / relative
                    self.assertFalse(os.readlink(path).startswith("/"))
                    self.assertTrue(path.resolve(strict=True).is_relative_to(root))

    def test_prepare_rejects_wrong_board_bad_socinfo_and_unsafe_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-refuse-") as temp:
            root = Path(temp) / "fixture"
            fixture(root)
            output = root / "run/new"
            for relative, bad, reason in (
                (DT, b"qcom,sm8250-mtp\0qcom,sm8250\0", "unsupported_board"),
                (f"{SOC}/hardware_platform", b"9\n", "unsupported_hardware_values"),
                ("sys/devices/soc0/soc_id", b"999\n", "unsupported_hardware_values"),
                (f"{SOC}/platform_version", b"0.1\n", "invalid_version_format"),
                (f"{SOC}/platform_version", b"4294967296\n", "invalid_version_format"),
                ("sys/devices/soc0/revision", b"2\n", "invalid_version_format"),
                ("sys/devices/soc0/revision", b"70000.1\n", "invalid_version_format"),
                (f"{SOC}/platform_version", b"", "empty_file"),
                (f"{SOC}/platform_version", b"1" * 65, "oversized"),
            ):
                with self.subTest(relative=relative, reason=reason):
                    previous = (root / relative).read_bytes()
                    write(root, relative, bad)
                    report = self.check(root, "slpi", code=2 if relative == DT else 0)
                    self.assertFalse(report["sensors_root_preparable"])
                    self.assertIn(reason, self.prepare(root, output, code=2)["error"])
                    self.assertFalse(output.exists())
                    write(root, relative, previous)
            check = self.run_cli("check", "--root", "/" + str(root), "--format=json")
            self.assertEqual(check.returncode, 2)
            self.assertIn("Root path", json.loads(check.stdout)["error"])
            outside = Path(temp) / "outside"
            outside.mkdir()
            link(root, "run/link", str(outside))
            link(root, "run/dangling", str(outside / "missing"))
            write(root, "run/keep/file", "keep")
            writable = root / "run/writable"
            writable.mkdir(mode=0o700)
            writable.chmod(0o777)
            before = snapshot(Path(temp))
            for bad in (
                "relative",
                str(outside / "bad"),
                str(root / "run"),
                str(root / "run/link/bad"),
                str(root / "run/dangling"),
                str(root / "run/pico4/firmware/bad"),
                str(root / "run/writable/bad"),
                str(root / "run/keep"),
                str(root / "run/../bad"),
                "/" + str(output),
                "/run/pico4/host-run-from-fixture",
            ):
                with self.subTest(output=bad):
                    self.prepare(root, bad, code=2)
            self.assertEqual(snapshot(Path(temp)), before)

    def test_sensor_persist_confinement_flat_caps_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-caps-") as temp:
            root = Path(temp) / "fixture"
            fixture(root)
            os.mkfifo(root / f"{SENSORS}/config/trap.fifo")
            os.mkfifo(root / f"{ACDB}/trap.acdb")
            report = self.check(root)
            self.assertEqual(
                statuses(report, "slpi_sensors", "required_static")[
                    "slpi_sensor_config"
                ]["count"],
                1,
            )
            self.assertEqual(
                statuses(report, "adsp_audio", "required_static")[
                    "pico4_acdb_database"
                ]["count"],
                2,
            )
            sensor_file = root / f"{SENSORS}/config/icm42688.json"
            sensor_file.chmod(0o000)
            try:
                self.assertFalse(
                    self.check(root, "slpi", code=2)["sensors_root_preparable"]
                )
                self.prepare(root, root / "run/out", code=2)
            finally:
                sensor_file.chmod(0o644)
            for resource in ("registry", "sns_reg_version"):
                path = root / SENSORS / resource
                target = os.readlink(path)
                path.unlink()
                if resource == "registry":
                    write(root, "unrelated/fake.json", "{}")
                    path.symlink_to("/unrelated")
                else:
                    write(root, "replacement", "1")
                    path.symlink_to("/replacement")
                report = self.check(root, "slpi", code=2)
                self.assertEqual(
                    statuses(report, "slpi_sensors", "required_static")[
                        f"slpi_sensor_{resource}"
                    ]["status"],
                    "wrong_persist_target",
                )
                self.prepare(root, root / "run/out", code=2)
                path.unlink()
                path.symlink_to(target)
            escape = root / f"{SENSORS}/config/escape"
            escape.symlink_to("../" * 12 + "outside")
            self.assertFalse(
                self.check(root, "slpi", code=2)["sensors_root_preparable"]
            )
            self.prepare(root, root / "run/out", code=2)
            escape.unlink()
            registry = "mnt/vendor/persist/sensors/registry/registry"
            for index in range(520):
                write(root, f"{registry}/{index}.json", "{}")
            report = self.check(root, "slpi")
            self.assertEqual(
                statuses(report, "slpi_sensors", "required_static")[
                    "slpi_sensor_registry"
                ]["count"],
                521,
            )
            self.assertTrue(report["sensors_root_preparable"])
            for index in range(520, 4096):
                (root / f"{registry}/{index}.json").touch()
            for index in range(512):
                (root / f"{ACDB}/{index}.acdb").touch()
            report = self.check(root, code=2)
            self.assertEqual(
                statuses(report, "slpi_sensors", "required_static")[
                    "slpi_sensor_registry"
                ]["status"],
                "too_many_entries",
            )
            self.assertEqual(
                statuses(report, "adsp_audio", "required_static")[
                    "pico4_acdb_database"
                ]["status"],
                "too_many_entries",
            )
            self.prepare(root, root / "run/out", code=2)

    def test_audio_calibration_and_live_state_are_distinct(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-audio-") as temp:
            root = Path(temp) / "fixture"
            fixture(root)
            report = self.check(root, "adsp")
            self.assertTrue(report["adsp_audio"]["calibration_export_ready"])
            self.assertTrue(report["operating_state_signals_active"])
            (root / EXPORT).unlink()
            (root / "proc/asound/PICO4").unlink()
            (root / "mnt/vendor/persist/picoconfig/audiotype").unlink()
            for dev in (VA_MACRO_DEV, Q6_CAL_DEV):
                (root / f"{PLATFORM}/devices/{dev}/driver").unlink()
            report = self.check(root, "adsp")
            self.assertFalse(report["operating_state_signals_active"])
            conditions = statuses(report, "adsp_audio", "conditional_inputs")
            self.assertEqual(
                conditions["exported_audio_calibration_bin"]["status"],
                "not_exported_dangling_link",
            )
            self.assertEqual(
                conditions["persist_audiotype"]["status"], "absent_default_10002"
            )
            operating = statuses(report, "adsp_audio", "operating_state")
            for item in ("lpass_va_macro_binding", "q6calibration_binding"):
                self.assertEqual(operating[item]["status"], "unbound_reprobe_required")
            self.assertEqual(operating["alsa_pico4_card"]["status"], "absent")
            for malformed in (
                p4ac(version=1),
                p4ac()[:-2],
                p4ac() + b"\0",
                p4ac(mic_port=0xDEAD),
                p4ac(mic_port=0xB000),
            ):
                write(root, EXPORT, malformed)
                report = self.check(root, "adsp")
                self.assertEqual(
                    statuses(report, "adsp_audio", "conditional_inputs")[
                        "exported_audio_calibration_bin"
                    ]["status"],
                    "invalid_p4ac_file",
                )
            for raw, expected in (
                ("S0", "sami_s0_default_10002"),
                ("S1", "sami_s1_default_10002"),
                ("S2", "sami_s2_10003"),
                ("RAW_CUSTOM_TYPE", "other_default_10002"),
            ):
                write(root, "mnt/vendor/persist/picoconfig/audiotype", raw)
                report = self.check(root, "adsp")
                self.assertEqual(
                    statuses(report, "adsp_audio", "conditional_inputs")[
                        "persist_audiotype"
                    ]["status"],
                    expected,
                )
                self.assertNotIn("RAW_CUSTOM_TYPE", json.dumps(report))
            (root / f"{ACDB}/Global_cal.acdb").unlink()
            report = self.check(root, "adsp", code=2)
            self.assertEqual(
                statuses(report, "adsp_audio", "required_static")[
                    "pico4_acdb_database"
                ]["status"],
                "missing_global_gcdb",
            )

    def test_board_gate_and_bounded_recovery_precedence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-kernel-") as temp:
            root = Path(temp) / "fixture"
            fixture(root)
            real_dt = "sys/firmware/devicetree/base/compatible"
            (root / DT).rename(write(root, real_dt, b""))
            (root / "proc/device-tree").rmdir()
            link(root, "proc/device-tree", "/sys/firmware/devicetree/base")
            status = self.check(root)
            self.assertEqual(status["board_identity"], "pico_phoenix_sm8250")
            items = statuses(status, "slpi_sensors", "operating_state")
            self.assertEqual(
                items["slpi_fastrpc_node"]["status"], "present_synthetic_placeholder"
            )
            state = f"{RPROC}/remoteproc0/state"
            for raw, expected in (
                (b"", "empty_file"),
                (b"r" * 129, "oversized"),
                (b"offline\n", "offline"),
            ):
                write(root, state, raw)
                self.assertEqual(
                    statuses(
                        self.check(root, "slpi"), "slpi_sensors", "operating_state"
                    )["slpi_remoteproc_state"]["status"],
                    expected,
                )
            write(root, state, "running\n")
            sys_recovery = f"{RPROC}/remoteproc0/recovery"
            write(root, "sys/kernel/debug/remoteproc/remoteproc0/recovery", "enabled\n")
            for raw, expected in (
                (b"enabled", "enabled"),
                (b"disabled", "disabled"),
                (b"bogus", "other"),
                (b"", "empty_file"),
                (b"x" * 129, "oversized"),
                (None, "enabled"),
            ):
                if raw is None:
                    (root / sys_recovery).unlink()
                else:
                    write(root, sys_recovery, raw)
                item = statuses(
                    self.check(root, "slpi"), "slpi_sensors", "operating_state"
                )["slpi_remoteproc_recovery"]
                self.assertEqual(
                    (item["status"], item["ok"]), (expected, expected == "enabled")
                )
                expected_src = (
                    "/sys/kernel/debug/remoteproc/*/recovery"
                    if raw is None
                    else "/sys/class/remoteproc/*/recovery"
                )
                self.assertEqual(item["logical_path"], expected_src)
            (root / "proc/device-tree").unlink()
            (root / real_dt).unlink()
            report = self.check(root, "adsp")
            self.assertTrue(report["static_requirements_met"])
            self.assertFalse(report["operating_state_signals_active"])
            write(root, real_dt, b"qcom,sm8250-mtp\0qcom,sm8250\0")
            report = self.check(root, "adsp", code=2)
            self.assertFalse(report["adsp_audio"]["operating_state_active"])

    def test_audio_platform_driver_and_alsa_card_identity_refusals(self) -> None:
        def remove_any(path: Path) -> None:
            if path.is_symlink() or path.is_file() or path.exists():
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink()

        def expect_adsp_fail(
            root: Path, item_id: str, expected_status: str
        ) -> dict[str, Any]:
            report = self.check(root, "adsp")
            self.assertTrue(report["static_requirements_met"])
            self.assertFalse(report["operating_state_signals_active"])
            self.assertFalse(report["adsp_audio"]["operating_state_active"])
            item = statuses(report, "adsp_audio", "operating_state")[item_id]
            self.assertIs(item["ok"], False)
            self.assertEqual(item["status"], expected_status)
            return report

        with tempfile.TemporaryDirectory(prefix="frico-dsp-audio-id-") as temp:
            base = Path(temp) / "base"
            fixture(base)

            # Positive: card0 and non-zero card1 with matching PICO4 id and exact driver bindings.
            report = self.check(base, "adsp")
            self.assertTrue(report["operating_state_signals_active"])
            self.assertTrue(report["adsp_audio"]["operating_state_active"])
            operating = statuses(report, "adsp_audio", "operating_state")
            self.assertEqual(
                operating["lpass_va_macro_binding"]["logical_path"],
                f"/{PLATFORM}/devices/{VA_MACRO_DEV}",
            )
            self.assertEqual(
                operating["q6calibration_binding"]["logical_path"],
                f"/{PLATFORM}/devices/{Q6_CAL_DEV}",
            )
            self.assertEqual(
                operating["alsa_pico4_card"]["logical_path"], "/proc/asound/PICO4"
            )

            root_card1 = Path(temp) / "card1"
            shutil.copytree(base, root_card1, symlinks=True)
            (root_card1 / "proc/asound/PICO4").unlink()
            write(root_card1, "proc/asound/card1/id", "PICO4\n")
            link(root_card1, "proc/asound/PICO4", "card1")
            self.assertTrue(
                self.check(root_card1, "adsp")["adsp_audio"]["operating_state_active"]
            )

            # Unrelated calibration device (qcom:calibration) cannot satisfy exact Phoenix calibration device.
            root_unrel = Path(temp) / "unrelated-cal"
            shutil.copytree(base, root_unrel, symlinks=True)
            (root_unrel / f"{PLATFORM}/devices/{Q6_CAL_DEV}").unlink()
            link(
                root_unrel,
                "sys/devices/platform/soc@0/qcom:calibration/driver",
                "../../../../bus/platform/drivers/pico4-q6-calibration",
            )
            link(
                root_unrel,
                f"{PLATFORM}/devices/qcom:calibration",
                "../../../devices/platform/soc@0/qcom:calibration",
            )
            expect_adsp_fail(root_unrel, "q6calibration_binding", "device_absent")

            # Wrong drivers, unproved aliases (including q6calibration-pico4 & lpass-va-macro), and alias symlinks.
            for label, item_id, sys_dev, up, bad_driver, alias_to in (
                (
                    "cal-c-file-alias",
                    "q6calibration_binding",
                    Q6_CAL_SYS,
                    "../../../../../../../../",
                    "q6calibration-pico4",
                    None,
                ),
                (
                    "cal-symlink-alias",
                    "q6calibration_binding",
                    Q6_CAL_SYS,
                    "../../../../../../../../",
                    "q6calibration-pico4",
                    "pico4-q6-calibration",
                ),
                (
                    "va-wrong-alias",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "../../../../",
                    "lpass-va-macro",
                    None,
                ),
                (
                    "va-symlink-alias",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "../../../../",
                    "lpass-va-macro",
                    "va_macro",
                ),
            ):
                root = Path(temp) / label
                shutil.copytree(base, root, symlinks=True)
                drv_dir = root / f"{PLATFORM}/drivers/{bad_driver}"
                if alias_to is None:
                    drv_dir.mkdir(parents=True, exist_ok=True)
                else:
                    drv_dir.symlink_to(alias_to)
                link_path = root / f"{sys_dev}/driver"
                link_path.unlink()
                link_path.symlink_to(f"{up}bus/platform/drivers/{bad_driver}")
                expect_adsp_fail(root, item_id, "wrong_driver")

            # Driver directory redirected to another driver, or device symlink hijacked to unrelated device.
            root_redir = Path(temp) / "driver-redir"
            shutil.copytree(base, root_redir, symlinks=True)
            (root_redir / f"{PLATFORM}/drivers/dummy").mkdir(parents=True)
            (root_redir / f"{PLATFORM}/drivers/pico4-q6-calibration").rmdir()
            (root_redir / f"{PLATFORM}/drivers/pico4-q6-calibration").symlink_to(
                "dummy"
            )
            expect_adsp_fail(root_redir, "q6calibration_binding", "wrong_driver")

            root_hijack = Path(temp) / "device-hijack"
            shutil.copytree(base, root_hijack, symlinks=True)
            link(
                root_hijack,
                "sys/devices/platform/soc@0/unrelated.codec/driver",
                "../../../../bus/platform/drivers/va_macro",
            )
            (root_hijack / f"{PLATFORM}/devices/{VA_MACRO_DEV}").unlink()
            link(
                root_hijack,
                f"{PLATFORM}/devices/{VA_MACRO_DEV}",
                "../../../devices/platform/soc@0/unrelated.codec",
            )
            expect_adsp_fail(
                root_hijack, "lpass_va_macro_binding", "wrong_device_target"
            )

            # Fake files, fake directories, dangling driver links, and escapes on platform bindings.
            for label, item_id, sys_dev, mode, expected in (
                (
                    "va-driver-file",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "file",
                    "wrong_kind",
                ),
                (
                    "va-driver-dir",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "dir",
                    "wrong_kind",
                ),
                (
                    "va-driver-dangling",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "dangling",
                    "unbound_reprobe_required",
                ),
                (
                    "va-driver-escape",
                    "lpass_va_macro_binding",
                    VA_MACRO_SYS,
                    "escape",
                    "blocked",
                ),
                (
                    "cal-driver-escape",
                    "q6calibration_binding",
                    Q6_CAL_SYS,
                    "escape",
                    "blocked",
                ),
            ):
                root = Path(temp) / label
                shutil.copytree(base, root, symlinks=True)
                target = root / f"{sys_dev}/driver"
                target.unlink()
                if mode == "file":
                    target.write_text("va_macro\n", encoding="utf-8")
                elif mode == "dir":
                    target.mkdir()
                elif mode == "dangling":
                    target.symlink_to("../../../../bus/platform/drivers/missing_driver")
                else:
                    target.symlink_to("../" * 14 + "outside")
                expect_adsp_fail(root, item_id, expected)

            # Fake regular file at platform driver directory or device entry.
            root_drv_file = Path(temp) / "driver-regfile"
            shutil.copytree(base, root_drv_file, symlinks=True)
            (root_drv_file / f"{PLATFORM}/drivers/va_macro").rmdir()
            write(root_drv_file, f"{PLATFORM}/drivers/va_macro", "fake\n")
            expect_adsp_fail(root_drv_file, "lpass_va_macro_binding", "wrong_kind")

            # ALSA card refusals: bare dir (empty or with id), wrong target, wrong/missing/symlinked id, file, escape.
            alsa_cases = [
                (
                    "alsa-regfile",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        write(r, "proc/asound/PICO4", "PICO4\n"),
                    ),
                    "wrong_kind",
                ),
                (
                    "alsa-bare-empty-dir",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        (r / "proc/asound/PICO4").mkdir(),
                    ),
                    "wrong_card_target",
                ),
                (
                    "alsa-bare-dir-with-id",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        write(r, "proc/asound/PICO4/id", "PICO4\n"),
                    ),
                    "wrong_card_target",
                ),
                (
                    "alsa-wrong-dir-target",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        write(r, "proc/asound/fake/id", "PICO4\n"),
                        link(r, "proc/asound/PICO4", "fake"),
                    ),
                    "wrong_card_target",
                ),
                (
                    "alsa-out-of-asound-target",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        write(r, "tmp/card0/id", "PICO4\n"),
                        link(r, "proc/asound/PICO4", "/tmp/card0"),
                    ),
                    "wrong_card_target",
                ),
                (
                    "alsa-leading-zero-card",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        write(r, "proc/asound/card00/id", "PICO4\n"),
                        link(r, "proc/asound/PICO4", "card00"),
                    ),
                    "wrong_card_target",
                ),
                (
                    "alsa-dangling",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        link(r, "proc/asound/PICO4", "card9"),
                    ),
                    "dangling_symlink",
                ),
                (
                    "alsa-card-regfile",
                    lambda r: (
                        remove_any(r / "proc/asound/card0"),
                        write(r, "proc/asound/card0", "PICO4\n"),
                    ),
                    "wrong_kind",
                ),
                (
                    "alsa-missing-id",
                    lambda r: (r / "proc/asound/card0/id").unlink(),
                    "missing_card_id",
                ),
                (
                    "alsa-wrong-id",
                    lambda r: write(r, "proc/asound/card0/id", "SENTINEL_OTHER_CARD\n"),
                    "wrong_card_id",
                ),
                (
                    "alsa-padded-id",
                    lambda r: write(r, "proc/asound/card0/id", " PICO4\n"),
                    "wrong_card_id",
                ),
                (
                    "alsa-empty-id",
                    lambda r: write(r, "proc/asound/card0/id", b""),
                    "empty_file",
                ),
                (
                    "alsa-oversized-id",
                    lambda r: write(r, "proc/asound/card0/id", b"P" * 65),
                    "oversized",
                ),
                (
                    "alsa-symlink-id",
                    lambda r: (
                        (r / "proc/asound/card0/id").unlink(),
                        write(r, "tmp/fake_id", "PICO4\n"),
                        link(r, "proc/asound/card0/id", "/tmp/fake_id"),
                    ),
                    "wrong_kind",
                ),
                (
                    "alsa-escape-card",
                    lambda r: (
                        remove_any(r / "proc/asound/PICO4"),
                        link(r, "proc/asound/PICO4", "../" * 10 + "outside"),
                    ),
                    "blocked",
                ),
                (
                    "alsa-escape-id",
                    lambda r: (
                        (r / "proc/asound/card0/id").unlink(),
                        link(r, "proc/asound/card0/id", "../" * 10 + "outside"),
                    ),
                    "blocked",
                ),
            ]
            for label, mutate, expected in alsa_cases:
                root = Path(temp) / label
                shutil.copytree(base, root, symlinks=True)
                mutate(root)
                bad_report = expect_adsp_fail(root, "alsa_pico4_card", expected)
                self.assertNotIn("SENTINEL_OTHER_CARD", json.dumps(bad_report))

            # FIFO placeholders must never block and must fail closed as wrong_kind.
            fifo_cases = [
                ("fifo-alsa-link", "alsa_pico4_card", "proc/asound/PICO4"),
                ("fifo-alsa-card", "alsa_pico4_card", "proc/asound/card0"),
                ("fifo-alsa-id", "alsa_pico4_card", "proc/asound/card0/id"),
                ("fifo-va-driver", "lpass_va_macro_binding", f"{VA_MACRO_SYS}/driver"),
                (
                    "fifo-va-drvdir",
                    "lpass_va_macro_binding",
                    f"{PLATFORM}/drivers/va_macro",
                ),
                ("fifo-cal-driver", "q6calibration_binding", f"{Q6_CAL_SYS}/driver"),
                ("fifo-fastrpc-adsp", "adsp_fastrpc_node", "dev/fastrpc-adsp"),
            ]
            for label, item_id, rel in fifo_cases:
                root = Path(temp) / label
                shutil.copytree(base, root, symlinks=True)
                target = root / rel
                remove_any(target)
                os.mkfifo(target)
                expect_adsp_fail(root, item_id, "wrong_kind")


if __name__ == "__main__":
    unittest.main()
