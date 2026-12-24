# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic-only tests for standalone PICO 4 DSP/SLPI/audio runtime helper."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from frico_target import dsp_runtime
from frico_target.safety import scan_file_content_safety


@contextlib.contextmanager
def _mock_regular_stat_size(fake_size: int):
    """Rewrite st_size on regular files only (models Linux debugfs=0 and sysfs=4096)."""
    orig_lstat, orig_fstat, orig_stat = os.lstat, os.fstat, os.stat

    def _rewrite(res: os.stat_result) -> os.stat_result:
        if not stat.S_ISREG(res.st_mode):
            return res
        vals = list(res)
        vals[stat.ST_SIZE] = fake_size
        return os.stat_result(vals)

    with (
        mock.patch("os.lstat", side_effect=lambda *a, **kw: _rewrite(orig_lstat(*a, **kw))),
        mock.patch("os.fstat", side_effect=lambda *a, **kw: _rewrite(orig_fstat(*a, **kw))),
        mock.patch("os.stat", side_effect=lambda *a, **kw: _rewrite(orig_stat(*a, **kw))),
    ):
        yield


def _write(root: Path, rel: str, text: str, *, mode: int = 0o644) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _write_bytes(root: Path, rel: str, data: bytes, *, mode: int = 0o644) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    os.chmod(p, mode)
    return p


def _make_acdb(kind: bytes) -> bytes:
    return b"QCMSNDDB" + b"\x00" * 8 + kind.ljust(8, b"\x00") + struct.pack("<II", 4, 4) + b"\x00" * 4


def _make_p4ac(
    *,
    version: int = 2,
    topo: bytes = b"TOPOLOGIES-BLOB!",
    paths: tuple[tuple[int, int, bytes], ...] = ((0xB000, 1, b"\x01\x02\x03"), (0xB037, 2, b"\x04\x05\x06\x07")),
) -> bytes:
    pad4 = lambda b: b + b"\x00" * (-len(b) % 4)
    out = b"P4AC" + struct.pack("<III", version, len(topo), len(paths)) + pad4(topo)
    for port, path_id, params in paths:
        out += struct.pack("<HHIII", port, path_id, 0x20000001, 0x112FC, len(params)) + pad4(params)
    return out


def _snapshot_tree(root: Path) -> list[tuple[str, str, int]]:
    items: list[tuple[str, str, int]] = []
    for cur, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            p = Path(cur) / name
            st = os.lstat(p)
            kind = "lnk" if stat.S_ISLNK(st.st_mode) else ("dir" if stat.S_ISDIR(st.st_mode) else "reg")
            items.append((p.relative_to(root).as_posix(), kind, st.st_size if kind == "reg" else 0))
    return items


def _build_synthetic_root(
    root: Path,
    *,
    with_operating_state: bool = True,
    export_p4ac: bool = True,
    audiotype: str | None = "S2",
    steamos_var_mnt: bool = False,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel in (
        "usr/bin/hexagonrpcd",
        "usr/bin/pico4-audiocal",
        "usr/bin/pico4-imu",
        "usr/libexec/pico4/samivolume",
        "usr/libexec/pico4/micmute",
    ):
        _write(root, rel, "#!/bin/sh\nexit 0\n", mode=0o755)
    _write(root, "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf", "Syntax 4\n")
    _write(root, "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf", "SectionVerb {}\n")

    for rel, data in (
        ("usr/lib/firmware/slpi.mdt", b"SLPI"),
        ("usr/lib/firmware/slpi.b00", b"B00"),
        ("usr/lib/firmware/slpir.jsn", b"{}"),
        ("usr/lib/firmware/slpius.jsn", b"{}"),
        ("usr/lib/firmware/adsp.mdt", b"ADSP"),
        ("usr/lib/firmware/adsp.b00", b"B00"),
        ("usr/lib/firmware/adspr.jsn", b"{}"),
        ("usr/lib/firmware/adspua.jsn", b"{}"),
    ):
        _write_bytes(root, rel, data)

    persist_prefix = "var/mnt/vendor/persist" if steamos_var_mnt else "mnt/vendor/persist"
    if steamos_var_mnt:
        (root / "var/mnt").mkdir(parents=True, exist_ok=True)
        (root / "mnt").symlink_to("/var/mnt")

    _write(root, "var/lib/pico4-stock/usr/share/qcom/pico4/sensors/config/icm42688.json", '{"s":"SENTINEL_CFG"}\n')
    _write(root, "var/lib/pico4-stock/usr/share/qcom/pico4/sensors/sns_reg.conf", "version=1\n")
    _write(root, f"{persist_prefix}/sensors/registry/registry/sns_accel.json", '{"s":"SENTINEL_REG"}\n')
    _write(root, f"{persist_prefix}/sensors/registry/sns_reg_version", "1\n")
    stock_sns = root / "var/lib/pico4-stock/usr/share/qcom/pico4/sensors"
    (stock_sns / "registry").symlink_to("/mnt/vendor/persist/sensors/registry/registry")
    (stock_sns / "sns_reg_version").symlink_to("/mnt/vendor/persist/sensors/registry/sns_reg_version")

    qcom = root / "usr/share/qcom"
    qcom.mkdir(parents=True, exist_ok=True)
    (qcom / "pico4").symlink_to("/var/lib/pico4-stock/usr/share/qcom/pico4")

    _write_bytes(root, "var/lib/pico4-stock/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb", _make_acdb(b"GCDB"))
    _write_bytes(root, "var/lib/pico4-stock/usr/share/qcom/pico4-audio/dsp/adsp/capi_v2_effectcpp.so", b"CAPI")
    _write(root, "var/lib/pico4-stock/usr/share/qcom/pico4-audio/dsp/adsp/sami_audio_config.json", '{"s":"SENTINEL_SAMI"}\n')
    (qcom / "pico4-audio").symlink_to("/var/lib/pico4-stock/usr/share/qcom/pico4-audio")

    _write_bytes(root, "var/lib/pico4-stock/usr/lib/pico4-audio/acdb/Global_cal.acdb", _make_acdb(b"GCDB"))
    _write_bytes(root, "var/lib/pico4-stock/usr/lib/pico4-audio/acdb/Speaker_cal.acdb", _make_acdb(b"AVDB"))
    (root / "usr/lib").mkdir(parents=True, exist_ok=True)
    (root / "usr/lib/pico4-audio").symlink_to("/var/lib/pico4-stock/usr/lib/pico4-audio")

    if audiotype is not None:
        _write(root, f"{persist_prefix}/picoconfig/audiotype", f"{audiotype}\n")

    fw_cal = root / "usr/lib/firmware/qcom/sm8250/pico4"
    fw_cal.mkdir(parents=True, exist_ok=True)
    (fw_cal / "audio-calibration.bin").symlink_to("/run/pico4/audio-calibration.bin")
    if export_p4ac:
        _write_bytes(root, "run/pico4/audio-calibration.bin", _make_p4ac())

    _write_bytes(root, "proc/device-tree/compatible", b"pico,phoenix\x00qcom,sm8250\x00")
    _write(root, "sys/kernel/debug/qcom_socinfo/hardware_platform", "8\n")
    _write(root, "sys/kernel/debug/qcom_socinfo/hardware_platform_subtype", "0\n")
    _write(root, "sys/kernel/debug/qcom_socinfo/platform_version", "65536\n")
    _write(root, "sys/devices/soc0/soc_id", "356\n")
    _write(root, "sys/devices/soc0/revision", "2.1\n")

    _write(root, "sys/class/remoteproc/remoteproc0/name", "slpi\n")
    _write(root, "sys/class/remoteproc/remoteproc1/name", "adsp\n")
    if with_operating_state:
        _write(root, "sys/class/remoteproc/remoteproc0/state", "running\n")
        _write(root, "sys/class/remoteproc/remoteproc0/recovery", "enabled\n")
        _write(root, "sys/class/remoteproc/remoteproc1/state", "running\n")
        _write(root, "sys/class/remoteproc/remoteproc1/recovery", "enabled\n")
        _write_bytes(root, "dev/fastrpc-sdsp", b"")
        _write_bytes(root, "dev/fastrpc-adsp", b"")
        for drv, dev in (("va_macro", "3370000.codec"), ("q6calibration-pico4", "qcom:calibration")):
            (root / "sys/bus/platform/drivers" / drv).mkdir(parents=True, exist_ok=True)
            (root / "sys/bus/platform/devices" / dev).mkdir(parents=True, exist_ok=True)
            (root / "sys/bus/platform/devices" / dev / "driver").symlink_to(f"../../drivers/{drv}")
        (root / "proc/asound/PICO4").mkdir(parents=True, exist_ok=True)
    else:
        _write(root, "sys/class/remoteproc/remoteproc0/state", "offline\n")
        _write(root, "sys/class/remoteproc/remoteproc0/recovery", "enabled\n")
        _write(root, "sys/class/remoteproc/remoteproc1/state", "offline\n")
        _write(root, "sys/class/remoteproc/remoteproc1/recovery", "disabled\n")
        (root / "sys/bus/platform/devices/3370000.codec").mkdir(parents=True, exist_ok=True)
        (root / "sys/bus/platform/devices/qcom:calibration").mkdir(parents=True, exist_ok=True)


class TestPico4DspRuntime(unittest.TestCase):
    def test_happy_path_check_no_writes_no_leakage_and_relative_confined_prepare(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-happy-") as td:
            base = Path(td)
            for steamos_var_mnt in (False, True):
                root = base / f"root-varmnt-{int(steamos_var_mnt)}"
                _build_synthetic_root(root, steamos_var_mnt=steamos_var_mnt)

                before = _snapshot_tree(root)
                rep = dsp_runtime.check_dsp_runtime(root, subsystem="all")
                self.assertEqual(before, _snapshot_tree(root))
                self.assertTrue(rep["static_requirements_met"])
                self.assertTrue(rep["sensors_root_preparable"])
                self.assertTrue(rep["operating_state_signals_active"])
                self.assertFalse(rep["hardware_verified"])
                self.assertFalse(rep["live_imu_or_audio_verified"])

                blob = json.dumps(rep, sort_keys=True) + "\n" + dsp_runtime._format_check_text(rep)
                for secret in ("SENTINEL_CFG", "SENTINEL_REG", "SENTINEL_SAMI", "65536", "2.1", str(base)):
                    self.assertNotIn(secret, blob)

                out = root / "run/pico4/sensors-root"
                prep = dsp_runtime.prepare_sensors_root(out, root=root)
                self.assertTrue(prep["prepared"])
                self.assertEqual(prep["link_mode"], "relative_in_root")
                self.assertFalse(prep["vendor_data_copied"])
                self.assertFalse(prep["hardware_verified"])
                self.assertNotIn(str(base), json.dumps(prep))

                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
                expected_soc = {
                    "hw_platform": "MTP\n",
                    "platform_subtype": "Unknown\n",
                    "platform_subtype_id": "0\n",
                    "platform_version": "65536\n",
                    "machine": "KONA\n",
                    "soc_id": "356\n",
                    "revision": "2.1\n",
                }
                for fname, val in expected_soc.items():
                    fp = out / "socinfo" / fname
                    self.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600)
                    self.assertEqual(fp.read_text(encoding="utf-8"), val)

                root_real = root.resolve()
                for name, _, kind in dsp_runtime.SLPI_SENSOR_LINKS:
                    lp = out / "sensors" / name
                    raw_target = os.readlink(lp)
                    self.assertFalse(raw_target.startswith("/"), (name, raw_target))
                    self.assertNotIn(base.name, raw_target)
                    resolved = lp.resolve(strict=True)
                    self.assertTrue(root_real in resolved.parents, (name, resolved))
                    self.assertTrue(resolved.is_dir() if "dir" in kind else resolved.is_file())

    def test_persist_binding_p4ac_framing_acdb_and_state_separation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-contracts-") as td:
            base = Path(td)
            root = base / "offline"
            _build_synthetic_root(root, with_operating_state=False, export_p4ac=False, audiotype=None)

            rep = dsp_runtime.check_dsp_runtime(root, subsystem="all")
            self.assertTrue(rep["static_requirements_met"])
            self.assertFalse(rep["operating_state_signals_active"])
            cond = {i["item_id"]: i["status"] for i in rep["adsp_audio"]["conditional_inputs"]}
            op = {i["item_id"]: i["status"] for i in rep["adsp_audio"]["operating_state"]}
            self.assertEqual(cond["exported_audio_calibration_bin"], "not_exported_dangling_link")
            self.assertEqual(cond["persist_audiotype"], "absent_default_10002")
            self.assertEqual(op["lpass_va_macro_binding"], "unbound_reprobe_required")
            self.assertEqual(op["q6calibration_binding"], "unbound_reprobe_required")
            self.assertEqual(op["alsa_pico4_card"], "absent")

            # Unrelated non-persist registry or sns_reg_version MUST be rejected
            for bad_case in ("registry", "sns_reg_version"):
                r_badp = base / f"wrong-persist-{bad_case}"
                _build_synthetic_root(r_badp)
                link = r_badp / "var/lib/pico4-stock/usr/share/qcom/pico4/sensors" / bad_case
                link.unlink()
                if bad_case == "registry":
                    _write(r_badp, "usr/share/unrelated-reg/fake.json", "{}\n")
                    link.symlink_to("/usr/share/unrelated-reg")
                else:
                    _write(r_badp, "usr/share/unrelated-ver", "1\n")
                    link.symlink_to("/usr/share/unrelated-ver")
                rp = dsp_runtime.check_dsp_runtime(r_badp, subsystem="slpi")
                st_by_id = {i["item_id"]: i["status"] for i in rp["slpi_sensors"]["required_static"]}
                self.assertEqual(st_by_id[f"slpi_sensor_{bad_case}"], "wrong_persist_target")
                self.assertFalse(rp["sensors_root_preparable"])
                with self.assertRaises(dsp_runtime.DspRuntimeError):
                    dsp_runtime.prepare_sensors_root(r_badp / "run/out", root=r_badp)

            # P4AC v2 strict framing rejects truncated, trailing-junk, wrong-version, and wrong-port payloads
            for bad_bytes in (
                _make_p4ac(version=1),
                _make_p4ac()[:-2],
                _make_p4ac() + b"\x00\x00\x00\x00",
                _make_p4ac(paths=((0xB000, 1, b"\x01\x02\x03\x04"), (0xDEAD, 2, b"\x01\x02\x03\x04"))),
            ):
                _write_bytes(root, "run/pico4/audio-calibration.bin", bad_bytes)
                rc = dsp_runtime.check_dsp_runtime(root, subsystem="adsp")
                c_st = {i["item_id"]: i["status"] for i in rc["adsp_audio"]["conditional_inputs"]}
                self.assertEqual(c_st["exported_audio_calibration_bin"], "invalid_p4ac_file")

            # Missing GCDB or short ACDB fails static ADSP requirement
            (root / "var/lib/pico4-stock/usr/lib/pico4-audio/acdb/Global_cal.acdb").unlink()
            ra = dsp_runtime.check_dsp_runtime(root, subsystem="adsp")
            self.assertFalse(ra["static_requirements_met"])
            s_st = {i["item_id"]: i["status"] for i in ra["adsp_audio"]["required_static"]}
            self.assertEqual(s_st["pico4_acdb_database"], "missing_global_gcdb")

            # Audiotype fixed labels never leak raw value
            _write(root, "mnt/vendor/persist/picoconfig/audiotype", "RAW_CUSTOM_TYPE\n")
            rt = dsp_runtime.check_dsp_runtime(root, subsystem="adsp")
            self.assertNotIn("RAW_CUSTOM_TYPE", json.dumps(rt))

    def test_refuses_unknown_board_bad_socinfo_and_unsafe_paths_including_double_slash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-guard-") as td:
            base = Path(td)
            root = base / "root"
            _build_synthetic_root(root)

            # Reject leading '//' on both --root and --output
            with self.assertRaises(dsp_runtime.DspRuntimeError):
                dsp_runtime.check_dsp_runtime("//" + str(root).lstrip("/"))
            with self.assertRaises(dsp_runtime.DspRuntimeError):
                dsp_runtime.prepare_sensors_root("//" + str(root / "run/out").lstrip("/"), root=root)

            # Reject unknown board & exact mainline socinfo format violations without synthesizing
            for rel, payload, expected in (
                ("proc/device-tree/compatible", b"qcom,sm8250-mtp\x00qcom,sm8250\x00", "unsupported_board"),
                ("sys/kernel/debug/qcom_socinfo/hardware_platform", b"9\n", "unsupported_hardware_values"),
                ("sys/devices/soc0/soc_id", b"999\n", "unsupported_hardware_values"),
                ("sys/kernel/debug/qcom_socinfo/platform_version", b"0.1\n", "invalid_version_format"),
                ("sys/kernel/debug/qcom_socinfo/platform_version", b"4294967296\n", "invalid_version_format"),
                ("sys/devices/soc0/revision", b"2\n", "invalid_version_format"),
                ("sys/devices/soc0/revision", b"70000.1\n", "invalid_version_format"),
            ):
                rb = base / f"bad-{expected}-{Path(rel).name}-{len(payload)}"
                _build_synthetic_root(rb)
                _write_bytes(rb, rel, payload)
                rep = dsp_runtime.check_dsp_runtime(rb, subsystem="slpi")
                self.assertFalse(rep["sensors_root_preparable"], (rel, payload))
                with self.assertRaises(dsp_runtime.DspRuntimeError):
                    dsp_runtime.prepare_sensors_root(rb / "run/out", root=rb)
                self.assertFalse((rb / "run/out").exists())

            # Reject existing destinations, symlinked parents, '..', outside <root>/run/, and protected /run/pico4/firmware
            existing = root / "run/existing"
            existing.mkdir(parents=True)
            (existing / "keep").write_text("ok", encoding="utf-8")
            dangling = root / "run/dangling"
            dangling.symlink_to(root / "run/missing")
            alias = root / "run/alias"
            alias.symlink_to(existing)

            for bad_out in (
                "relative/out",
                f"{root}/run/a/../out",
                str(existing),
                str(dangling),
                str(alias / "sub"),
                str(root / "run"),
                str(root / "run/pico4/firmware/sub"),
                str(root / "usr/share/qcom/pico4/out"),
                str(base / "outside-root/sensors-root"),
                "/run/pico4/host-run-from-synthetic-root",
            ):
                with self.assertRaises(dsp_runtime.DspRuntimeError, msg=bad_out):
                    dsp_runtime.prepare_sensors_root(bad_out, root=root)
            self.assertEqual((existing / "keep").read_text(encoding="utf-8"), "ok")

            # Reject escaping symlink and unreadable sole file inside sensors/config
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.json").write_text("SECRET\n", encoding="utf-8")
            r_esc = base / "root-esc"
            _build_synthetic_root(r_esc)
            (r_esc / "var/lib/pico4-stock/usr/share/qcom/pico4/sensors/config/evil.json").symlink_to(
                "../../../../../../../../../../outside/secret.json"
            )
            self.assertFalse(dsp_runtime.check_dsp_runtime(r_esc, subsystem="slpi")["sensors_root_preparable"])
            with self.assertRaises(dsp_runtime.DspRuntimeError):
                dsp_runtime.prepare_sensors_root(r_esc / "run/out", root=r_esc)

            r_unr = base / "root-unreadable"
            _build_synthetic_root(r_unr)
            sole = r_unr / "var/lib/pico4-stock/usr/share/qcom/pico4/sensors/config/icm42688.json"
            os.chmod(sole, 0o000)
            try:
                self.assertFalse(dsp_runtime.check_dsp_runtime(r_unr, subsystem="slpi")["sensors_root_preparable"])
                with self.assertRaises(dsp_runtime.DspRuntimeError):
                    dsp_runtime.prepare_sensors_root(r_unr / "run/out", root=r_unr)
            finally:
                os.chmod(sole, 0o644)

    def test_standalone_cli_without_target_package_and_safety_policy_compliance(self) -> None:
        src = Path(dsp_runtime.__file__).resolve()
        raw_src = src.read_bytes()
        self.assertTrue(scan_file_content_safety("usr/libexec/frico/pico4-dsp-runtime", raw_src))
        self.assertEqual(
            scan_file_content_safety(
                "usr/libexec/frico/pico4-dsp-runtime",
                raw_src,
                allow_dsp_runtime_helper=True,
            ),
            [],
        )

        with tempfile.TemporaryDirectory(prefix="frico-dsp-cli-") as td:
            base = Path(td)
            script = base / "pico4-dsp-runtime"
            shutil.copy2(src, script)
            os.chmod(script, 0o755)
            root = base / "root"
            _build_synthetic_root(root)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"}

            p_chk = subprocess.run(
                [sys.executable, str(script), "check", "--root", str(root), "--format", "json"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_chk.returncode, 0, p_chk.stderr)
            self.assertFalse(json.loads(p_chk.stdout)["hardware_verified"])

            out = root / "run/pico4/sensors-root"
            p_prep = subprocess.run(
                [sys.executable, str(script), "prepare-sensors-root", "--root", str(root), "--output", str(out), "--format", "json"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_prep.returncode, 0, p_prep.stderr)
            self.assertEqual((out / "socinfo/hw_platform").read_text(encoding="utf-8"), "MTP\n")

            p_dup = subprocess.run(
                [sys.executable, str(script), "prepare-sensors-root", "--root", str(root), "--output", str(out), "--format", "json"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_dup.returncode, 2)

    def test_virtual_fs_stat_sizes_zero_and_page_size_for_socinfo_remoteproc_empty_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-vfs-") as td:
            base = Path(td)
            for fake_size in (0, 4096):
                # Valid payloads must succeed even when debugfs reports st_size=0 or sysfs reports st_size=4096
                r_ok = base / f"ok-{fake_size}"
                _build_synthetic_root(r_ok)
                out = r_ok / "run/pico4/sensors-root"
                with _mock_regular_stat_size(fake_size):
                    rep = dsp_runtime.check_dsp_runtime(r_ok, subsystem="all")
                    prep = dsp_runtime.prepare_sensors_root(out, root=r_ok)
                self.assertTrue(rep["static_requirements_met"], fake_size)
                self.assertTrue(rep["sensors_root_preparable"], fake_size)
                self.assertTrue(rep["operating_state_signals_active"], fake_size)
                self.assertEqual(rep["slpi_sensors"]["socinfo_status"], "matched_pico4_sm8250")
                slpi_op = {i["item_id"]: i["status"] for i in rep["slpi_sensors"]["operating_state"]}
                adsp_op = {i["item_id"]: i["status"] for i in rep["adsp_audio"]["operating_state"]}
                self.assertEqual(slpi_op["slpi_remoteproc_state"], "running")
                self.assertEqual(slpi_op["slpi_remoteproc_recovery"], "enabled")
                self.assertEqual(adsp_op["adsp_remoteproc_state"], "running")
                self.assertEqual(adsp_op["adsp_remoteproc_recovery"], "enabled")
                self.assertTrue(prep["prepared"], fake_size)
                self.assertEqual((out / "socinfo/hw_platform").read_text(encoding="utf-8"), "MTP\n")
                self.assertEqual((out / "socinfo/machine").read_text(encoding="utf-8"), "KONA\n")
                self.assertEqual((out / "socinfo/platform_version").read_text(encoding="utf-8"), "65536\n")
                self.assertEqual((out / "socinfo/revision").read_text(encoding="utf-8"), "2.1\n")

                # Truly empty files must still fail as empty_file even when st_size is mocked to 4096 (or 0)
                r_emp = base / f"empty-{fake_size}"
                _build_synthetic_root(r_emp)
                _write_bytes(r_emp, "sys/kernel/debug/qcom_socinfo/platform_version", b"")
                _write_bytes(r_emp, "sys/class/remoteproc/remoteproc0/state", b"")
                with _mock_regular_stat_size(fake_size):
                    rep_e = dsp_runtime.check_dsp_runtime(r_emp, subsystem="slpi")
                    with self.assertRaises(dsp_runtime.DspRuntimeError):
                        dsp_runtime.prepare_sensors_root(r_emp / "run/out", root=r_emp)
                self.assertEqual(rep_e["slpi_sensors"]["socinfo_status"], "empty_file")
                self.assertFalse(rep_e["sensors_root_preparable"])
                op_e = {i["item_id"]: i["status"] for i in rep_e["slpi_sensors"]["operating_state"]}
                self.assertEqual(op_e["slpi_remoteproc_state"], "empty_file")

                # Actually oversized payloads must still fail as oversized even when st_size is mocked to 0 (or 4096)
                r_big = base / f"big-{fake_size}"
                _build_synthetic_root(r_big)
                _write(r_big, "sys/devices/soc0/soc_id", "3" * 65 + "\n")
                _write(r_big, "sys/class/remoteproc/remoteproc0/state", "r" * 129 + "\n")
                with _mock_regular_stat_size(fake_size):
                    rep_b = dsp_runtime.check_dsp_runtime(r_big, subsystem="slpi")
                    with self.assertRaises(dsp_runtime.DspRuntimeError):
                        dsp_runtime.prepare_sensors_root(r_big / "run/out", root=r_big)
                self.assertEqual(rep_b["slpi_sensors"]["socinfo_status"], "oversized")
                self.assertFalse(rep_b["sensors_root_preparable"])
                op_b = {i["item_id"]: i["status"] for i in rep_b["slpi_sensors"]["operating_state"]}
                self.assertEqual(op_b["slpi_remoteproc_state"], "oversized")

    def test_flat_dir_pre_sort_cap_regular_only_open_and_fd_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-cap-") as td:
            base = Path(td)

            # Regular-file-only guard prevents opening FIFOs inside flat directories
            r_fifo = base / "fifo"
            _build_synthetic_root(r_fifo)
            sns_fifo = r_fifo / "var/lib/pico4-stock/usr/share/qcom/pico4/sensors/config/trap.fifo"
            acdb_fifo = r_fifo / "var/lib/pico4-stock/usr/lib/pico4-audio/acdb/trap.acdb"
            os.mkfifo(sns_fifo)
            os.mkfifo(acdb_fifo)
            opened: list[str] = []
            orig_open = os.open

            def _track_open(path, flags, *args, **kwargs):
                opened.append(os.fspath(path))
                return orig_open(path, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=_track_open):
                rep_f = dsp_runtime.check_dsp_runtime(r_fifo, subsystem="all")
            self.assertNotIn(str(sns_fifo), opened)
            self.assertNotIn(str(acdb_fifo), opened)
            slpi_req = {i["item_id"]: i for i in rep_f["slpi_sensors"]["required_static"]}
            adsp_req = {i["item_id"]: i for i in rep_f["adsp_audio"]["required_static"]}
            self.assertEqual(slpi_req["slpi_sensor_config"]["count"], 1)
            self.assertEqual(adsp_req["pico4_acdb_database"]["count"], 2)

            # Pre-sort cap fails closed on oversized flat dirs without enumerating past cap + 1
            r_cap = base / "cap"
            _build_synthetic_root(r_cap)
            for idx in range(8):
                _write(r_cap, f"var/lib/pico4-stock/usr/share/qcom/pico4/sensors/config/f{idx}.json", "{}\n")
                _write(r_cap, f"mnt/vendor/persist/sensors/registry/registry/r{idx}.json", "{}\n")
                _write_bytes(r_cap, f"var/lib/pico4-stock/usr/lib/pico4-audio/acdb/x{idx}.acdb", _make_acdb(b"AVDB"))
            orig_scandir = os.scandir
            yielded_counts: list[int] = []

            class _CountingScan:
                def __init__(self, path):
                    self._inner = orig_scandir(path)
                    self._count = 0

                def __enter__(self):
                    self._inner.__enter__()
                    return self

                def __exit__(self, exc_type, exc, tb):
                    yielded_counts.append(self._count)
                    return self._inner.__exit__(exc_type, exc, tb)

                def __iter__(self):
                    return self

                def __next__(self):
                    item = next(self._inner)
                    self._count += 1
                    return item

            with (
                mock.patch.object(dsp_runtime, "MAX_SCAN_ENTRIES", 3),
                mock.patch.object(dsp_runtime, "MAX_SENSOR_SCAN_ENTRIES", 3),
                mock.patch("os.scandir", side_effect=_CountingScan),
            ):
                rep_c = dsp_runtime.check_dsp_runtime(r_cap, subsystem="all")
                with self.assertRaises(dsp_runtime.DspRuntimeError):
                    dsp_runtime.prepare_sensors_root(r_cap / "run/out", root=r_cap)
            slpi_c = {i["item_id"]: i for i in rep_c["slpi_sensors"]["required_static"]}
            adsp_c = {i["item_id"]: i for i in rep_c["adsp_audio"]["required_static"]}
            self.assertEqual(slpi_c["slpi_sensor_config"]["status"], "too_many_entries")
            self.assertFalse(slpi_c["slpi_sensor_config"]["ok"])
            self.assertEqual(slpi_c["slpi_sensor_registry"]["status"], "too_many_entries")
            self.assertFalse(slpi_c["slpi_sensor_registry"]["ok"])
            self.assertFalse(rep_c["sensors_root_preparable"])
            self.assertEqual(adsp_c["pico4_acdb_database"]["status"], "too_many_entries")
            self.assertFalse(adsp_c["pico4_acdb_database"]["ok"])
            self.assertTrue(yielded_counts)
            self.assertLessEqual(max(yielded_counts), 4)

            # Realistic Qualcomm SEE sensor registry > 512 files passes under default 4096 sensor cap
            r_see = base / "see-large"
            _build_synthetic_root(r_see)
            for idx in range(520):
                _write(r_see, f"mnt/vendor/persist/sensors/registry/registry/sns_{idx:04d}.json", "{}\n")
            rep_see = dsp_runtime.check_dsp_runtime(r_see, subsystem="slpi")
            see_req = {i["item_id"]: i for i in rep_see["slpi_sensors"]["required_static"]}
            self.assertTrue(see_req["slpi_sensor_registry"]["ok"])
            self.assertEqual(see_req["slpi_sensor_registry"]["count"], 521)
            self.assertTrue(rep_see["sensors_root_preparable"])

            # File descriptor is closed even if fstat fails after open
            sample = _write(base, "sample.txt", "ok\n")
            closed_fds: list[int] = []
            orig_close = os.close

            def _track_close(fd: int) -> None:
                closed_fds.append(fd)
                orig_close(fd)

            with (
                mock.patch("os.fstat", side_effect=OSError("boom")),
                mock.patch("os.close", side_effect=_track_close),
            ):
                data, st = dsp_runtime._read_regular_bytes(sample, 64)
            self.assertIsNone(data)
            self.assertEqual(st, "unreadable")
            self.assertEqual(len(closed_fds), 1)

    def test_recovery_fallback_board_gating_s0_audiotype_and_kernel_symlink_char_nodes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-dsp-review-") as td:
            base = Path(td)

            # 1. Remoteproc recovery: prefer sysfs; never let debugfs contradict disabled/invalid sysfs; fallback only when unavailable
            for label, sysfs_val, debugfs_val, exp_st, exp_ok, exp_path in (
                ("sysfs-enabled", "enabled\n", "disabled\n", "enabled", True, "/sys/class/remoteproc/*/recovery"),
                ("sysfs-disabled-wins", "disabled\n", "enabled\n", "disabled", False, "/sys/class/remoteproc/*/recovery"),
                ("sysfs-invalid-wins", "bogus\n", "enabled\n", "other", False, "/sys/class/remoteproc/*/recovery"),
                ("sysfs-empty-wins", "", "enabled\n", "empty_file", False, "/sys/class/remoteproc/*/recovery"),
                ("sysfs-oversized-wins", "e" * 130 + "\n", "enabled\n", "oversized", False, "/sys/class/remoteproc/*/recovery"),
                ("debugfs-fallback", None, "enabled\n", "enabled", True, "/sys/kernel/debug/remoteproc/*/recovery"),
            ):
                rr = base / f"rec-{label}"
                _build_synthetic_root(rr)
                sys_rec = rr / "sys/class/remoteproc/remoteproc0/recovery"
                if sysfs_val is None:
                    sys_rec.unlink()
                else:
                    _write(rr, "sys/class/remoteproc/remoteproc0/recovery", sysfs_val)
                _write(rr, "sys/kernel/debug/remoteproc/remoteproc0/recovery", debugfs_val)
                rep = dsp_runtime.check_dsp_runtime(rr, subsystem="slpi")
                item = next(i for i in rep["slpi_sensors"]["operating_state"] if i["item_id"] == "slpi_remoteproc_recovery")
                self.assertEqual((item["status"], item["ok"], item["logical_path"]), (exp_st, exp_ok, exp_path), label)

            # 2. ADSP-only & top-level operating state must be gated on positive PICO 4 board identity
            r_offline = base / "adsp-offline-no-board"
            _build_synthetic_root(r_offline)
            (r_offline / "proc/device-tree/compatible").unlink()
            rep_off = dsp_runtime.check_dsp_runtime(r_offline, subsystem="adsp")
            self.assertTrue(rep_off["static_requirements_met"])
            self.assertFalse(rep_off["adsp_audio"]["operating_state_active"])
            self.assertFalse(rep_off["operating_state_signals_active"])
            dt_off = next(i for i in rep_off["adsp_audio"]["operating_state"] if i["item_id"] == "board_dt_compatible")
            self.assertEqual((dt_off["status"], dt_off["ok"]), ("absent", False))

            r_wrong = base / "adsp-wrong-board"
            _build_synthetic_root(r_wrong)
            _write_bytes(r_wrong, "proc/device-tree/compatible", b"qcom,sm8250-mtp\x00qcom,sm8250\x00")
            rep_wr = dsp_runtime.check_dsp_runtime(r_wrong, subsystem="adsp")
            self.assertFalse(rep_wr["static_requirements_met"])
            self.assertFalse(rep_wr["adsp_audio"]["operating_state_active"])
            self.assertFalse(rep_wr["operating_state_signals_active"])

            # 3. Documented stock S0/S1/S2 audiotype recognition
            r_aud = base / "audiotype"
            _build_synthetic_root(r_aud)
            for raw_val, exp_st in (("S0", "sami_s0_default_10002"), ("S1", "sami_s1_default_10002"), ("S2", "sami_s2_10003")):
                _write(r_aud, "mnt/vendor/persist/picoconfig/audiotype", f"{raw_val}\n")
                ra = dsp_runtime.check_dsp_runtime(r_aud, subsystem="adsp")
                at = next(i for i in ra["adsp_audio"]["conditional_inputs"] if i["item_id"] == "persist_audiotype")
                self.assertEqual((at["status"], at["ok"]), (exp_st, True), raw_val)

            # 4. Realistic in-root kernel symlinks (/proc/device-tree, /sys/class/remoteproc, /sys/bus/platform/devices) + mocked char nodes
            r_kern = base / "kernel-links"
            _build_synthetic_root(r_kern)
            shutil.rmtree(r_kern / "proc/device-tree")
            _write_bytes(r_kern, "sys/firmware/devicetree/base/compatible", b"pico,phoenix\x00qcom,sm8250\x00")
            (r_kern / "proc/device-tree").symlink_to("/sys/firmware/devicetree/base")

            shutil.rmtree(r_kern / "sys/class/remoteproc")
            (r_kern / "sys/class/remoteproc").mkdir(parents=True)
            for rp, addr, rname in (("remoteproc0", "9800000.remoteproc", "slpi"), ("remoteproc1", "17300000.remoteproc", "adsp")):
                dev_rel = f"sys/devices/platform/soc@0/{addr}/remoteproc/{rp}"
                _write(r_kern, f"{dev_rel}/name", f"{rname}\n")
                _write(r_kern, f"{dev_rel}/state", "running\n")
                _write(r_kern, f"{dev_rel}/recovery", "enabled\n")
                (r_kern / "sys/class/remoteproc" / rp).symlink_to(f"../../devices/platform/soc@0/{addr}/remoteproc/{rp}")

            shutil.rmtree(r_kern / "sys/bus/platform/devices")
            (r_kern / "sys/bus/platform/devices").mkdir(parents=True)
            for drv, dev in (("va_macro", "3370000.codec"), ("q6calibration-pico4", "qcom:calibration")):
                real_dev = r_kern / "sys/devices/platform/soc@0" / dev
                real_dev.mkdir(parents=True, exist_ok=True)
                (real_dev / "driver").symlink_to(f"../../../../bus/platform/drivers/{drv}")
                (r_kern / "sys/bus/platform/devices" / dev).symlink_to(f"../../../devices/platform/soc@0/{dev}")

            char_nodes = {str((r_kern / "dev/fastrpc-sdsp").resolve()), str((r_kern / "dev/fastrpc-adsp").resolve())}
            orig_lstat, orig_open = os.lstat, os.open
            opened_paths: list[str] = []

            def _char_lstat(path, *args, **kwargs):
                res = orig_lstat(path, *args, **kwargs)
                if os.fspath(path) in char_nodes:
                    vals = list(res)
                    vals[stat.ST_MODE] = stat.S_IFCHR | 0o660
                    return os.stat_result(vals)
                return res

            def _track_open(path, flags, *args, **kwargs):
                opened_paths.append(os.fspath(path))
                return orig_open(path, flags, *args, **kwargs)

            with mock.patch("os.lstat", side_effect=_char_lstat), mock.patch("os.open", side_effect=_track_open):
                rk = dsp_runtime.check_dsp_runtime(r_kern, subsystem="all")
            self.assertEqual(rk["board_identity"], "pico_phoenix_sm8250")
            self.assertTrue(rk["operating_state_signals_active"])
            self.assertTrue(rk["slpi_sensors"]["operating_state_active"])
            self.assertTrue(rk["adsp_audio"]["operating_state_active"])
            slpi_op = {i["item_id"]: i for i in rk["slpi_sensors"]["operating_state"]}
            adsp_op = {i["item_id"]: i for i in rk["adsp_audio"]["operating_state"]}
            self.assertEqual(slpi_op["slpi_fastrpc_node"]["status"], "present_char_device")
            self.assertEqual(adsp_op["adsp_fastrpc_node"]["status"], "present_char_device")
            self.assertEqual(slpi_op["slpi_remoteproc_recovery"]["logical_path"], "/sys/class/remoteproc/*/recovery")
            self.assertEqual(adsp_op["lpass_va_macro_binding"]["status"], "bound")
            self.assertEqual(adsp_op["q6calibration_binding"]["status"], "bound")
            for cnode in char_nodes:
                self.assertNotIn(cnode, opened_paths)


if __name__ == "__main__":
    unittest.main()
