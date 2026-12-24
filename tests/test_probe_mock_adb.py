# SPDX-License-Identifier: MIT
"""Bounded fixture tests for read-only ADB probing using a mocked adb binary."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Literal, cast
import unittest

from frico.adb import ReadOnlyAdbClient, SafetyStopError
from frico.probe import run_read_only_probe

_MOCK_ADB_SCRIPT = """#!{python}
import json
import os
import sys
import time

state_path = os.environ["FRICO_MOCK_ADB_STATE"]
log_path = os.environ["FRICO_MOCK_ADB_LOG"]

with open(state_path, "r", encoding="utf-8") as fh:
    state = json.load(fh)

args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if state.get("forbid_android_serial_env") and "ANDROID_SERIAL" in os.environ:
    sys.stderr.write("error: ANDROID_SERIAL leaked to child adb env\\n")
    raise SystemExit(98)

delay = float(state.get("delay_seconds", 0.0))
if delay > 0:
    time.sleep(delay)

if args == ["devices", "-l"]:
    if state.get("devices_fail"):
        err_msg = state.get("devices_fail_stderr", "adb server error\\n")
        sys.stderr.write(err_msg)
        raise SystemExit(int(state.get("devices_fail_rc", 1)))
    sys.stdout.write("List of devices attached\\n")
    for dev in state.get("devices", []):
        if "raw_line" in dev:
            sys.stdout.write(dev["raw_line"] + "\\n")
        else:
            meta = dev.get("devices_l_meta", "usb:1-1")
            suffix = f" {{meta}}" if meta else ""
            sys.stdout.write(f"{{dev['serial']}}\\t{{dev['state']}}{{suffix}}\\n")
    raise SystemExit(0)

if args == ["host-features"]:
    if state.get("host_features_fail"):
        sys.stderr.write("error: host-features failed\\n")
        raise SystemExit(1)
    feats = state.get("host_features", ["shell_v2", "cmd"])
    sys.stdout.write(",".join(feats) + "\\n")
    raise SystemExit(0)

if args == ["-d", "get-serialno"]:
    usb_serials = [
        d["serial"]
        for d in state.get("devices", [])
        if d.get("is_usb_for_dash_d", False) and d.get("state") == "device"
    ]
    if len(usb_serials) == 1:
        sys.stdout.write(usb_serials[0] + "\\n")
        raise SystemExit(0)
    sys.stderr.write("error: more than one device/emulator or no usb device\\n")
    raise SystemExit(1)

if len(args) >= 3 and args[0] == "-s":
    serial = args[1]
    cmd = args[2:]
    dev_map = {{d["serial"]: d for d in state.get("devices", [])}}
    dev = dev_map.get(serial)
    if not dev:
        sys.stderr.write("error: device not found\\n")
        raise SystemExit(1)

    if cmd == ["get-state"]:
        if dev.get("get_state_fail"):
            sys.stdout.write(dev.get("get_state_stdout", ""))
            sys.stderr.write(dev.get("get_state_stderr", "error: device offline\\n"))
            raise SystemExit(1)
        sys.stdout.write(dev.get("get_state", dev["state"]) + "\\n")
        raise SystemExit(0)

    if cmd == ["get-devpath"]:
        if dev.get("get_devpath_fail"):
            sys.stderr.write("error: get-devpath failed\\n")
            raise SystemExit(1)
        sys.stdout.write(dev.get("devpath", "usb:1-1") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "getprop":
        val = dev.get("props", {{}}).get(cmd[2], "")
        sys.stdout.write(val + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "uname":
        val = dev.get("uname", {{}}).get(cmd[2], "")
        sys.stdout.write(val + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "cat":
        proc_entry = dev.get("proc", {{}}).get(cmd[2])
        if proc_entry is None:
            sys.stderr.write("cat: No such file or directory\\n")
            raise SystemExit(1)
        if proc_entry == "__PERMISSION_DENIED__":
            sys.stderr.write("cat: Permission denied\\n")
            raise SystemExit(1)
        if isinstance(proc_entry, list):
            sys.stdout.buffer.write(bytes(proc_entry))
        else:
            sys.stdout.write(str(proc_entry))
        raise SystemExit(0)

sys.stderr.write(f"unexpected adb command: {{args}}\\n")
raise SystemExit(99)
"""


def _pico4_device_fixture(serial: str = "PA8110FIXTURE01") -> dict[str, Any]:
    return {
        "serial": serial,
        "state": "device",
        "props": {
            "ro.product.manufacturer": "Pico",
            "ro.product.brand": "Pico",
            "ro.product.model": "PICO 4",
            "ro.product.device": "phoenix",
            "ro.product.name": "phoenix",
            "ro.hardware": "qcom",
            "ro.board.platform": "kona",
            "ro.boot.hardware": "qcom",
            "ro.product.cpu.abi": "arm64-v8a",
            "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
            "ro.build.version.release": "10",
            "ro.build.version.sdk": "29",
            "ro.build.type": "user",
            "ro.build.tags": "release-keys",
            "ro.build.display.id": "5.11.2.S",
            "ro.boot.verifiedbootstate": "green",
            "ro.boot.flash.locked": "1",
            "ro.boot.vbmeta.device_state": "locked",
            "ro.boot.slot_suffix": "_a",
            "ro.boot.dynamic_partitions": "true",
            "ro.build.ab_update": "true",
            "ro.crypto.state": "encrypted",
            "sys.oem_unlock_allowed": "0",
        },
        "uname": {
            "-r": "4.19.81-perf+",
            "-m": "aarch64",
        },
        "proc": {
            "/proc/meminfo": "MemTotal:        7912448 kB\nMemFree: 100000 kB\n",
            "/proc/device-tree/compatible": list(
                b"pico,phoenix\x00qcom,sxr2130p\x00qcom,sm8250\x00"
            ),
            "/proc/device-tree/model": "Qualcomm Technologies, Inc. SXR2130P PICO 4\x00",
        },
    }


class MockAdbProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="frico-mock-adb-")
        root = Path(self._tmpdir.name)
        self.adb_bin = root / "mock-adb"
        self.state_file = root / "state.json"
        self.log_file = root / "invocations.jsonl"

        self.adb_bin.write_text(
            _MOCK_ADB_SCRIPT.format(python=sys.executable), encoding="utf-8"
        )
        self.adb_bin.chmod(0o755)
        self._old_env = {
            "FRICO_MOCK_ADB_STATE": os.environ.get("FRICO_MOCK_ADB_STATE"),
            "FRICO_MOCK_ADB_LOG": os.environ.get("FRICO_MOCK_ADB_LOG"),
        }
        os.environ["FRICO_MOCK_ADB_STATE"] = str(self.state_file)
        os.environ["FRICO_MOCK_ADB_LOG"] = str(self.log_file)

    def tearDown(self) -> None:
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmpdir.cleanup()

    def _write_state(self, state: dict[str, Any]) -> None:
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        if self.log_file.exists():
            self.log_file.unlink()

    def _read_invocations(self) -> list[list[str]]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_pico4_happy_path_is_read_only_and_redacts_serial(self) -> None:
        serial = "PA8110SECRET9876"
        dev = _pico4_device_fixture(serial)
        # Inject accidental sensitive strings into a device property to verify scrubbing.
        dev["props"]["ro.build.display.id"] = (
            f"5.11.2 {serial} 10.0.0.5 aa:bb:cc:dd:ee:ff"
        )
        self._write_state({"devices": [dev]})

        report = run_read_only_probe(serial, adb_bin=str(self.adb_bin), timeout=5.0)
        serialized = json.dumps(report)

        self.assertEqual(report["identity"]["status"], "confirmed_pico4_candidate")
        self.assertTrue(report["identity"]["allowed"])
        self.assertEqual(report["runtime_observed"]["kernel_release"], "4.19.81-perf+")
        self.assertEqual(report["runtime_observed"]["machine_arch"], "aarch64")
        self.assertEqual(report["runtime_observed"]["mem_total_mib"], 7727)
        self.assertEqual(
            report["runtime_observed"]["device_tree"]["compatible"],
            ["pico,phoenix", "qcom,sxr2130p", "qcom,sm8250"],
        )

        # Zero leak guarantees: raw serial, IP, and MAC must not exist anywhere in JSON.
        self.assertNotIn(serial, serialized)
        self.assertNotIn("10.0.0.5", serialized)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", serialized)

        # Verify ONLY safe read-only commands were invoked.
        invocations = self._read_invocations()
        self.assertGreater(len(invocations), 5)
        forbidden = {
            "root",
            "remount",
            "reboot",
            "push",
            "install",
            "su",
            "fastboot",
            "ro.serialno",
        }
        for argv in invocations:
            for token in argv:
                self.assertNotIn(
                    token, forbidden, f"Forbidden command token invoked: {argv}"
                )

    def test_device_tree_permission_denied_handled_without_escalation(self) -> None:
        serial = "PA8110UNPRIV01"
        dev = _pico4_device_fixture(serial)
        dev["proc"]["/proc/device-tree/compatible"] = "__PERMISSION_DENIED__"
        dev["proc"]["/proc/device-tree/model"] = "__PERMISSION_DENIED__"
        self._write_state({"devices": [dev]})

        report = run_read_only_probe(serial, adb_bin=str(self.adb_bin))
        dt = report["runtime_observed"]["device_tree"]
        self.assertEqual(dt["compatible_status"], "permission_denied")
        self.assertEqual(dt["compatible"], [])
        self.assertEqual(dt["model_status"], "permission_denied")
        self.assertIsNone(dt["model"])

    def test_no_auto_select_when_explicit_serial_missing(self) -> None:
        self._write_state({"devices": [_pico4_device_fixture("PA8110ATTACHED")]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("PA8110DIFFERENT", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "TARGET_NOT_FOUND")
        self.assertEqual(self._read_invocations(), [["devices", "-l"]])

    def test_refuses_unauthorized_offline_recovery_and_duplicate_targets(self) -> None:
        for bad_state in (
            "unauthorized",
            "offline",
            "recovery",
            "sideload",
            "bootloader",
        ):
            with self.subTest(state=bad_state):
                dev = _pico4_device_fixture("PA8110STATE01")
                dev["state"] = bad_state
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx:
                    run_read_only_probe("PA8110STATE01", adb_bin=str(self.adb_bin))
                self.assertEqual(ctx.exception.code, "UNSAFE_TARGET_STATE")
                self.assertEqual(self._read_invocations(), [["devices", "-l"]])

        # Duplicate serial entry must fail closed.
        dev = _pico4_device_fixture("PA8110DUP01")
        self._write_state({"devices": [dev, dev]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("PA8110DUP01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "AMBIGUOUS_DUPLICATE_TARGET")

    def test_refuses_non_pico_phone_and_stops_before_boot_or_proc_reads(self) -> None:
        serial = "PIXEL9SECRET01"
        phone = {
            "serial": serial,
            "state": "device",
            "props": {
                "ro.product.manufacturer": "Google",
                "ro.product.brand": "google",
                "ro.product.model": "Pixel 9",
                "ro.product.device": "tokay",
                "ro.board.platform": "tensor",
                "ro.product.cpu.abi": "arm64-v8a",
            },
        }
        self._write_state({"devices": [phone]})

        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe(serial, adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "IDENTITY_STOP_NON_PICO_DEVICE")
        self.assertNotIn(serial, json.dumps(ctx.exception.to_dict()))

        # Must NOT have queried boot props, uname, or /proc after identity rejection.
        invocations = self._read_invocations()
        for argv in invocations:
            self.assertNotIn("uname", argv)
            self.assertNotIn("cat", argv)
            self.assertNotIn("ro.boot.flash.locked", argv)

    def test_refuses_pico_sibling_variants_and_ambiguous_devices(self) -> None:
        cases = [
            ("PICO 4 Ultra", "sxr2230", "IDENTITY_STOP_PICO_OTHER_VARIANT"),
            ("PICO 4 Enterprise", "kona", "IDENTITY_STOP_PICO_OTHER_VARIANT"),
            ("PICO 4E", "kona", "IDENTITY_STOP_PICO_OTHER_VARIANT"),
            ("PICO 4 Pro", "kona", "IDENTITY_STOP_PICO_OTHER_VARIANT"),
            ("PICO Neo 3", "kona", "IDENTITY_STOP_PICO_OTHER_VARIANT"),
        ]
        for model, platform, expected_code in cases:
            with self.subTest(model=model):
                dev = _pico4_device_fixture("PA8110VARIANT")
                dev["props"]["ro.product.model"] = model
                dev["props"]["ro.board.platform"] = platform
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx:
                    run_read_only_probe("PA8110VARIANT", adb_bin=str(self.adb_bin))
                self.assertEqual(ctx.exception.code, expected_code)

        # Ambiguous / empty identity properties must fail closed.
        empty_dev = {"serial": "EMPTYDEV01", "state": "device", "props": {}}
        self._write_state({"devices": [empty_dev]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("EMPTYDEV01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "IDENTITY_STOP_UNVERIFIED_IDENTITY")

        # Conflicting SoC platform on a device claiming PICO 4 must fail closed.
        soc_mismatch = _pico4_device_fixture("SOCMISMATCH01")
        soc_mismatch["props"]["ro.board.platform"] = "sm8650"
        self._write_state({"devices": [soc_mismatch]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("SOCMISMATCH01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "IDENTITY_STOP_PICO_OTHER_VARIANT")

    def test_timeout_and_direct_client_allowlist_enforcement(self) -> None:
        self._write_state(
            {"devices": [_pico4_device_fixture("PA8110SLOW")], "delay_seconds": 0.6}
        )
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("PA8110SLOW", adb_bin=str(self.adb_bin), timeout=0.15)
        self.assertEqual(ctx.exception.code, "ADB_TIMEOUT")

        client = ReadOnlyAdbClient(adb_bin=str(self.adb_bin), timeout=2.0)
        with self.assertRaises(SafetyStopError) as ctx_prop:
            client.read_allowed_prop("PA8110SLOW", "ro.serialno")
        self.assertEqual(ctx_prop.exception.code, "DISALLOWED_PROPERTY")

        # Bypass the literal annotations to exercise the runtime allowlist.
        with self.assertRaises(SafetyStopError) as ctx_uname:
            client.read_uname("PA8110SLOW", cast('Literal["-r", "-m"]', "-a"))
        self.assertEqual(ctx_uname.exception.code, "DISALLOWED_UNAME_FLAG")

        with self.assertRaises(SafetyStopError) as ctx_proc:
            client.read_proc_bytes(
                "PA8110SLOW",
                cast(
                    'Literal["/proc/meminfo", "/proc/device-tree/compatible", "/proc/device-tree/model"]',
                    "/proc/cmdline",
                ),
            )
        self.assertEqual(ctx_proc.exception.code, "DISALLOWED_PROC_PATH")

        with self.assertRaises(SafetyStopError) as ctx_bin:
            ReadOnlyAdbClient(adb_bin="/nonexistent/adb/path")
        self.assertEqual(ctx_bin.exception.code, "ADB_NOT_EXECUTABLE")

    def test_rejects_model_as_own_vendor_proof_and_conflicting_identity_fields(
        self,
    ) -> None:
        # Defect (1): other manufacturer + model='PICO 4' + arm64-v8a MUST fail closed.
        spoofed = {
            "serial": "SPOOF0001",
            "state": "device",
            "props": {
                "ro.product.manufacturer": "Acme",
                "ro.product.model": "PICO 4",
                "ro.product.cpu.abi": "arm64-v8a",
            },
        }
        self._write_state({"devices": [spoofed]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe("SPOOF0001", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "IDENTITY_STOP_NON_PICO_DEVICE")

        # Missing manufacturer/brand + model='PICO 4' cannot prove vendor.
        no_vendor = {
            "serial": "NOVEND001",
            "state": "device",
            "props": {
                "ro.product.model": "PICO 4",
                "ro.product.device": "phoenix",
                "ro.board.platform": "kona",
                "ro.product.cpu.abi": "arm64-v8a",
            },
        }
        self._write_state({"devices": [no_vendor]})
        with self.assertRaises(SafetyStopError) as ctx_nv:
            run_read_only_probe("NOVEND001", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_nv.exception.code, "IDENTITY_STOP_UNVERIFIED_IDENTITY")

        # Conflicting vendor fields (Google manufacturer + Pico brand, or Pico + Other brand).
        for mfg, brand in (
            ("Google", "Pico"),
            ("Pico", "OtherCorp"),
            ("OtherCorp", "Pico"),
        ):
            with self.subTest(mfg=mfg, brand=brand):
                dev = _pico4_device_fixture("CONFLICT01")
                dev["props"]["ro.product.manufacturer"] = mfg
                dev["props"]["ro.product.brand"] = brand
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx_c:
                    run_read_only_probe("CONFLICT01", adb_bin=str(self.adb_bin))
                self.assertEqual(ctx_c.exception.code, "IDENTITY_STOP_NON_PICO_DEVICE")

        # Ambiguous variants and conflicting boot.hardware / platform.
        for bad_model in (
            "PICO 4 SE",
            "PICO 4S",
            "PICO 4 Plus",
            "PICO 4 Lite",
            "PICO 4 Custom",
        ):
            with self.subTest(bad_model=bad_model):
                dev = _pico4_device_fixture("AMBIGVAR01")
                dev["props"]["ro.product.model"] = bad_model
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx_v:
                    run_read_only_probe("AMBIGVAR01", adb_bin=str(self.adb_bin))
                self.assertEqual(
                    ctx_v.exception.code, "IDENTITY_STOP_PICO_OTHER_VARIANT"
                )

        # ABI / abilist / runtime uname -m mismatches must fail closed.
        abi_cases = [
            {
                "ro.product.cpu.abi": "armeabi-v7a",
                "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
            },
            {
                "ro.product.cpu.abi": "arm64-v8a",
                "ro.product.cpu.abilist": "x86_64,arm64-v8a",
            },
            {
                "ro.product.cpu.abi": "arm64-v8a",
                "ro.product.cpu.abilist": "armeabi-v7a,arm64-v8a",
            },
            {"ro.boot.hardware": "ranchu"},
        ]
        for overrides in abi_cases:
            with self.subTest(overrides=overrides):
                dev = _pico4_device_fixture("ABIMISMATCH01")
                dev["props"].update(overrides)
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx_a:
                    run_read_only_probe("ABIMISMATCH01", adb_bin=str(self.adb_bin))
                self.assertIn(
                    ctx_a.exception.code,
                    (
                        "IDENTITY_STOP_NON_PICO_DEVICE",
                        "IDENTITY_STOP_PICO_OTHER_VARIANT",
                    ),
                )

        # Runtime uname -m mismatch (e.g., x86_64 or aarch64_be despite arm64-v8a prop).
        for bad_arch in ("x86_64", "aarch64_be", "armv7l"):
            with self.subTest(bad_arch=bad_arch):
                dev = _pico4_device_fixture("ARCHMISMATCH01")
                dev["uname"]["-m"] = bad_arch
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx_m:
                    run_read_only_probe("ARCHMISMATCH01", adb_bin=str(self.adb_bin))
                self.assertEqual(ctx_m.exception.code, "IDENTITY_STOP_NON_PICO_DEVICE")

    def test_physical_usb_transport_enforcement_and_libusb_evidence(self) -> None:
        # Wireless mDNS and emulator serials are refused before any device readings.
        for bad_serial in (
            "emulator-5554",
            "adb-PA8110SECRET-abc123._adb-tls-connect._tcp",
            "192.168.1.50:5555",
        ):
            with self.subTest(bad_serial=bad_serial):
                dev = _pico4_device_fixture(bad_serial)
                dev["devices_l_meta"] = (
                    "product:phoenix model:PICO_4 device:phoenix transport_id:2"
                )
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx:
                    run_read_only_probe(bad_serial, adb_bin=str(self.adb_bin))
                self.assertEqual(ctx.exception.code, "INVALID_SERIAL_SELECTOR")
                self.assertEqual(self._read_invocations(), [])

        # Entry lacking usb: prefix and lacking supporting get-devpath/libusb proof must fail closed.
        unverified = _pico4_device_fixture("UNVERIFIED01")
        unverified["devices_l_meta"] = (
            "product:phoenix model:PICO_4 device:phoenix transport_id:3"
        )
        unverified["devpath"] = "unknown"
        self._write_state({"devices": [unverified]})
        with self.assertRaises(SafetyStopError) as ctx_u:
            run_read_only_probe("UNVERIFIED01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_u.exception.code, "UNVERIFIED_USB_TRANSPORT")
        for argv in self._read_invocations():
            self.assertNotIn("shell", argv)

        # Libusb case 1: bare bus-port token in `devices -l` confirmed by `get-devpath`.
        libusb_bare = _pico4_device_fixture("PA8110LIBUSB01")
        libusb_bare["devices_l_meta"] = (
            "1-2.3 product:phoenix model:PICO_4 device:phoenix transport_id:4"
        )
        libusb_bare["devpath"] = "1-2.3"
        self._write_state({"devices": [libusb_bare]})
        report_bare = run_read_only_probe("PA8110LIBUSB01", adb_bin=str(self.adb_bin))
        self.assertEqual(report_bare["identity"]["status"], "confirmed_pico4_candidate")
        self.assertNotIn("PA8110LIBUSB01", json.dumps(report_bare))
        self.assertNotIn("1-2.3", json.dumps(report_bare))

        # Libusb case 2: `devices -l` omits devpath completely, confirmed by `get-devpath`.
        libusb_no_meta = _pico4_device_fixture("PA8110LIBUSB02")
        libusb_no_meta["devices_l_meta"] = (
            "product:phoenix model:PICO_4 device:phoenix transport_id:5"
        )
        libusb_no_meta["devpath"] = "usb:2-1.4"
        self._write_state({"devices": [libusb_no_meta]})
        report_nometa = run_read_only_probe("PA8110LIBUSB02", adb_bin=str(self.adb_bin))
        self.assertEqual(
            report_nometa["identity"]["status"], "confirmed_pico4_candidate"
        )
        self.assertNotIn("PA8110LIBUSB02", json.dumps(report_nometa))
        self.assertNotIn("2-1.4", json.dumps(report_nometa))

        # Libusb case 3: both `devices -l` and `get-devpath` omit path, confirmed by host-features=libusb + `-d`.
        libusb_fallback = _pico4_device_fixture("PA8110LIBUSB03")
        libusb_fallback["devices_l_meta"] = (
            "product:phoenix model:PICO_4 device:phoenix transport_id:6"
        )
        libusb_fallback["devpath"] = "unknown"
        libusb_fallback["is_usb_for_dash_d"] = True
        self._write_state(
            {"devices": [libusb_fallback], "host_features": ["shell_v2", "libusb"]}
        )
        report_fb = run_read_only_probe("PA8110LIBUSB03", adb_bin=str(self.adb_bin))
        self.assertEqual(report_fb["identity"]["status"], "confirmed_pico4_candidate")
        self.assertNotIn("PA8110LIBUSB03", json.dumps(report_fb))

        # Libusb mismatch: bare bus-port conflicts with `get-devpath` -> fail closed.
        libusb_conflict = _pico4_device_fixture("PA8110LIBUSB04")
        libusb_conflict["devices_l_meta"] = "1-2.3 product:phoenix"
        libusb_conflict["devpath"] = "usb:9-9"
        self._write_state({"devices": [libusb_conflict]})
        with self.assertRaises(SafetyStopError) as ctx_lc:
            run_read_only_probe("PA8110LIBUSB04", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_lc.exception.code, "UNVERIFIED_USB_TRANSPORT")

    def test_adb_errors_never_echo_stderr_stdout_or_arbitrary_state(self) -> None:
        # Defect (2): list_devices failure with stderr mentioning a serial must NOT leak it.
        self._write_state(
            {
                "devices_fail": True,
                "devices_fail_stderr": "error: device SAMPLE0001 gone\n",
            }
        )
        with self.assertRaises(SafetyStopError) as ctx_list:
            run_read_only_probe("PA8110OTHER", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_list.exception.code, "ADB_LIST_FAILED")
        err_blob = (
            json.dumps(ctx_list.exception.to_dict()) + " " + str(ctx_list.exception)
        )
        self.assertNotIn("SAMPLE0001", err_blob)
        self.assertNotIn("gone", err_blob)

        # Arbitrary unexpected ADB state must NOT be echoed into reason or details.
        weird = _pico4_device_fixture("PA8110WEIRD01")
        weird["state"] = "state_SAMPLE0002_secret"
        self._write_state({"devices": [weird]})
        with self.assertRaises(SafetyStopError) as ctx_st:
            run_read_only_probe("PA8110WEIRD01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_st.exception.code, "UNSAFE_TARGET_STATE")
        st_blob = json.dumps(ctx_st.exception.to_dict()) + " " + str(ctx_st.exception)
        self.assertNotIn("SAMPLE0002", st_blob)
        self.assertNotIn("PA8110WEIRD01", st_blob)

        # Failed `adb get-state` stdout/stderr must NOT be echoed.
        recheck = _pico4_device_fixture("PA8110RECHECK01")
        recheck["get_state_fail"] = True
        recheck["get_state_stdout"] = "error: device SAMPLE0003 offline\n"
        self._write_state({"devices": [recheck]})
        with self.assertRaises(SafetyStopError) as ctx_rc:
            run_read_only_probe("PA8110RECHECK01", adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_rc.exception.code, "TARGET_STATE_RECHECK_FAILED")
        rc_blob = json.dumps(ctx_rc.exception.to_dict()) + " " + str(ctx_rc.exception)
        self.assertNotIn("SAMPLE0003", rc_blob)
        self.assertNotIn("PA8110RECHECK01", rc_blob)

    def test_explicit_usb_single_device_selection_and_ambiguity_stops(self) -> None:
        # Defect (5): --usb succeeds for one verified physical USB PICO 4 (even alongside emulator/mDNS).
        secret_serial = "PA8110USBAUTO99"
        headset = _pico4_device_fixture(secret_serial)
        emu = {
            "serial": "emulator-5554",
            "state": "device",
            "devices_l_meta": "product:sdk_gphone64_x86_64 transport_id:9",
        }
        mdns = {
            "serial": "adb-PHONE01-abc._adb-tls-connect._tcp",
            "state": "device",
            "devices_l_meta": "product:tokay transport_id:10",
        }
        self._write_state({"devices": [emu, mdns, headset]})
        report = run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        serialized = json.dumps(report)
        self.assertEqual(report["identity"]["status"], "confirmed_pico4_candidate")
        self.assertEqual(report["target_selection"], "explicit_usb_verified_redacted")
        self.assertNotIn(secret_serial, serialized)
        self.assertNotIn("usb:1-1", serialized)

        # --usb with zero USB devices (empty or only non-USB) stops cleanly.
        for non_usb_only in ([], [emu, mdns]):
            with self.subTest(count=len(non_usb_only)):
                self._write_state({"devices": non_usb_only})
                with self.assertRaises(SafetyStopError) as ctx_none:
                    run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
                self.assertEqual(ctx_none.exception.code, "NO_USB_TARGET_FOUND")

        # --usb with multiple USB devices (even if one is unauthorized) stops on ambiguity.
        second_usb = _pico4_device_fixture("PA8110SECOND02")
        second_usb["state"] = "unauthorized"
        second_usb["devices_l_meta"] = "usb:1-2"
        self._write_state({"devices": [headset, second_usb]})
        with self.assertRaises(SafetyStopError) as ctx_ambig:
            run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_ambig.exception.code, "AMBIGUOUS_USB_TARGETS")
        self.assertNotIn(secret_serial, json.dumps(ctx_ambig.exception.to_dict()))
        self.assertNotIn("PA8110SECOND02", json.dumps(ctx_ambig.exception.to_dict()))

        # --usb with one `no permissions` USB device stops with UNSAFE_TARGET_STATE.
        noperm = {
            "serial": "????????????",
            "state": "no permissions",
            "raw_line": "????????????\tno permissions (udev rules); usb:1-3 transport_id:7",
        }
        self._write_state({"devices": [noperm]})
        with self.assertRaises(SafetyStopError) as ctx_np:
            run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_np.exception.code, "UNSAFE_TARGET_STATE")
        self.assertIn("udev", ctx_np.exception.remediation.lower())

        # Conflicting or missing selector combinations fail closed.
        with self.assertRaises(SafetyStopError) as ctx_both:
            run_read_only_probe("PA8110BOTH", usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_both.exception.code, "CONFLICTING_TARGET_SELECTORS")

        with self.assertRaises(SafetyStopError) as ctx_neither:
            run_read_only_probe(adb_bin=str(self.adb_bin))
        self.assertEqual(ctx_neither.exception.code, "MISSING_TARGET_SELECTOR")

    def test_stock_a8110_support_and_codename_cannot_override_bad_model(self) -> None:
        # Stock A8110 as model/device/name WITHOUT "phoenix" must be accepted when vendor/ABI/platform suffice.
        a8110_no_phoenix = _pico4_device_fixture("PA8110ONLY01")
        a8110_no_phoenix["props"]["ro.product.model"] = "A8110"
        a8110_no_phoenix["props"]["ro.product.device"] = "A8110"
        a8110_no_phoenix["props"]["ro.product.name"] = "A8110"
        a8110_no_phoenix["proc"]["/proc/device-tree/compatible"] = list(
            b"qcom,kona-mtp\x00qcom,kona\x00"
        )
        a8110_no_phoenix["proc"]["/proc/device-tree/model"] = (
            "Qualcomm Technologies, Inc. Kona MTP\x00"
        )
        self._write_state({"devices": [a8110_no_phoenix]})
        report_a8110 = run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(
            report_a8110["identity"]["status"], "confirmed_pico4_candidate"
        )
        self.assertIn("model:a8110", report_a8110["identity"]["matched_signals"])
        self.assertIn("Enterprise", report_a8110["identity"]["reason"])
        self.assertNotIn("PA8110ONLY01", json.dumps(report_a8110))

        # Observed real stock PICO 4 strings (A8110 / PICOA8110 / Phoenix_ovs / qcom,kona-mtp) under libusb.
        stock_global = _pico4_device_fixture("PA8110GLOBAL01")
        stock_global["devices_l_meta"] = (
            "1-2.3 product:Phoenix_ovs model:A8110 device:PICOA8110 transport_id:4"
        )
        stock_global["devpath"] = "1-2.3"
        stock_global["props"]["ro.product.model"] = "A8110"
        stock_global["props"]["ro.product.device"] = "PICOA8110"
        stock_global["props"]["ro.product.name"] = "Phoenix_ovs"
        stock_global["proc"]["/proc/device-tree/compatible"] = list(
            b"qcom,kona-mtp\x00"
        )
        stock_global["proc"]["/proc/device-tree/model"] = (
            "Qualcomm Technologies, Inc. Kona MTP\x00"
        )
        self._write_state({"devices": [stock_global]})
        report_stock = run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(
            report_stock["identity"]["status"], "confirmed_pico4_candidate"
        )
        self.assertIn("model:a8110", report_stock["identity"]["matched_signals"])
        self.assertIn("codename:phoenix", report_stock["identity"]["matched_signals"])
        self.assertNotIn("PA8110GLOBAL01", json.dumps(report_stock))
        self.assertNotIn("1-2.3", json.dumps(report_stock))

        # Codename `phoenix` MUST NOT override unrelated/unknown models (e.g. A9210 or arbitrary model).
        bad_with_phoenix = [
            {
                "ro.product.model": "A9210",
                "ro.product.device": "phoenix",
                "ro.product.name": "phoenix",
            },
            {
                "ro.product.model": "UnknownHeadset99",
                "ro.product.device": "phoenix",
                "ro.product.name": "phoenix",
            },
            {
                "ro.product.model": "A8110-E",
                "ro.product.device": "PICOA8110",
                "ro.product.name": "Phoenix",
            },
            {
                "ro.product.model": "A8110",
                "ro.product.device": "UnknownBoard42",
                "ro.product.name": "Phoenix",
            },
            {
                "ro.product.model": "A8110",
                "ro.product.device": "PICOA8110",
                "ro.product.name": "Phoenix_unknown",
            },
        ]
        for overrides in bad_with_phoenix:
            with self.subTest(overrides=overrides):
                dev = _pico4_device_fixture("PA8110BADMODEL")
                dev["props"].update(overrides)
                self._write_state({"devices": [dev]})
                with self.assertRaises(SafetyStopError) as ctx_bad:
                    run_read_only_probe("PA8110BADMODEL", adb_bin=str(self.adb_bin))
                self.assertEqual(
                    ctx_bad.exception.code, "IDENTITY_STOP_PICO_OTHER_VARIANT"
                )
                # Must not echo raw unknown model/device/name strings in stop payload.
                stop_blob = (
                    json.dumps(ctx_bad.exception.to_dict())
                    + " "
                    + str(ctx_bad.exception)
                )
                for raw_val in overrides.values():
                    if raw_val not in ("phoenix", "Phoenix", "PICOA8110", "A8110"):
                        self.assertNotIn(raw_val, stop_blob)

    def test_non_target_stop_omits_raw_unknown_product_strings(self) -> None:
        unknown_target = {
            "serial": "SECRETNONPICO99",
            "state": "device",
            "props": {
                "ro.product.manufacturer": "SecretMakerX",
                "ro.product.brand": "MysteryBrandY",
                "ro.product.model": "TopSecretModelZ",
                "ro.product.device": "InternalCodenameW",
                "ro.product.name": "PrivateBuildNameV",
                "ro.board.platform": "custom_soc_q",
                "ro.product.cpu.abi": "arm64-v8a",
            },
        }
        self._write_state({"devices": [unknown_target]})
        with self.assertRaises(SafetyStopError) as ctx:
            run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
        self.assertEqual(ctx.exception.code, "IDENTITY_STOP_NON_PICO_DEVICE")
        stop_dict = ctx.exception.to_dict()
        self.assertEqual(
            set(cast("dict[str, object]", stop_dict["details"]).keys()),
            {"identity_status", "matched_signals"},
        )
        blob = json.dumps(stop_dict) + " " + str(ctx.exception)
        for secret_str in (
            "SECRETNONPICO99",
            "SecretMakerX",
            "MysteryBrandY",
            "TopSecretModelZ",
            "InternalCodenameW",
            "PrivateBuildNameV",
            "custom_soc_q",
        ):
            self.assertNotIn(secret_str, blob)

    def test_guards_remote_adb_server_env_overrides_and_nonfinite_timeout(self) -> None:
        headset = _pico4_device_fixture("PA8110LOCAL01")
        self._write_state({"devices": [headset], "forbid_android_serial_env": True})

        # Non-local ADB server env overrides MUST fail closed before launching adb.
        env_keys = (
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ANDROID_ADB_SERVER_HOST",
            "ADB_HOST",
            "ANDROID_ADB_SERVER_PORT",
            "ANDROID_SERIAL",
        )
        saved = {k: os.environ.get(k) for k in env_keys}
        try:
            bad_env_cases = [
                ({"ADB_SERVER_SOCKET": "tcp:192.168.1.50:5037"}, "192.168.1.50"),
                ({"ADB_SERVER_SOCKET": "tcp:remote.example:5037"}, "remote.example"),
                ({"ADB_SERVER_SOCKET": "tcp:0.0.0.0:5037"}, "0.0.0.0"),
                ({"ADB_SERVER_SOCKET": "vsock:2:5037"}, "vsock"),
                (
                    {"ADB_SERVER_SOCKET": "localfilesystem:/tmp/forwarded.sock"},
                    "forwarded.sock",
                ),
                ({"ANDROID_ADB_SERVER_ADDRESS": "10.0.0.99"}, "10.0.0.99"),
                ({"ANDROID_ADB_SERVER_HOST": "otherhost.lan"}, "otherhost.lan"),
                ({"ADB_HOST": "192.168.0.10"}, "192.168.0.10"),
                ({"ANDROID_ADB_SERVER_PORT": "99999"}, "99999"),
                ({"ANDROID_ADB_SERVER_PORT": "notaport"}, "notaport"),
            ]
            for env_override, forbidden_echo in bad_env_cases:
                with self.subTest(env_override=env_override):
                    for k in env_keys:
                        os.environ.pop(k, None)
                    os.environ.update(env_override)
                    self._write_state({"devices": [headset]})
                    with self.assertRaises(SafetyStopError) as ctx:
                        run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
                    self.assertEqual(ctx.exception.code, "REMOTE_ADB_SERVER_OVERRIDE")
                    self.assertEqual(self._read_invocations(), [])
                    err_blob = (
                        json.dumps(ctx.exception.to_dict()) + " " + str(ctx.exception)
                    )
                    self.assertNotIn(forbidden_echo, err_blob)

            # Local loopback server settings are allowed and ambient ANDROID_SERIAL is stripped.
            for local_env in (
                {
                    "ADB_SERVER_SOCKET": "tcp:127.0.0.1:5037",
                    "ANDROID_SERIAL": "LEAKEDSERIAL99",
                },
                {
                    "ADB_SERVER_SOCKET": "tcp:localhost:5037",
                    "ANDROID_ADB_SERVER_ADDRESS": "localhost",
                },
                {
                    "ADB_SERVER_SOCKET": "tcp:[::1]:5037",
                    "ANDROID_ADB_SERVER_PORT": "5037",
                },
            ):
                with self.subTest(local_env=local_env):
                    for k in env_keys:
                        os.environ.pop(k, None)
                    os.environ.update(local_env)
                    self._write_state(
                        {"devices": [headset], "forbid_android_serial_env": True}
                    )
                    report = run_read_only_probe(usb=True, adb_bin=str(self.adb_bin))
                    self.assertEqual(
                        report["identity"]["status"], "confirmed_pico4_candidate"
                    )
                    self.assertNotIn("LEAKEDSERIAL99", json.dumps(report))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        # Nonfinite, non-positive, oversized, and boolean timeouts must fail before launching adb.
        self._write_state({"devices": [headset]})
        for bad_timeout in (
            float("nan"),
            float("inf"),
            float("-inf"),
            0.0,
            -5.0,
            31.0,
            True,
        ):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(SafetyStopError) as ctx_t:
                    run_read_only_probe(
                        usb=True, adb_bin=str(self.adb_bin), timeout=bad_timeout
                    )  # type: ignore[arg-type]
                self.assertEqual(ctx_t.exception.code, "INVALID_TIMEOUT")
        self.assertEqual(self._read_invocations(), [])


if __name__ == "__main__":
    unittest.main()
