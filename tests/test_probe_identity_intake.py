# SPDX-License-Identifier: MIT
"""Exercise the paired intake gates with fabricated evidence and fake ADB only."""

from collections.abc import Generator, Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from tests.backup_fixtures import _FakeAdbHarness, _make_pico4_with_files

from frico._engine import EngineResult, run_engine
from frico._probe_identity import classify_target_identity
from frico.adb import SafetyStopError
from frico.backup import _REMOTE_INVENTORY_SCRIPT, create_backup, plan_backup
from frico.probe import run_read_only_probe
from frico.sanitize import BOOT_AND_OS_PROPS, IDENTITY_PROPS

_SERIAL = "INTAKESERIAL842"
_PRIVATE_NAME = "INTAKE_PRIVATE_SENTINEL"
_SOURCE = f"Documents/{_PRIVATE_NAME}.txt"
_RUNTIME = [
    ["shell", "uname", "-m"],
    ["shell", "cat", "/proc/device-tree/compatible"],
    ["shell", "cat", "/proc/device-tree/model"],
]


class ProbeIdentityIntakeTests(unittest.TestCase):
    def _call(
        self, caller: str, harness: _FakeAdbHarness, *, serial: str | None = None
    ) -> Mapping[str, object]:
        adb_bin = str(harness.adb_bin)
        if caller == "probe":
            return run_read_only_probe(
                usb=serial is None, serial=serial, adb_bin=adb_bin
            )
        if caller == "plan":
            return plan_backup(usb=serial is None, serial=serial, adb_bin=adb_bin)
        return create_backup(
            dest=harness.root / "new-backup",
            usb=serial is None,
            serial=serial,
            adb_bin=adb_bin,
        )

    def _expected_reads(self, caller: str, *, runtime: bool) -> list[list[str]]:
        queries = [
            ["get-state"],
            *[["shell", "getprop", prop] for prop in IDENTITY_PROPS],
        ]
        if runtime:
            if caller == "probe":
                queries.extend(["shell", "getprop", prop] for prop in BOOT_AND_OS_PROPS)
                queries.extend(
                    [
                        ["shell", "uname", "-r"],
                        _RUNTIME[0],
                        ["shell", "cat", "/proc/meminfo"],
                        *_RUNTIME[1:],
                    ]
                )
            else:
                queries.extend(_RUNTIME)
        return [["devices", "-l"], *[["-s", _SERIAL, *query] for query in queries]]

    @contextmanager
    def _capture_only_sanitized_requests(
        self,
    ) -> Generator[list[dict[str, object]], None, None]:
        payloads: list[dict[str, object]] = []

        def observe(
            arguments: tuple[str, ...],
            *,
            payload: bytes,
            timeout: float,
            output_limit: int,
        ) -> EngineResult:
            self.assertEqual(arguments, ("--format", "json", "device", "python-v1"))
            value: dict[str, object] = json.loads(payload)
            self.assertNotIn(_SERIAL, payload.decode())
            self.assertNotIn(_PRIVATE_NAME, payload.decode())
            payloads.append(value)
            return run_engine(
                arguments, payload=payload, timeout=timeout, output_limit=output_limit
            )

        with patch("frico._probe_identity.run_engine", side_effect=observe):
            yield payloads

    def test_both_gates_preserve_refusal_metadata_and_command_order(self) -> None:
        for caller in ("probe", "plan", "create"):
            for phase in ("manufacturer", "runtime"):
                with (
                    self.subTest(caller=caller, phase=phase),
                    _FakeAdbHarness() as fake,
                ):
                    device = _make_pico4_with_files(
                        _SERIAL, files={_SOURCE: b"fabricated"}
                    )
                    device["props"]["ro.product.brand"] = f"Pico {_SERIAL}"
                    if phase == "manufacturer":
                        device["props"]["ro.product.manufacturer"] = "Unknown"
                        device["props"]["ro.product.model"] = "PICO 4 Ultra"
                    else:
                        device["uname"]["-m"] = "x86_64"
                        device["proc"]["/proc/device-tree/model"] = "PICO 4Pro"
                    fake.write_state({"devices": [device]})
                    with (
                        self._capture_only_sanitized_requests() as payloads,
                        self.assertRaises(SafetyStopError) as caught,
                    ):
                        self._call(caller, fake)
                    stop = caught.exception.to_dict()
                    runtime = phase == "runtime"
                    self.assertEqual(
                        stop["stop_code"],
                        "IDENTITY_STOP_PICO_OTHER_VARIANT"
                        if runtime
                        else "IDENTITY_STOP_NON_PICO_DEVICE",
                    )
                    self.assertEqual(
                        stop["stop_reason"],
                        (
                            "Detected sibling headset variant (PICO 4 Pro), not a standard PICO 4. "
                            "Stopping to avoid mismatched hardware assumptions."
                            if runtime
                            else "Reported ro.product.manufacturer is not PICO or ByteDance; "
                            "refusing non-target or conflicting vendor identity."
                        ),
                    )
                    if runtime:
                        self.assertIn(
                            "runtime or device-tree", str(stop["remediation"])
                        )
                    else:
                        self.assertIn(
                            "before proceeding"
                            if caller == "probe"
                            else "before backing up",
                            str(stop["remediation"]),
                        )
                    self.assertEqual(
                        fake.read_log(), self._expected_reads(caller, runtime=runtime)
                    )
                    self.assertEqual(len(payloads), 3 if runtime else 2)
                    self.assertEqual(
                        payloads[0]["inputs"],
                        {
                            "properties": {},
                            "dt_compatible": [],
                            "dt_model": None,
                            "machine_arch": None,
                        },
                    )
                    self.assertNotIn(_SERIAL, json.dumps(stop))
                    self.assertFalse((fake.root / "new-backup").exists())

    def test_pairing_failure_precedes_even_fake_adb_and_keeps_local_errors_first(
        self,
    ) -> None:
        with _FakeAdbHarness() as fake:
            fake.write_state({"devices": [_make_pico4_with_files(_SERIAL)]})
            missing = fake.root / "missing" / "frico-rs"
            invalid = fake.root / "frico-rs"
            invalid.write_bytes(b"\x7fELFfabricated-invalid")
            invalid.chmod(0o700)
            for caller in ("probe", "plan", "create"):
                for engine in (missing, invalid):
                    with (
                        self.subTest(caller=caller, engine=engine),
                        patch.dict(os.environ, FRICO_RS_BIN=str(engine)),
                    ):
                        with self.assertRaises(SafetyStopError) as caught:
                            self._call(caller, fake)
                        self.assertEqual(
                            caught.exception.code, "ASSESSMENT_ENGINE_UNAVAILABLE"
                        )
                        self.assertNotIn(
                            str(fake.root), json.dumps(caught.exception.to_dict())
                        )
                        self.assertEqual(fake.read_log(), [])
                for reply in (
                    EngineResult(
                        2,
                        b'{"status":"SAFETY_STOP","stop_code":"INVALID_ASSESSMENT_REQUEST"}',
                    ),
                    EngineResult(
                        0, b'{"protocol":"frico.assessment.bridge.v1","result":{}}'
                    ),
                    EngineResult(0, b"invalid reply with INTAKE_PRIVATE_SENTINEL"),
                ):
                    with patch("frico._probe_identity.run_engine", return_value=reply):
                        with self.assertRaises(SafetyStopError) as caught:
                            self._call(caller, fake)
                        self.assertEqual(
                            caught.exception.code, "ASSESSMENT_ENGINE_UNAVAILABLE"
                        )
                        self.assertNotIn(
                            _PRIVATE_NAME, json.dumps(caught.exception.to_dict())
                        )
                        self.assertEqual(fake.read_log(), [])
                with patch.dict(os.environ, FRICO_RS_BIN=str(missing)):
                    with self.assertRaises(SafetyStopError) as caught:
                        self._call(caller, fake, serial="emulator-5554")
                    self.assertEqual(caught.exception.code, "INVALID_SERIAL_SELECTOR")
                    with patch.dict(os.environ, ADB_SERVER_SOCKET="tcp:192.0.2.1:5037"):
                        with self.assertRaises(SafetyStopError) as caught:
                            self._call(caller, fake)
                        self.assertEqual(
                            caught.exception.code, "REMOTE_ADB_SERVER_OVERRIDE"
                        )
                    self.assertEqual(fake.read_log(), [])

    def test_probe_and_usb_backup_keep_candidate_and_inventory_order(self) -> None:
        for caller in ("probe", "plan", "create"):
            with self.subTest(caller=caller), _FakeAdbHarness() as fake:
                device = _make_pico4_with_files(_SERIAL, files={_SOURCE: b"fabricated"})
                device["props"]["ro.product.model"] = "A8110"
                fake.write_state({"devices": [device]})
                with self._capture_only_sanitized_requests() as payloads:
                    result = self._call(caller, fake, serial=_SERIAL)
                self.assertEqual(len(payloads), 3)
                serialized = json.dumps(result)
                self.assertIn("model:a8110", serialized)
                self.assertNotIn(_SERIAL, serialized)
                self.assertNotIn(_PRIVATE_NAME, serialized)
                expected = self._expected_reads(caller, runtime=True)
                inventory = ["-s", _SERIAL, "shell", "-T", _REMOTE_INVENTORY_SCRIPT]
                if caller == "probe":
                    self.assertIn("do not disambiguate PICO 4 Enterprise", serialized)
                else:
                    expected.append(inventory)
                commands = fake.read_log()
                if caller == "create":
                    self.assertIs(result["verified"], True)
                    pull = commands[-2]
                    self.assertEqual(
                        pull[:-1],
                        ["-s", _SERIAL, "pull", f"/storage/emulated/0/{_SOURCE}"],
                    )
                    self.assertTrue(Path(pull[-1]).is_relative_to(fake.root))
                    expected.extend([pull, inventory])
                self.assertEqual(commands, expected)

    def test_intake_legacy_dt_boundaries_and_case(self) -> None:
        props = {"ro.product.manufacturer": "PICO", "ro.product.cpu.abi": "arm64-v8a"}
        for dt_model in ("board_pico4", "pico4_board", "éPICO 4"):
            with self.subTest(dt_model=dt_model):
                verdict = classify_target_identity(props, dt_model=dt_model)
                self.assertFalse(verdict.allowed)
                self.assertNotIn("model:pico4", verdict.matched_signals)
        self.assertTrue(
            classify_target_identity(props, dt_model="board PICO 4").allowed
        )
        self.assertTrue(
            classify_target_identity(
                {**props, "ro.board.platform": "Kona"}, dt_model="PICO4"
            ).allowed
        )
