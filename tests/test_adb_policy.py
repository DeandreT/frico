# SPDX-License-Identifier: MIT
"""Identifier-free Rust policy checks using a finite, fabricated ADB transcript."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
import unittest
from unittest.mock import patch

from frico._engine import EngineResult, run_engine
from frico.adb import ReadOnlyAdbClient, SafetyStopError, build_local_adb_env

if TYPE_CHECKING:
    from collections.abc import Generator

_SERIAL = "FAKE-SERIAL-194"
_PATH = "PRIVATE-USB-PATH"
_PEER = "127.0.0.9:7777"
_LIST = ["devices", "-l"]
_DEVPATH = ["-s", _SERIAL, "get-devpath"]
_STATE = ["-s", _SERIAL, "get-state"]
_FEATURES = ["host-features"]
_USB_ONLY = ["-d", "get-serialno"]
_FAKE = """#!{python}
import json, os, sys, time
with open(os.environ["FAKE_ADB_SCENARIO"], encoding="utf-8") as fh:
    fixture = json.load(fh)
with open(os.environ["FAKE_ADB_LOG"], "a+", encoding="utf-8") as fh:
    fh.seek(0)
    index = len(fh.readlines())
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
if "ANDROID_SERIAL" in os.environ:
    sys.exit(96)
if index >= len(fixture) or sys.argv[1:] != fixture[index][0]:
    sys.exit(97)
_, stdout, code, delay = fixture[index]
if delay:
    time.sleep(delay)
sys.stdout.write(stdout)
sys.exit(code)
"""


@dataclass(frozen=True)
class Command:
    argv: list[str]
    stdout: str = ""
    code: int = 0
    delay: float = 0.0


def _listing(*rows: str) -> Command:
    return Command(_LIST, "\n".join(("List of devices attached", *rows, "")))


@dataclass(frozen=True)
class Case:
    name: str
    commands: tuple[Command, ...]
    code: str | None = None
    selector: str | None = None
    timeout: float = 5.0


def cases() -> tuple[Case, ...]:
    usb = f"{_SERIAL} device usb:{_PATH}"
    bare = f"{_SERIAL} device 1-4.2"
    unknown = f"{_SERIAL} device usb:unknown"
    state = Command(_STATE, "device\n")
    host = Command(_FEATURES, "shell_v2, LIBUSB\n")
    no_devpath = Command(_DEVPATH, "unknown\n")
    return (
        Case("single-prefixed", (_listing(f"{_PEER} device usb:1-1", usb), state)),
        Case(
            "explicit-prefixed",
            (_listing(usb, "OTHER unauthorized usb:1-1"), state),
            selector=_SERIAL,
        ),
        Case(
            "explicit-missing", (_listing(usb),), "TARGET_NOT_FOUND", "NO-SUCH-FIXTURE"
        ),
        Case(
            "explicit-duplicate",
            (_listing(f"{_SERIAL} unauthorized", usb),),
            "AMBIGUOUS_DUPLICATE_TARGET",
            _SERIAL,
        ),
        Case(
            "single-ambiguous-before-authorization",
            (_listing(f"{_SERIAL} unauthorized", "OTHER device"),),
            "AMBIGUOUS_USB_TARGETS",
        ),
        Case(
            "network-metadata-cannot-prove-usb",
            (_listing(f"{_PEER} device usb:{_PATH}", "emulator-5554 device"),),
            "NO_USB_TARGET_FOUND",
        ),
        Case("single-missing", (_listing(),), "NO_USB_TARGET_FOUND"),
        Case(
            "unauthorized",
            (_listing(f"{_SERIAL} unauthorized usb:{_PATH}"),),
            "UNSAFE_TARGET_STATE",
        ),
        Case(
            "unknown-state",
            (_listing(f"{_SERIAL} {_PATH} usb:1-1"),),
            "UNSAFE_TARGET_STATE",
        ),
        Case(
            "no-permissions",
            (_listing(f"{_SERIAL} no permissions ({_PATH})"),),
            "UNSAFE_TARGET_STATE",
        ),
        Case(
            "state-before-selector",
            (_listing("-bad offline usb:1-1"),),
            "UNSAFE_TARGET_STATE",
        ),
        Case(
            "invalid-listed-selector",
            (_listing("-bad device usb:1-1"),),
            "INVALID_SERIAL_SELECTOR",
        ),
        Case("invalid-explicit-selector", (), "INVALID_SERIAL_SELECTOR", _PEER),
        Case(
            "bare-path-match", (_listing(bare), Command(_DEVPATH, "usb:1-4.2"), state)
        ),
        Case(
            "unlisted-path-proof",
            (_listing(unknown), Command(_DEVPATH, f"usb:{_PATH}"), state),
        ),
        Case(
            "devpath-conflict",
            (_listing(bare), Command(_DEVPATH, "usb:1-4.3")),
            "UNVERIFIED_USB_TRANSPORT",
        ),
        Case(
            "no-libusb",
            (_listing(bare), no_devpath, Command(_FEATURES, "shell_v2")),
            "UNVERIFIED_USB_TRANSPORT",
        ),
        Case(
            "successful-libusb",
            (
                _listing(unknown),
                Command(_DEVPATH, "", 1),
                host,
                Command(_USB_ONLY, _SERIAL),
                state,
            ),
        ),
        Case(
            "libusb-mismatched-serial",
            (_listing(unknown), no_devpath, host, Command(_USB_ONLY, "OTHER")),
            "UNVERIFIED_USB_TRANSPORT",
        ),
        Case(
            "libusb-host-failed",
            (_listing(unknown), no_devpath, Command(_FEATURES, "libusb", 1)),
            "UNVERIFIED_USB_TRANSPORT",
        ),
        Case(
            "libusb-selector-failed",
            (_listing(unknown), no_devpath, host, Command(_USB_ONLY, _SERIAL, 1)),
            "UNVERIFIED_USB_TRANSPORT",
        ),
        Case(
            "state-changed",
            (_listing(usb), Command(_STATE, "offline")),
            "TARGET_STATE_RECHECK_FAILED",
        ),
        Case(
            "state-command-failed",
            (_listing(usb), Command(_STATE, "device", 1)),
            "TARGET_STATE_RECHECK_FAILED",
        ),
        Case("list-command-failed", (Command(_LIST, _SERIAL, 1),), "ADB_LIST_FAILED"),
        Case(
            "list-deadline", (Command(_LIST, "", 0, 2.0),), "ADB_TIMEOUT", timeout=0.5
        ),
        Case(
            "state-deadline",
            (_listing(usb), Command(_STATE, "", 0, 2.0)),
            "ADB_TIMEOUT",
            timeout=0.5,
        ),
    )


@contextmanager
def fake_adb(commands: tuple[Command, ...]) -> Generator[tuple[Path, Path], None, None]:
    with TemporaryDirectory(prefix="adb-policy-fixture-") as folder:
        root = Path(folder)
        executable, scenario, log = root / "fake-adb", root / "scenario", root / "log"
        executable.write_text(_FAKE.format(python=sys.executable))
        executable.chmod(0o700)
        scenario.write_text(
            json.dumps([(c.argv, c.stdout, c.code, c.delay) for c in commands])
        )
        env = {
            "PATH": "/nonexistent",
            "ANDROID_SERIAL": "AMBIENT-PRIVATE-ID",
            "FAKE_ADB_SCENARIO": str(scenario),
            "FAKE_ADB_LOG": str(log),
        }
        if engine := os.environ.get("FRICO_RS_BIN"):
            env["FRICO_RS_BIN"] = engine
        with patch.dict(os.environ, env, clear=True):
            yield executable, log


def logged(log: Path) -> list[list[str]]:
    return (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )


class AdbPolicyTests(unittest.TestCase):
    def test_selection_preserves_commands_and_refusals(self) -> None:
        for case in cases():
            with self.subTest(case=case.name), fake_adb(case.commands) as (adb, log):
                client = ReadOnlyAdbClient(adb_bin=str(adb), timeout=case.timeout)
                if case.code is None:
                    if case.selector is None:
                        self.assertEqual(client.resolve_single_usb_target(), _SERIAL)
                    else:
                        client.verify_explicit_target(case.selector)
                else:
                    with self.assertRaises(SafetyStopError) as caught:
                        if case.selector is None:
                            client.resolve_single_usb_target()
                        else:
                            client.verify_explicit_target(case.selector)
                    error = caught.exception
                    self.assertEqual(error.code, case.code)
                    for private in (_SERIAL, _PATH, _PEER):
                        self.assertNotIn(private, json.dumps(error.to_dict()))
                    if error.code == "ADB_TIMEOUT":
                        self.assertIn("0.5s", error.reason)
                self.assertEqual(
                    logged(log), [command.argv for command in case.commands]
                )

    def test_only_structure_reaches_the_existing_bridge(self) -> None:
        captured: list[dict[str, object]] = []

        def observe(
            args: tuple[str, ...], *, payload: bytes, timeout: float, output_limit: int
        ) -> EngineResult:
            self.assertEqual(args, ("--format", "json", "device", "python-v1"))
            for private in (
                _SERIAL,
                _PEER,
                _PATH,
                "localhost",
                "45454",
                "AMBIENT-PRIVATE-ID",
            ):
                self.assertNotIn(private.encode(), payload)
            captured.append(json.loads(payload)["inputs"])
            return run_engine(
                args, payload=payload, timeout=timeout, output_limit=output_limit
            )

        commands = (
            _listing(f"{_PEER} device", f"{_SERIAL} device usb:{_PATH}"),
            Command(_STATE, "device"),
        )
        with (
            fake_adb(commands) as (adb, log),
            patch.dict(os.environ, ADB_SERVER_SOCKET="tcp:localhost:45454"),
            patch("frico.adb.run_engine", side_effect=observe),
        ):
            client = ReadOnlyAdbClient(adb_bin=str(adb))
            client.verify_explicit_target(_SERIAL)
            self.assertEqual(logged(log), [_LIST, _STATE])
        self.assertIn(
            {
                "step": "environment",
                "socket": {"loopback": True, "port": {"bits": 16}},
                "remote_host": False,
                "server_port": None,
            },
            captured,
        )
        self.assertIn(
            {
                "step": "select",
                "rows": [[0, "non_usb", "device"], [1, "listed_usb", "device"]],
                "selection": {"mode": "explicit", "group": 1},
            },
            captured,
        )

    def test_absent_incompatible_or_malformed_policy_stops_before_adb(self) -> None:
        with fake_adb(()) as (adb, log):
            with patch.dict(
                os.environ, FRICO_RS_BIN=str(adb.parent / "missing" / "frico-rs")
            ):
                with self.assertRaises(SafetyStopError) as caught:
                    ReadOnlyAdbClient(adb_bin=str(adb))
                self.assertEqual(caught.exception.code, "ASSESSMENT_ENGINE_UNAVAILABLE")
                self.assertEqual(logged(log), [])
            for reply in (
                EngineResult(
                    2,
                    b'{"status":"SAFETY_STOP","stop_code":"INVALID_ASSESSMENT_REQUEST"}',
                ),
                EngineResult(
                    0, b'{"protocol":"frico.assessment.bridge.v1","result":{}}'
                ),
                EngineResult(
                    0, b'{"protocol":1,"protocol":"frico.assessment.bridge.v1"}'
                ),
            ):
                with (
                    patch("frico.adb.run_engine", return_value=reply),
                    self.assertRaises(SafetyStopError) as caught,
                ):
                    ReadOnlyAdbClient(adb_bin=str(adb))
                self.assertEqual(caught.exception.code, "ASSESSMENT_ENGINE_UNAVAILABLE")
                self.assertEqual(logged(log), [])

    def test_invalid_selected_index_does_not_trigger_a_followup(self) -> None:
        def respond(
            args: tuple[str, ...], *, payload: bytes, timeout: float, output_limit: int
        ) -> EngineResult:
            if json.loads(payload)["inputs"]["step"] == "select":
                return EngineResult(
                    0,
                    b'{"protocol":"frico.assessment.bridge.v1","result":{"schema":"frico.adb-policy.v1",'
                    b'"decision":{"kind":"target","index":true,"next":"recheck_state"}}}',
                )
            return run_engine(
                args, payload=payload, timeout=timeout, output_limit=output_limit
            )

        with (
            fake_adb((_listing(f"{_SERIAL} device usb:{_PATH}"),)) as (adb, log),
            patch("frico.adb.run_engine", side_effect=respond),
        ):
            client = ReadOnlyAdbClient(adb_bin=str(adb))
            with self.assertRaises(SafetyStopError) as caught:
                client.resolve_single_usb_target()
            self.assertEqual(caught.exception.code, "ASSESSMENT_ENGINE_UNAVAILABLE")
            self.assertEqual(logged(log), [_LIST])

    def test_environment_preserves_loopback_and_refusal_priority(self) -> None:
        for socket in (
            "TCP:LOCALHOST:5037",
            "tcp:::1:65535",
            "tcp:[::1]:1",
            "tcp:00042",
            "",
        ):
            with self.subTest(socket=socket):
                supplied = {
                    "ADB_SERVER_SOCKET": socket,
                    "ADB_HOST": "[::1]",
                    "ANDROID_ADB_SERVER_PORT": "００５０３７",
                    "ANDROID_SERIAL": "AMBIENT-PRIVATE-ID",
                }
                expected = {
                    key: value
                    for key, value in supplied.items()
                    if key != "ANDROID_SERIAL"
                }
                self.assertEqual(build_local_adb_env(supplied), expected)
        for socket, host, port, expected in (
            (
                "tcp:192.0.2.1:5037",
                "not-local",
                "0",
                "ADB_SERVER_SOCKET is not a local",
            ),
            (
                "unix:/synthetic/socket",
                "not-local",
                "0",
                "ADB_SERVER_SOCKET is not a local",
            ),
            (
                "tcp:localhoſt:5037",
                "localhost",
                "5037",
                "ADB_SERVER_SOCKET is not a local",
            ),
            ("tcp:0", "not-local", "0", "ADB_SERVER_SOCKET has an invalid"),
            ("tcp:65536", "not-local", "0", "ADB_SERVER_SOCKET has an invalid"),
            ("tcp:123456", "localhost", "1", "ADB_SERVER_SOCKET is not a local"),
            ("tcp:1234", "not-local", "0", "ADB server address override"),
            ("tcp:1234", "localhost", "65536", "ANDROID_ADB_SERVER_PORT is invalid"),
            ("tcp:1234", "localhost", "²", "ANDROID_ADB_SERVER_PORT is invalid"),
        ):
            with (
                self.subTest(socket=socket, host=host, port=port),
                self.assertRaises(SafetyStopError) as caught,
            ):
                build_local_adb_env(
                    {
                        "ADB_SERVER_SOCKET": socket,
                        "ADB_HOST": host,
                        "ANDROID_ADB_SERVER_PORT": port,
                    }
                )
            self.assertEqual(caught.exception.code, "REMOTE_ADB_SERVER_OVERRIDE")
            self.assertIn(expected, caught.exception.reason)
            self.assertNotIn("not-local", json.dumps(caught.exception.to_dict()))
