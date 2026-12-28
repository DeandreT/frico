# SPDX-License-Identifier: MIT
import importlib.util
from pathlib import Path
import unittest

import displayless
import full_evidence

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location(
    "observer", HERE / "boot-fixture/usr/libexec/observe1068.py"
)
assert spec and spec.loader
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)

GOOD = b"""CONTROL_READY
BUS_QUERY RuntimeDirectorySize
BUS_QUERY RuntimeDirectoryInodesMax
BUS_READY
RUNTIME_READY 1
FRICO_STATE_BINDS
FRICO_STATE_LOOP
PLACEMENT_START
QUALIFIED_PLACEMENT 7252
FULL 2.0 isolated
FULL 3.0 verifier
FULL 4.0 entry
FULL 722.0 outer-exit 0 seconds 720.000000
FULL 782.0 drain 0 60.000000
FULL 782.1 DISCOVERY frame map=exact owner=exact address=1 policy=exact listed=1
FULL 783.0 isolated-after 1
CONTROL_JOB success
CONTROL_UNIT dbus.socket active
CONTROL_UNIT dbus.service active
CONTROL_UNIT systemd-logind.service active
CONTROL_UNIT home.mount active
CONTROL_UNIT steamos-create-homedir.service active
CONTROL_UNIT user-runtime-dir@1000.service active
CONTROL_UNIT displayless.service active
CONTROL_END 790.0
[ 970.000000] reboot: Restarting system
"""


class Full(unittest.TestCase):
    def test_relay(self) -> None:
        pattern = full_evidence.refusal_pattern()
        self.assertEqual(observer.SUCCESS, (displayless.SUCCESS + "1\n").encode())
        check = displayless.Check()
        for phase in (
            "layout",
            "verifier-pin",
            "verifier",
            "entry",
            "map-loader",
            "early-unproven",
        ):
            check.trace.phase = phase
            line = check.refusal(ValueError("private"))
            self.assertEqual(observer.receipt((line + "\n").encode(), pattern), line)
        for bad in (
            b"private",
            b"STOP entry unproven\nextra",
            observer.SUCCESS * 2,
            b"x" * 161,
        ):
            self.assertEqual(
                observer.receipt(bad, pattern), "missing-or-invalid-receipt"
            )

    def test_serial(self) -> None:
        self.assertFalse(full_evidence.serial_errors(GOOD, 7252))
        self.assertTrue(full_evidence.serial_errors(GOOD, 7251))
        for value, wrong in (
            (b"BUS_READY", b"journal: BUS_READY"),
            (b"CONTROL_READY", b"CONTROL_READY\nCONTROL_RESERVE"),
            (b"FRICO_STATE_LOOP", b""),
            (b"PLACEMENT_START", b"PLACEMENT_FAILED"),
            (b"outer-exit 0", b"outer-exit 1"),
            (b"720.000000", b"720.000001"),
            (b"drain 0", b"drain 1"),
            (b"60.000000", b"60.000001"),
            (b"listed=1", b"listed=0"),
            (b"isolated-after 1", b"isolated-after 0"),
            (b"CONTROL_JOB success", b"CONTROL_JOB failed"),
            (b"CONTROL_END", b"CONTROL_ERROR"),
            (b"970.000000", b"970.000001"),
        ):
            with self.subTest(value=value):
                self.assertTrue(
                    full_evidence.serial_errors(GOOD.replace(value, wrong), 7252)
                )

    def test_budget(self) -> None:
        units = HERE / "boot-fixture/etc/systemd/system"
        workload = (units / "displayless.service").read_text()
        control = (units / "displayless-control.service").read_text()
        self.assertIn("JobTimeoutSec=1190\n", workload)
        self.assertIn("TimeoutStartSec=1130\n", workload)
        self.assertIn("TimeoutStartSec=1220\n", control)
        self.assertIn("JobTimeoutSec=1240\n", control)
        self.assertIn("TimeoutStopSec=10\n", control)
        self.assertLess(180 + 480 + 5, 716)
        self.assertLess(716 + 3, 720)
        self.assertLess(300 + 720 + 60 + 2 * 3, 1130)
        self.assertLess(1190 + 7 * 3, 1220)
        self.assertLess(1220 + 10, 1240)
