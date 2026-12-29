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
PLACED SteamLinuxRuntime_4-arm64
PLACED sw
PLACED discover
PLACED displayless.py
PLACED seat.py
PLACED evidence.py
PLACED pixels.py
QUALIFIED_PLACEMENT 7252
FULL 2.000000 isolated
FULL 3.000000 verifier
FULL 4.000000 entry-request
FULL 722.000000 outer-exit 0 seconds 720.000000
FULL 782.000000 drain 0 60.000000
FULL 782.100000 DISCOVERY frame map=exact owner=exact address=1 policy=exact listed=1
FULL 783.000000 isolated-after 1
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
    def test_request_only(self) -> None:
        args = b"timeout -k 5 480 ./_v2-entry-point --verb=waitforexitandrun --".split()
        self.assertTrue(observer.entry_request(args))
        self.assertFalse(observer.entry_request(args[4:]))
        self.assertFalse(observer.entry_request([b"other", *args]))
        self.assertEqual(observer.seconds(3), "0.000003")

    def test_producer_boundaries(self) -> None:
        lines = GOOD.splitlines()
        vendor = b"systemd[1]: Starting FULL service\n[ OK ] Reached target Shutdown.\n"
        self.assertFalse(full_evidence.serial_errors(vendor + GOOD, 7252))
        for i, line in enumerate(lines):
            for bad in (
                [line, line],
                [b"journal: " + line],
                [b"FULL 1.000000 " + line],
            ):
                with self.subTest(line=line, bad=bad):
                    self.assertTrue(
                        full_evidence.serial_errors(
                            b"\n".join(lines[:i] + bad + lines[i + 1 :]), 7252
                        )
                    )
            if not line.endswith((b" verifier", b" entry-request")):
                self.assertTrue(
                    full_evidence.serial_errors(
                        b"\n".join(lines[:i] + lines[i + 1 :]), 7252
                    )
                )
        for extra in (
            b"STOP entry unproven",
            b"DISCOVERY frame map=exact",
            b"prefix: STOP map-loader predicate map=01",
            b"FULL 2.000000 CONTROL_JOB success",
            b"FULL 3.000000 drain",
            b"CONTROL_RESERVE",
            b"CONTROL_ERROR",
            b"PROOF_ERROR",
        ):
            self.assertTrue(full_evidence.serial_errors(GOOD + extra + b"\n", 7252))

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

    def test_coexisting_samples(self) -> None:
        pair = b"FULL 3.000000 verifier\nFULL 4.000000 entry-request"
        for first, second in (
            (b"client", b"entry-request"),
            (b"entry-request", b"client"),
        ):
            samples = b"FULL 3.000000 " + first + b"\nFULL 4.000000 " + second
            for prefix in (b"", b"FULL 2.500000 verifier\n"):
                self.assertFalse(
                    full_evidence.serial_errors(
                        GOOD.replace(pair, prefix + samples), 7252
                    )
                )
            for late in (b"verifier", first, second):
                bad = samples + b"\nFULL 5.000000 " + late
                self.assertIn(
                    "sample-order",
                    full_evidence.serial_errors(GOOD.replace(pair, bad), 7252),
                )

    def test_serial(self) -> None:
        self.assertFalse(full_evidence.serial_errors(GOOD, 7252))
        self.assertTrue(full_evidence.serial_errors(GOOD, 7251))
        for value, wrong in (
            (b"BUS_READY", b"journal: BUS_READY"),
            (b"CONTROL_READY", b"CONTROL_READY\nCONTROL_RESERVE"),
            (b"FRICO_STATE_LOOP", b""),
            (b"PLACEMENT_START", b"PLACEMENT_FAILED"),
            (b"outer-exit 0 seconds 720.000000", b"outer-exit"),
            (b"drain 0 60.000000", b"drain"),
            (b"drain 0 60.000000", b"drain 0 60"),
            (b"outer-exit 0 seconds 720.000000", b"outer-exit 0 seconds 719.000000"),
            (b"FULL 4.000000 entry-request", b"FULL 4.000000 entry"),
            (b"FULL 4.000000", b"FULL 2.999999"),
            (b"FULL 2.000000", b"FULL 0.000000"),
            (b"FULL 3.000000 verifier", b"FULL 3.000000 CONTROL_READY"),
            (b"FULL 782.100000", b"FULL 781.999999"),
            (b"CONTROL_END 790.0", b"CONTROL_END 782.9"),
            (b"CONTROL_END 790.0", b"CONTROL_END 975.0"),
            (
                b"FULL 782.000000 drain",
                b"FULL 782.000000 isolated-after 1\nFULL 782.000000 drain",
            ),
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

    def test_exit_and_drain_are_independent(self) -> None:
        for status in (b"0", b"1", b"124", b"-9"):
            serial = GOOD.replace(b"outer-exit 0", b"outer-exit " + status)
            errors = [] if status == b"0" else ["outer-exit"]
            with self.subTest(status=status):
                self.assertEqual(full_evidence.serial_errors(serial, 7252), errors)
                held = serial.replace(b"drain 0", b"drain 2")
                self.assertEqual(
                    full_evidence.serial_errors(held, 7252), [*errors, "drain-holders"]
                )
                wrong = serial.replace(b"60.000000", b"59.999999")
                late = serial.replace(
                    b"782.000000 drain 0 60.000000", b"782.000001 drain 0 60.000001"
                )
                for bad in (wrong, late):
                    self.assertEqual(
                        full_evidence.serial_errors(bad, 7252), [*errors, "drain"]
                    )

    def test_mapping_stop_with_clean_drain(self) -> None:
        check = displayless.Check()
        check.trace.phase = "map-loader"
        stop = check.refusal(ValueError("generated")).encode()
        serial = GOOD.replace(b"outer-exit 0", b"outer-exit 1").replace(
            observer.SUCCESS, stop + b"\n"
        )
        errors = full_evidence.serial_errors(serial, 7252)
        self.assertIn("outer-exit", errors)
        self.assertNotIn("drain", errors)
        self.assertTrue(
            full_evidence.serial_errors(
                GOOD.replace(observer.SUCCESS, stop + b"\n"), 7252
            )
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
        self.assertEqual(1220 - (1190 + 8 * 3), 6)
        self.assertLess(1220 + 10, 1240)
