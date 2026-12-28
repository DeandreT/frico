# SPDX-License-Identifier: MIT
"""Generated selector and vrclient_vrstartup controls only."""

import unittest

from client_phase import (
    LAUNCH,
    SELECTOR,
    Clock,
    Command,
    Generation,
    Phase,
    Response,
    Source,
    classify,
)

BOOT = Generation(b"B" * 16, b"I" * 16)
BASE = 1_767_225_600_000_000  # 2026-01-01 00:00:00 UTC in microseconds
CLOCK = Clock("UTC", BASE - 10, BASE + 10, True)
PRE = Command(
    Phase.PRE,
    SELECTOR,
    LAUNCH,
    False,
    BASE + 1_000_000,
    1_000_000,
    BASE + 5_000_000,
    5_000_000,
    91,
    1,
    0,
)
STOP = Command(
    Phase.STOP,
    SELECTOR,
    (*LAUNCH, "-shutdown"),
    False,
    BASE + 6_000_000,
    6_000_000,
    BASE + 9_000_000,
    9_000_000,
    92,
    1,
    0,
)
SKIP = Command(Phase.STOP, SELECTOR, STOP.argv, False, 0, 0, 0, 0, 0, 0, 0)
OTHER = PRE._replace(path="/unrelated", argv=("/unrelated",), pid=90)
HEADER = "vrstartup 2.16.6 startup with PID=91, /private"
PIPE = " on pipe VR_CompositorPipe_9191"
TIMEOUT = "Timeout while waiting for message of type 501" + PIPE
FAILED = (
    "GetNextMessage failed while waiting for message of type VRMsg_CompositorConnectResponse"
    + PIPE
)
INVALID = "Invalid response to connect message. Connect failed"
SUCCESS = "Received success response from vrcompositor connect"


def line(second: str, message: str) -> bytes:
    return f"Thu Jan  1 2026 00:00:{second} [Info] - {message}\n".encode()


START = line("02.000", HEADER)
SHUTDOWN = line("07.000", HEADER.replace("91", "92"))
DATA = START + line("03.000000", TIMEOUT)
FILE = Source(BOOT, DATA, True, True, False)


class ClientPhaseTests(unittest.TestCase):
    def test_order_and_privacy(self) -> None:
        data = (
            DATA
            + line("03.0020", INVALID)
            + line("04.00000", SUCCESS)
            + SHUTDOWN
            + line("08.000", FAILED)
        )
        result = classify(
            BOOT, BOOT, (OTHER, PRE, STOP), CLOCK, FILE._replace(data=data)
        )
        self.assertEqual(
            result,
            (
                (Phase.PRE, Response.TIMEOUT),
                (Phase.PRE, Response.INVALID),
                (Phase.PRE, Response.SUCCESS),
                (Phase.STOP, Response.READ_FAILED),
            ),
        )
        self.assertNotRegex(repr(result), "private|9191|PID|selector|2026")
        self.assertEqual(
            classify(BOOT, BOOT, (PRE._replace(status=255), SKIP), CLOCK, FILE),
            ((Phase.PRE, Response.TIMEOUT),),
        )

    def test_command_identity(self) -> None:
        for rows in (
            (OTHER,) * 16 + (PRE, SKIP),
            (PRE,),
            (OTHER, SKIP),
            (PRE, PRE, SKIP),
            (OTHER._replace(pid=91), PRE, SKIP),
            (PRE, SKIP, SKIP),
            (PRE._replace(ignore_failure=True), SKIP),
            (PRE._replace(path="/other"), SKIP),
            (PRE._replace(argv=STOP.argv), SKIP),
            (PRE, SKIP._replace(argv=LAUNCH)),
            (PRE, SKIP._replace(ignore_failure=True)),
            (PRE, SKIP._replace(pid=91)),
            (PRE._replace(pid=92), SKIP),
            (PRE._replace(end_us=0), SKIP),
            (PRE._replace(end_mono_us=0), SKIP),
            (PRE._replace(code=0), SKIP),
            (PRE._replace(start_mono_us=1_000_011), SKIP),
        ):
            self.assertIsNone(classify(BOOT, BOOT, rows, CLOCK, FILE))
        for pre, stop in (
            (PRE, STOP._replace(pid=91)),
            (PRE._replace(status=255), STOP),
            (PRE, STOP._replace(start_us=BASE + 4_000_000, start_mono_us=4_000_000)),
        ):
            log = (
                DATA
                + SHUTDOWN.replace(b"92", str(stop.pid).encode())
                + line("08.000", SUCCESS)
            )
            self.assertIsNone(
                classify(BOOT, BOOT, (pre, stop), CLOCK, FILE._replace(data=log))
            )

    def test_missing_or_unstable_evidence(self) -> None:
        empty = BOOT._replace(invocation=bytes(16))
        self.assertIsNone(
            classify(empty, empty, (PRE, SKIP), CLOCK, FILE._replace(generation=empty))
        )
        for after in (
            BOOT._replace(boot=b"A" * 16),
            BOOT._replace(invocation=b"C" * 16),
        ):
            self.assertIsNone(classify(BOOT, after, (PRE, SKIP), CLOCK, FILE))
        for clock in (
            None,
            CLOCK._replace(zone=None),
            CLOCK._replace(zone="America/New_York"),
            CLOCK._replace(continuous=False),
            CLOCK._replace(high_us=BASE + 5000),
        ):
            self.assertIsNone(classify(BOOT, BOOT, (PRE, SKIP), clock, FILE))
        for source in (
            FILE._replace(generation=BOOT._replace(boot=b"A" * 16)),
            FILE._replace(generation=BOOT._replace(invocation=b"C" * 16)),
            FILE._replace(complete=False),
            FILE._replace(stable=False),
            FILE._replace(rotated=True),
        ):
            self.assertIsNone(classify(BOOT, BOOT, (PRE, SKIP), CLOCK, source))

    def test_full_interval(self) -> None:
        for digits in range(3, 7):
            q = 10 ** (6 - digits)
            for margin in (0, 10, 11):
                data = START + line("04." + "0" * digits, SUCCESS)
                end = 4_000_000 + q + margin
                row = PRE._replace(end_us=BASE + end, end_mono_us=end)
                got = classify(BOOT, BOOT, (row, SKIP), CLOCK, FILE._replace(data=data))
                self.assertEqual(got is not None, margin == 11)

    def test_ambiguous_or_damaged(self) -> None:
        for data in (DATA, DATA + SHUTDOWN):
            self.assertIsNone(
                classify(BOOT, BOOT, (PRE, STOP), CLOCK, FILE._replace(data=data))
            )
        for data in (
            START + DATA,
            DATA + DATA,
            DATA.replace(b"vrstartup", b"vrserver"),
            DATA.replace(b"PID=91", b"PID=?"),
            DATA.replace(b"Thu", b"Fri"),
            DATA.replace(b"03.000000", b"01.500000"),
            DATA.replace(b"02.000", b"01.000"),
            DATA.replace(b".000000", b".0000000"),
            DATA.replace(b".000", b".00"),
            DATA[:-1],
            DATA + b"\0\n",
            DATA + b"\xff\n",
            b"x" * 1048576 + DATA,
            DATA + line("04.000", "x" * 4096),
            DATA + line("04.000", SUCCESS) * 96,
            line("03.000", TIMEOUT),
        ):
            self.assertIsNone(
                classify(BOOT, BOOT, (PRE, SKIP), CLOCK, FILE._replace(data=data))
            )
        self.assertIsNone(
            classify(
                BOOT,
                BOOT,
                (PRE, STOP),
                CLOCK,
                FILE._replace(data=START + SHUTDOWN + line("08.000", SUCCESS)),
            )
        )

    def test_exclusions(self) -> None:
        for message in (
            "Received success response from vrserver connect",
            "Error reading from socket",
            "Process 91: vrstartup has initiated a quit all",
            "VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response (307)",
            TIMEOUT.replace("501", "502"),
            TIMEOUT + " extra",
            "VR_Init successful",
        ):
            source = FILE._replace(data=START + line("03.000", message))
            self.assertIsNone(classify(BOOT, BOOT, (PRE, SKIP), CLOCK, source))
