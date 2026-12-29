# SPDX-License-Identifier: MIT
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

categories = runpy.run_path(str(Path(__file__).with_name("passive_exit.py")))[
    "categories"
]


class PassiveExitTest(unittest.TestCase):
    def test_observation_time_requires_complete_marker(self) -> None:
        guest = runpy.run_path(str(Path(__file__).with_name("hand_guest.py")))
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(output):
            log = Path(tmp) / "runtime"
            events = guest["ServerEvents"](log)
            events.observe()
            log.write_text("123 Sending Quit event")
            events.observe()
            self.assertFalse(events.seen)
            with log.open("a") as stream:
                stream.write(" to private\n")
            with patch("time.monotonic_ns", return_value=456):
                events.observe()
                events.observe()
        self.assertEqual(
            output.getvalue(), "HANDS server-marker-observed sent-quit 456\n"
        )

    def test_normal(self) -> None:
        self.assertEqual(
            categories(
                "Starting controller pose update thread\n" * 2
                + "Starting HMD pose update thread\n"
                + "Stopping controller pose update thread\n" * 2
                + "Stopping HMD pose update thread\nGraceful exit\n"
                + "loaded /private/driver_monado.so\n"
            ),
            {
                "controller-start": 2,
                "controller-stop": 2,
                "hmd-start": 1,
                "hmd-stop": 1,
                "graceful": 1,
            },
        )

    def test_source_categories_only(self) -> None:
        self.assertEqual(
            categories(
                "Assertion '!e->dead' failed at /private/pulse/mainloop.c:123\n"
                "vrserver: /private/hand_transport.c:123: epoch: Assertion `x' failed.\n"
                "vrserver: Assertion failed: /private/unknown.cpp:9\n"
                "vrserver: /private/ovrd_driver.cpp:1: Assertion failed.\n"
            ),
            {
                "assert-pulse": 1,
                "assert-fixture": 1,
                "assert-unknown": 1,
                "assert-driver": 1,
            },
        )

    def test_module_requires_explicit_attribution(self) -> None:
        self.assertEqual(
            categories(
                "vrserver[123]: segfault at 0 in /private/driver_monado.so[0+123]\n"
                "SIGABRT; last loaded /private/libpulse.so\n"
                "SIGBUS in /private/driver_monado.so-backup\n"
                "SIGILL; previously in vrserver\n"
                "SIGSEGV in /private/unknown.so\n"
            ),
            {
                "fault-module-driver": 1,
                "SIGABRT": 1,
                "SIGSEGV": 1,
                "SIGBUS": 1,
                "SIGILL": 1,
                "fault-module-unknown": 4,
            },
        )
