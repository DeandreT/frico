# SPDX-License-Identifier: MIT
import contextlib
import io
from pathlib import Path
import subprocess as sp
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import seat_direct as direct
from seat_exit37 import report
from test_seat_exit37 import TRACE


class Direct(unittest.TestCase):
    def test_original_server_at_entry_return(self) -> None:
        for status in (None, 0, -11):
            server = Mock()
            server.poll.side_effect = [None, None, status]
            with (
                self.subTest(status=status),
                patch.object(direct, "provider", return_value=True),
                patch.object(direct, "run_probe", return_value=True) as probe,
                patch.object(direct, "stage") as stage,
            ):
                self.assertIs(direct.compare(server, {}), status is None)
                probe.assert_called_once_with({}, direct=True)
                self.assertEqual(server.poll.call_count, 3)
                stage.assert_called_with(f"same server after entry={status is None}")

    def test_entry_exception_keeps_server_evidence(self) -> None:
        server = Mock()
        server.poll.side_effect = [None, None, 0]
        failure = RuntimeError("entry failed")
        with (
            patch.object(direct, "provider", return_value=True),
            patch.object(direct, "run_probe", side_effect=failure),
            patch.object(direct, "stage") as stage,
            self.assertRaises(RuntimeError) as caught,
        ):
            direct.compare(server, {})
        self.assertIs(caught.exception, failure)
        self.assertEqual(server.poll.call_count, 3)
        stage.assert_called_with("same server after entry=False")

    def test_provider_status_and_same_server(self) -> None:
        env = direct.environment()
        self.assertNotIn("FEX_ROOTFS", env)
        self.assertFalse(any(k.startswith("STEAM_LAUNCH_WRAPPER") for k in env))
        for rc, output, after, expected in (
            (0, b"PROVIDER=x86_64\n", None, True),
            (0, b"PROVIDER=x86_64\n", 0, False),
            (0, b"PROVIDER=aarch64\n", None, False),
            (-11, b"PROVIDER=x86_64\n", None, False),
        ):
            server = Mock()
            server.poll.side_effect = [None, after, None]
            with (
                TemporaryDirectory() as folder,
                patch.object(direct, "WORK", Path(folder)),
                patch.object(
                    sp, "run", return_value=sp.CompletedProcess([], rc, output)
                ) as run,
                patch.object(direct, "run_probe", return_value=True) as probe,
            ):
                self.assertEqual(direct.compare(server, env), expected)
                self.assertEqual(
                    run.call_args.kwargs["env"]["FEX_ROOTFS"], direct.PROVIDER
                )
                if expected:
                    probe.assert_called_once_with(env, direct=True)
                else:
                    probe.assert_not_called()

    def test_direct_lineage_and_handled_signal(self) -> None:
        trace = TRACE[TRACE.index("entry-11") :].replace("/entry", "./_v2-entry-point")
        trace = trace.replace(
            "FEX-12 [003] .... 1.060:",
            "FEX-12 [003] .... 1.055: signal_deliver: sig=7 errno=0 code=1 sa_handler=123 sa_flags=4\nFEX-12 [003] .... 1.060:",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            for sample, ok in (
                (trace, True),
                (trace.replace("sa_handler=123", "sa_handler=0"), False),
                (trace.replace("/usr/bin/FEX", "/other"), False),
            ):
                self.assertEqual(
                    report(
                        sample,
                        11,
                        ["./_v2-entry-point"],
                        {12: b"INNER_START t\nPROBE_PASS t\n"},
                        "t",
                    ),
                    ok,
                )

    def test_passive_timeout(self) -> None:
        server = Mock()
        server.wait.side_effect = sp.TimeoutExpired("FEXServer", 500)
        self.assertFalse(direct.passive(server))
        server.kill.assert_not_called()
        server.terminate.assert_not_called()
