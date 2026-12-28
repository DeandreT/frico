# SPDX-License-Identifier: MIT
import subprocess
import unittest
from unittest.mock import Mock, call

from seat_foreground import REQUIRED, fields, foreground

STATE = "Active=yes\nSeat=seat0\nRemote=no\nExtra=ignored\nUser=1000\nName=steamos\n"


class Foreground(unittest.TestCase):
    def test_unfiltered_session_and_order(self) -> None:
        query = Mock(side_effect=["1\n", STATE, "1\n"])
        self.assertEqual(foreground("1", query), "1")
        active = call("show-seat", "seat0", "-p", "ActiveSession", "--value")
        self.assertEqual(
            query.call_args_list, [active, call("show-session", "1"), active]
        )

    def test_fields_fail_closed_without_values(self) -> None:
        for key, expected in REQUIRED.items():
            line = f"{key}={expected}\n"
            for status, replacement in (
                ("empty", f"{key}=\n"),
                ("missing", ""),
                ("duplicate", line + line),
                ("duplicate", line + f"{key}=private\n"),
                ("rejected", f"{key}=private\n"),
            ):
                with self.assertRaisesRegex(ValueError, f"{key}:{status}") as error:
                    fields(STATE.replace(line, replacement))
                self.assertNotIn("private", str(error.exception))

    def test_empty_rotated_timeout_and_exit(self) -> None:
        for values, reason in (
            (["\n"], "empty"),
            (["1\n2"], "invalid"),
            (["2"], "generation changed"),
            (["1", STATE, "2"], "changed during query"),
            (["1", subprocess.TimeoutExpired("loginctl", 12)], "show-session timeout"),
            ([subprocess.CalledProcessError(1, "loginctl")], "show-seat exit 1"),
        ):
            with self.assertRaisesRegex((ValueError, RuntimeError), reason):
                foreground("1", Mock(side_effect=values))
