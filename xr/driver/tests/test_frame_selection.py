# SPDX-License-Identifier: MIT
"""Host-only serial controls; no guest or runtime inputs."""

import unittest

from frame_kms_guest import check_selection

END = [b"FRAME-SELECTION-END", b"FRAME finish 0"]
START = b"FRAME-STARTUP 0"


class SelectionTests(unittest.TestCase):
    def test_clean_with_or_without_stop(self) -> None:
        check_selection([START, *END])
        check_selection(
            [
                b"FRAME-REAP vrcompositor code=1 status=0",
                START,
                b"FRAME-SHUTDOWN 0",
                *END,
                b"FRAME-REAP vrserver code=1 status=0",
            ]
        )

    def test_completion_cannot_mask_command_failure(self) -> None:
        for command in (b"FRAME-STARTUP", b"FRAME-SHUTDOWN"):
            for code in (b"255", b"124", b"137", b"-9"):
                records = [START] if command == b"FRAME-SHUTDOWN" else []
                with (
                    self.subTest(command=command, code=code),
                    self.assertRaises(SystemExit),
                ):
                    check_selection([*records, command + b" " + code, *END])

    def test_reaped_failure_even_after_session_end(self) -> None:
        for outcome in (
            b"FRAME-REAP vrcompositor code=2 status=6",
            b"FRAME-REAP vrserver code=3 status=6",
            b"FRAME-REAP vrserver code=1 status=1",
        ):
            with self.subTest(outcome=outcome), self.assertRaises(SystemExit):
                check_selection([START, END[0], outcome, END[1]])

    def test_missing_or_conflicting_records(self) -> None:
        for lines in (
            END,
            [START, END[0]],
            [START, END[1]],
            [START, b"FRAME-STARTUP 255", *END],
            [START, b"FRAME-SHUTDOWN", *END],
            [START, END[0], b"FRAME finish 1"],
        ):
            with self.subTest(lines=lines), self.assertRaises(SystemExit):
                check_selection(lines)
