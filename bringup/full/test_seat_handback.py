# SPDX-License-Identifier: MIT
import unittest

from seat_handback import verify

RESET = b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n'
FAILED = b"""HANDBACK_EXT4_MOUNTED
SEAT_OBSERVE
LOGIN_GATE_FAILED
SEAT_FINISH
SEAT_EXIT exited 78
SEAT_HANDLER seat-journal.service exited 78
All filesystems, swaps, loop devices, MD devices and DM devices detached.
reboot: Restarting system
"""


class HandbackTest(unittest.TestCase):
    def test_require_guest_reset(self) -> None:
        for qmp in (
            b"",
            RESET * 2,
            RESET.replace(b"true", b"false"),
            RESET.replace(b"guest-reset", b"guest-shutdown"),
            b'{"event":"STOP"}\n' + RESET,
            b'{"event":"GUEST_PANICKED"}\n' + RESET,
        ):
            with self.subTest(qmp=qmp), self.assertRaises(RuntimeError):
                verify(FAILED, qmp, ["status", "login"], True)

    def test_require_guard_and_silent_host(self) -> None:
        calls = ["status", "login"]
        verify(FAILED, RESET, calls, True)
        for marker in (
            b"seat-journal.service",
            b"exited 78",
            b"detached.",
            b"SEAT_FINISH",
        ):
            with self.subTest(marker=marker), self.assertRaises(RuntimeError):
                verify(FAILED.replace(marker, b"missing"), RESET, calls, True)
        with self.assertRaises(RuntimeError):
            verify(FAILED, RESET, [*calls, "reboot"], True)

    def test_normal_path_excludes_handler(self) -> None:
        log = FAILED.replace(b"LOGIN_GATE_FAILED", b"LOGIN_GATE_PASSED")
        calls = ["status", "login", "login", "login", "reboot"]
        with self.assertRaises(RuntimeError):
            verify(log, RESET, calls, False)
        verify(
            log.replace(b"SEAT_HANDLER", b"").replace(b"78", b"0"), RESET, calls, False
        )
