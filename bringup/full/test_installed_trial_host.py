# SPDX-License-Identifier: MIT
"""Guarded trial host protocol on a synthetic connector and private PTY."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import io
import os
import select
import termios
from threading import Event
import time
from unittest import skipUnless
from unittest.mock import patch

import root_acm
from test_root_acm import RootAcmFixture
import transfer


class InstalledTrialFixture(RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        (self.device / "devnum").write_text("17\n")
        self.args = ["1-3", "--installed-trial", "--wait-root", "3"]
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))
        for target, name in ((transfer, "_upload"), (transfer.feed, "feed")):
            self.enterContext(patch.object(target, name, side_effect=AssertionError))

    def attach(self, peer: Callable[[bytes], None], *options: str) -> int:
        self.link.unlink()
        ready = Event()
        wait = transfer.wait_root
        original = termios.tcgetattr(self.slave)

        def device() -> None:
            self.assertTrue(ready.wait(2))
            self.link.symlink_to(self.device)
            status = self.token(b"STATUS")  # first bytes: no feeder greeting
            self.assertFalse(
                termios.tcgetattr(self.slave)[3] & (termios.ICANON | termios.ECHO)
            )
            with self.assertRaises(OSError):
                os.close(os.open(self.node, os.O_RDWR | os.O_NOCTTY))
            peer(status)

        with (
            patch.object(
                transfer,
                "wait_root",
                side_effect=lambda port, seconds: ready.set() or wait(port, seconds),
            ),
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(device)
            result = transfer.main([*self.args, *options])
            future.result()
            opened.assert_called_once()
        self.assertEqual(termios.tcgetattr(self.slave), original)
        self.assertFalse(select.select([self.master], [], [], 0)[0])
        self.assertNotIn("Root verified in RAM", self.output.getvalue())
        return result

    def status(self, token: bytes) -> None:
        self.reply(b"FRICO_OS_V1 " + token + b" pid1=systemd state=running")


class InstalledTrialTests(InstalledTrialFixture):
    def test_invalid_options_before_open(self) -> None:
        with patch.object(transfer, "_installed") as attach:
            for extra in (
                ["stream"],
                ["stream", "pin"],
                ["--feed-only"],
                ["--direct"],
                ["--capture-ufs", "unused"],
                ["--wait"],
                ["--wait-root", "7201"],
            ):
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                    transfer.main(["1-3", "--installed-trial", *extra])
                self.assertEqual(error.exception.code, 2)
            attach.assert_not_called()

    def test_stale_root_and_decoy_rejected(self) -> None:
        with patch.object(root_acm, "open_root") as opened:
            self.assertEqual(transfer.main(self.args), 1)
            self.assertIn("arm before", self.errors.getvalue())
            (self.device / "product").write_text("Frico Phoenix bootloader trial\n")
            self.assertEqual(transfer.main(self.args), 1)
            self.assertIn("single-function", self.errors.getvalue())
            opened.assert_not_called()

    def test_status_only(self) -> None:
        self.assertEqual(self.attach(self.status), 0)
        self.assertIn("systemd state=running", self.output.getvalue())

    def test_no_persistence_without_matching_client(self) -> None:
        with (
            patch.object(transfer.client, "persistence", None, create=True),
            self.assertRaises(SystemExit) as error,
        ):
            transfer.main([*self.args, "--persistence"])
        self.assertEqual(error.exception.code, 2)

    @skipUnless(hasattr(transfer.client, "persistence"), "requires paired trial client")
    def test_failed_persistence_still_allows_challenged_return(self) -> None:
        def peer(status: bytes) -> None:
            self.status(status)
            token = self.token(b"PERSISTENCE")
            self.reply(b"FRICO_PERSISTENCE_V1 " + token + b" failed")
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotEqual(challenge, token)
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        self.assertEqual(self.attach(peer, "--persistence", "--reboot-bootloader"), 1)
        self.assertIn("persistence failed", self.output.getvalue())
        self.assertIn("root USB detached", self.output.getvalue())

    @skipUnless(hasattr(transfer.client, "persistence"), "requires paired trial client")
    def test_malformed_persistence_blocks_return(self) -> None:
        def peer(status: bytes) -> None:
            self.status(status)
            self.reply(
                b"FRICO_PERSISTENCE_V1 " + self.token(b"PERSISTENCE") + b" unknown"
            )

        self.assertEqual(self.attach(peer, "--persistence", "--reboot-bootloader"), 1)
        self.assertIn("invalid persistence", self.errors.getvalue())

    def test_recommended_schedule_unavailable_late_hands_then_return(self) -> None:
        self.args = ["1-3", "--installed-trial"]
        now = 0.0

        def pause(seconds: float) -> None:
            nonlocal now
            if seconds <= 0.05:
                time.sleep(seconds)
            else:
                now += seconds

        def peer(status: bytes) -> None:
            self.status(status)
            for sample in range(2):
                self.login_samples([], 1)
                self.assertEqual(now, 30 * sample)
                self.reply(
                    b"FRICO_DISPLAY_V1 "
                    + self.token(b"DISPLAY")
                    + b" "
                    + b"unknown/unknown/unknown/? " * 4
                    + b"????????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?"
                )
                for slot in range(6 if sample == 0 else 1):
                    token = self.token(b"STARTUP")
                    self.assertEqual(now, sample * 30 + slot * 5)
                    self.reply(b"FRICO_STARTUP_V1 " + token + b" ????" + b" ?" * 20)
            self.reply(b"FRICO_HANDS_V1 " + self.token(b"HANDS") + b" unavailable")
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotEqual(status, challenge)
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        with patch.object(transfer, "time", wraps=time) as clock:
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            result = self.attach(
                peer,
                "--display",
                "--startup",
                "--hands",
                "--return-on-unavailable",
                "--reboot-bootloader",
            )
        self.assertEqual(result, 1)
        self.assertIn("Incomplete observations: hands\n", self.errors.getvalue())
        self.assertIn("hands: incomplete:", self.errors.getvalue())
        self.assertIn("root USB detached", self.output.getvalue())

    def test_normal_reply_cannot_authorize_return(self) -> None:
        def peer(status: bytes) -> None:
            self.status(status)
            self.status(self.token(b"STATUS_BOOTLOADER"))

        self.assertEqual(self.attach(peer, "--reboot-bootloader"), 1)
        self.assertIn("unexpected trial reply", self.errors.getvalue())

    def test_replacement_during_challenge(self) -> None:
        def peer(status: bytes) -> None:
            self.status(status)
            token = self.token(b"STATUS_BOOTLOADER")
            (self.device / "devnum").write_text("18\n")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=running"
            )

        self.assertEqual(self.attach(peer, "--reboot-bootloader"), 1)
        self.assertIn("connection changed", self.errors.getvalue())

    def test_offline_blocks_return(self) -> None:
        def peer(status: bytes) -> None:
            self.reply(b"FRICO_OS_V1 " + status + b" pid1=systemd state=offline")

        self.assertEqual(self.attach(peer, "--reboot-bootloader"), 1)
        self.assertIn("not starting or running", self.errors.getvalue())
