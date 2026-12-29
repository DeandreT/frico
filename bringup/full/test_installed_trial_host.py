# SPDX-License-Identifier: MIT
"""Guarded trial host protocol on a synthetic connector and private PTY."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import json
import os
import select
import signal
import tempfile
import termios
from threading import Event
import time
from unittest import TestCase, skipUnless
from unittest.mock import patch

import root_acm
from test_root_acm import RootAcmFixture
import transfer


class GraphicalPersistence(TestCase):
    """Exercise the terminal sequence without opening a connector."""

    def test_graphical_results(self) -> None:
        for result in ("written", "verified", "unavailable"):
            with self.subTest(result=result):
                self.observe(result)

    def observe(self, result: str) -> None:
        incomplete = result == "unavailable"
        replies = {
            b"STATUS": "running",
            b"LOGIN": "active/running/success/? " * 4 + "111111",
            b"DISPLAY": "unknown/unknown/unknown/? " * 4
            + "?????1011 ? ? 123 456 77 2 "
            + "?/?/?/?/? " * 3
            + "boot-tail "
            + "?" * 38
            + " ? ? ? ? ? ? ?/?/? ?/?/?",
            b"HANDS": "unavailable" if incomplete else "connected away",
            b"XCPU": "0 0",
            b"VOLUME": "same 2 1",
            b"PERSISTENCE": result,
        }
        order: list[bytes] = []

        def query(
            fd: int,
            timeout: float,
            reboot: bool,
            kind: bytes = b"STATUS",
            *,
            strict: bool,
        ) -> str:
            self.assertEqual(fd, stream.fileno())
            self.assertTrue(strict)
            self.assertFalse(reboot)
            order.append(kind)
            return replies[kind]

        def finish(fd: int, port: str, check: Callable[[], None]) -> str:
            self.assertEqual((fd, port), (stream.fileno(), "1-3"))
            check()
            order.append(b"RETURN")
            return "running"

        with (
            tempfile.TemporaryFile() as stream,
            patch.object(
                transfer, "_installed", return_value=nullcontext(stream.fileno())
            ),
            patch.object(transfer, "root_acm") as root,
            patch.object(transfer, "time") as clock,
            patch.object(transfer.client, "_query", query),
            patch.object(transfer, "_return", finish),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            root._endpoint.return_value = ("file", os.fstat(stream.fileno()).st_rdev)
            clock.monotonic.return_value = 0.0
            code = transfer.main(
                [
                    "1-3",
                    "--installed-trial",
                    "--display",
                    "--hands",
                    "--xcpu",
                    "--volume-metadata",
                    "--persistence",
                    "--return-on-unavailable",
                    "--reboot-bootloader",
                ]
            )
        self.assertEqual(code, int(incomplete), errors.getvalue())
        self.assertEqual(
            order,
            [
                b"STATUS",
                b"LOGIN",
                b"DISPLAY",
                b"LOGIN",
                b"DISPLAY",
                b"HANDS",
                b"XCPU",
                b"VOLUME",
                b"PERSISTENCE",
                b"RETURN",
            ],
        )
        self.assertEqual(
            output.getvalue().splitlines().count(f"persistence {result}"), 1
        )
        if incomplete:
            self.assertIn(
                "Incomplete observations: hands, persistence", errors.getvalue()
            )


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
    def sharp_trial(self, suffix: bytes, *, returns: bool) -> None:
        def peer(status: bytes) -> None:
            self.status(status)
            token = self.token(b"PANEL_ORDER")
            for kind in (b"PANEL_REASON", b"PANEL"):
                line = b"FRICO_OS_" + kind + b" " + token + b"\n"
                self.assertEqual(self.read(len(line)), line)
            self.reply(
                b"FRICO_PANEL_V1 " + token + b" 200 203 1 unavailable ? ? ? ?" + suffix
            )
            if not returns:
                return
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotIn(challenge, (status, token))
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            request = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(request)), request)
            self.link.unlink()

        result = self.attach(
            peer,
            "--sharp-panel",
            "--sharp-order",
            "--return-on-unavailable",
            "--reboot-bootloader",
        )
        self.assertEqual(result, 1)
        self.assertEqual("root USB detached" in self.output.getvalue(), returns)

    def test_sharp_order_legacy(self) -> None:
        self.sharp_trial(b"", returns=True)
        self.assertNotIn("journal_reason", self.output.getvalue())

    def test_sharp_order_coarse(self) -> None:
        self.sharp_trial(b" order", returns=True)
        self.assertIn('"journal_reason": "order"', self.output.getvalue())

    def test_sharp_order_return(self) -> None:
        self.sharp_trial(b" receipt-future", returns=True)
        self.assertIn("Incomplete observations: sharp-panel", self.errors.getvalue())
        (line,) = (
            s
            for s in self.output.getvalue().splitlines()
            if s.startswith("sharp-panel ")
        )
        self.assertEqual(
            json.loads(line.removeprefix("sharp-panel ")),
            {
                "before_us": 200,
                "after_us": 203,
                "dsi_enabled": True,
                "journal": "unavailable",
                "journal_reason": "receipt-future",
                "latest": dict.fromkeys(("prepare0", "prepare1", "wake0", "wake1")),
            },
        )

    def test_sharp_order_requires_matching_client(self) -> None:
        with (
            patch.object(transfer.client, "panel_order", None),
            patch.object(transfer, "_installed") as attach,
        ):
            with self.assertRaises(SystemExit):
                transfer.main([*self.args, "--sharp-panel", "--sharp-order"])
            attach.assert_not_called()

    def test_sharp_order_malformed_blocks_return(self) -> None:
        self.sharp_trial(b" guessed", returns=False)
        self.assertIn("invalid panel journal reason", self.errors.getvalue())

    def test_invalid_options_before_open(self) -> None:
        with patch.object(transfer, "_installed") as attach:
            for extra in (
                ["stream"],
                ["stream", "pin"],
                ["--feed-only"],
                ["--sharp-order"],
                ["--direct"],
                ["--capture-ufs", "unused"],
                ["--wait"],
                ["--wait-root", "7201"],
                ["--extra-minutes", "0"],
                ["--extra-minutes", "61"],
                ["--extra-minutes", "25", "--login-samples", "12"],
                ["--extra-minutes", "25", "--persistence"],
            ):
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as error:
                    transfer.main(["1-3", "--installed-trial", *extra])
                self.assertEqual(error.exception.code, 2)
            attach.assert_not_called()
            with self.assertRaises(SystemExit):
                transfer.main(["1-3", "stream", "pin", "--extra-minutes", "25"])

    def test_setup_duration(self) -> None:
        self.setup_schedule("elapsed")

    def test_setup_progress(self) -> None:
        self.setup_schedule("elapsed", progress=True)

    def test_setup_power_with_progress(self) -> None:
        self.setup_schedule("elapsed", progress=True, power=True)

    def test_setup_power_with_incomplete_progress(self) -> None:
        self.setup_schedule("unavailable", progress=True, power=True)

    def test_setup_power_early_finish(self) -> None:
        self.setup_schedule("early", progress=True, power=True)

    def test_setup_progress_early(self) -> None:
        self.setup_schedule("early", progress=True)

    def test_setup_progress_incomplete(self) -> None:
        self.setup_schedule("unavailable", progress=True)

    def test_setup_progress_malformed(self) -> None:
        self.setup_schedule("malformed", progress=True)

    def test_setup_progress_replacement(self) -> None:
        self.setup_schedule("changed", progress=True)

    def test_setup_progress_timeout(self) -> None:
        self.setup_schedule("timeout", progress=True)

    def test_setup_signal_and_incomplete_return(self) -> None:
        self.setup_schedule("early")

    def test_setup_bad_status_stops(self) -> None:
        self.setup_schedule("invalid")

    def test_setup_replacement_stops(self) -> None:
        self.setup_schedule("replacement")

    def test_setup_late_status_at_expiry_stops(self) -> None:
        self.setup_schedule("late-expiry")

    def test_setup_late_status_after_signal_stops(self) -> None:
        self.setup_schedule("late-signal")

    def test_setup_missed_checks_do_not_accumulate(self) -> None:
        now = 0.0
        checks = []

        def pause(seconds: float) -> None:
            nonlocal now
            now += seconds if now else 73

        def status(fd: int, timeout: int) -> str:
            self.assertEqual((fd, timeout), (7, 5))
            checks.append(now)
            return "running"

        with (
            patch.object(transfer, "time") as clock,
            patch.object(transfer.client, "status_once", status),
        ):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            transfer._setup_window(7, 2, lambda: None, lambda: False)
        self.assertEqual(checks, [0, 73, 90, 120])

    def setup_schedule(
        self, case: str, *, progress: bool = False, power: bool = False
    ) -> None:
        now = 0.0
        prior = signal.getsignal(signal.SIGUSR1)
        count = 11 if case == "elapsed" else 2
        start = (count - 1) * 30
        end = start + (7 if case in ("early", "late-signal") else 1500)

        def pause(seconds: float) -> None:
            nonlocal now
            if seconds <= 0.05:
                time.sleep(seconds)
                return
            now += seconds
            if case in ("early", "late-signal") and now == end:
                signal.raise_signal(signal.SIGUSR1)

        def answer(kind: bytes, body: bytes) -> bytes:
            token = self.token(kind)
            self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + body)
            return token

        def peer(status: bytes) -> None:
            nonlocal now
            self.status(status)
            check = status
            for i in range(count):
                final = i == count - 1
                if final:
                    for due in [*range(start, end, 30), end]:
                        check = self.token(b"STATUS")
                        self.assertEqual(now, due)
                        if case.startswith("late-") and due == end:
                            now += 6 if case == "late-signal" else 5
                            self.status(check)
                            return
                        if case == "invalid":
                            self.reply(
                                b"FRICO_OS_V1 " + check + b" pid1=systemd state=offline"
                            )
                            return
                        if case == "replacement":
                            (self.device / "devnum").write_text("18\n")
                            self.status(check)
                            return
                        self.status(check)
                        if progress and due < end:
                            if case == "timeout":
                                self.token(b"PSI2")
                                return
                            if case == "malformed":
                                answer(b"PSI2", b"broken")
                                return
                            if case == "changed":
                                token = self.token(b"PSI2")
                                (self.device / "devnum").write_text("18\n")
                                self.reply(
                                    b"FRICO_PSI2_V1 "
                                    + token
                                    + b" unavailable / unavailable"
                                )
                                return
                            us = int(now * 1_000_000)
                            pressure = f"{us} {us + 1} 1 3 2 5 4"
                            net = f"{us + 2} {us + 3} 0 0 1 2 {us} 0 0 0 0 0"
                            if case == "unavailable":
                                if due == start:
                                    pressure = "unavailable"
                                if due == start + 60:
                                    net = "unavailable"
                            check = answer(b"PSI2", f"{pressure} / {net}".encode())
                        if power and due == start:
                            check = answer(b"POWER", b"87 ? 260 ? ? 000")
                self.login_samples([], 1)
                self.assertEqual(now, end if final else 30 * i)
                answer(
                    b"DISPLAY",
                    b"unknown/unknown/unknown/? " * 4
                    + b"????????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?",
                )
                for slot in range(1 if final else 6):
                    answer(
                        b"STARTUP", b"???? ? ? ? ? ? ? ? 100 ??? ? ? ? ? ? ? ? ? ? 0 0"
                    )
                    if not slot:
                        stamp = int(now * 1000) + 100
                        answer(
                            b"TRACKING2",
                            f"{max(0, i * 30000 - 29900)} {stamp} ok/0 ok/0".encode(),
                        )
                    us = int(now * 1_000_000) + 100
                    answer(
                        b"PSI2",
                        f"{us} {us + 30} 1 8 3 7 0 / {us + 40} {us + 50} 0 0 1 2 {us} 5 0 0 0 0".encode(),
                    )
            if power:
                check = answer(b"POWER", b"? discharging ? 40 5120 001")
            answer(b"HANDS", b"unavailable" if case == "early" else b"unknown unknown")
            last = answer(b"PRESENT", b"missing missing")
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotIn(challenge, (status, last, check))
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
                "--extra-minutes",
                "25",
                *(["--setup-progress"] if progress else []),
                *(["--power", "--setup-power"] if power else []),
                "--login-samples",
                str(count),
                "--display",
                "--startup",
                "--tracking",
                "--tracking2",
                "--psi",
                "--interface-progress",
                "--hands",
                "--present-summary",
                "--return-on-unavailable",
                "--reboot-bootloader",
            )
        self.assertEqual(signal.getsignal(signal.SIGUSR1), prior)
        out = self.output.getvalue()
        self.assertEqual(result, int(case != "elapsed"), self.errors.getvalue())
        if case.startswith("late-"):
            self.assertIn(
                "installed status exceeded its deadline", self.errors.getvalue()
            )
            self.assertNotIn("login 2 ", out)
        if case in (
            "invalid",
            "replacement",
            "late-expiry",
            "late-signal",
            "malformed",
            "changed",
            "timeout",
        ):
            self.assertIn("installed setup window:", self.errors.getvalue())
            self.assertNotIn("root USB detached", out)
            self.assertNotIn("present-summary", out)
            return
        reason = "early" if case == "early" else "elapsed"
        self.assertIn(f"setup-window {reason} seconds={end - start}.0", out)
        self.assertIn("root USB detached", out)
        self.assertIn("present-summary", out)
        if case == "early":
            self.assertIn("Incomplete observations: hands", self.errors.getvalue())
        rows = out.splitlines()
        if power:
            (entry,) = [s for s in rows if s.startswith("setup-power ")]
            (terminal,) = [s for s in rows if s.startswith("power ")]
            (timing,) = [s for s in rows if s.startswith("setup-power-timing ")]
            initial = json.loads(entry.split(" ", 1)[1])["reading"]
            self.assertEqual(initial["capacity_percent"], 87)
            self.assertIsNone(initial["status"])
            self.assertFalse(initial["fan_fresh"])
            final = json.loads(terminal.split(" ", 1)[1])
            self.assertIsNone(final["capacity_percent"])
            self.assertEqual(final["fan_rpm"], 5120)
            elapsed = json.loads(timing.split(" ", 1)[1])["interval"]
            self.assertEqual(elapsed["elapsed_min_us"], (end - start) * 1_000_000)
            self.assertEqual(elapsed["elapsed_max_us"], (end - start) * 1_000_000)
        else:
            self.assertNotIn("setup-power", out)
        extra = [
            json.loads(s.split(" ", 2)[2])
            for s in rows
            if s.startswith("setup-progress ")
        ]
        self.assertEqual(len(extra), (1 if case == "early" else 50) if progress else 0)
        if progress:
            self.assertEqual(extra[0]["interval"], "baseline")
            if case != "early":
                self.assertEqual(extra[1]["delta"]["rx_bytes"], 30_000_000)
                self.assertEqual(extra[-1]["host_elapsed_us"], 1_470_000_000)
        if case == "unavailable":
            self.assertFalse(extra[0]["psi_available"])
            self.assertEqual(extra[2]["interval"], "unavailable")
            self.assertEqual(extra[3]["interval"], "baseline")
            self.assertIn(
                "Incomplete observations: setup-progress 0, setup-progress 2",
                self.errors.getvalue(),
            )
        self.assertEqual(sum(s.startswith("login ") for s in rows), count)
        for name in ("psi", "interface"):
            (line,) = [s for s in rows if s.startswith(f"{name} {count}.0 ")]
            self.assertEqual(json.loads(line.split(" ", 2)[2])["interval"], "baseline")
        (line,) = [s for s in rows if s.startswith(f"tracking {count} ")]
        tracking = json.loads(line.split(" ", 2)[2])
        self.assertTrue(tracking["gap"] and tracking["baseline"])
        self.assertIsNone(tracking["previous_sample"])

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
