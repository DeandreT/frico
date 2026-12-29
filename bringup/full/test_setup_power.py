# SPDX-License-Identifier: MIT
"""Setup POWER on generated clocks and the installed host's private PTY."""

from contextlib import redirect_stdout
import io
import json
import time
import unittest
from unittest.mock import Mock, patch

import test_installed_trial_host as installed
import transfer


class PowerTrial(installed.InstalledTrialFixture):
    def test_arguments(self) -> None:
        hold = ["--extra-minutes", "1"]
        options = [*self.args, "--setup-power"]
        with patch.object(transfer, "_installed", side_effect=AssertionError):
            for flags in ([], ["--power"], hold):
                with self.subTest(flags=flags), self.assertRaises(SystemExit):
                    transfer.main(options + flags)
            with (
                patch.object(transfer.client, "power", None),
                self.assertRaises(SystemExit),
            ):
                transfer.main([*options, *hold, "--power"])
            with self.assertRaises(SystemExit):
                transfer.main(
                    ["1-3", "stream", "pin", *hold, "--power", "--setup-power"]
                )

    def test_terminal_only(self) -> None:
        self.sequence("default")

    def test_all_unknown(self) -> None:
        self.sequence("unknown")

    def test_bad_entry(self) -> None:
        self.sequence("invalid")

    def test_bad_terminal_token(self) -> None:
        self.sequence("token")

    def test_changed_entry_endpoint(self) -> None:
        self.sequence("changed")

    def test_late_terminal(self) -> None:
        self.sequence("late")

    def sequence(self, case: str) -> None:
        now = 0.0

        def pause(seconds: float) -> None:
            nonlocal now
            if seconds <= 0.05:
                time.sleep(seconds)
            else:
                now += seconds

        def peer(status: bytes) -> None:
            nonlocal now
            self.status(status)
            self.login_samples([], 1)
            for due in (30, 60, 90):
                token = self.token(b"STATUS")
                self.assertEqual(now, due)
                self.status(token)
                if due == 30 and case != "default":
                    token = self.token(b"POWER")
                    if case == "changed":
                        (self.device / "devnum").write_text("18\n")
                    data = b"unavailable" if case == "invalid" else b"? ? ? ? ? ???"
                    self.reply(b"FRICO_POWER_V1 " + token + b" " + data)
                    if case in ("invalid", "changed"):
                        return
            self.login_samples([], 1)
            terminal = self.token(b"POWER")
            if case == "late":
                now += 10
            if case == "token":
                terminal = b"!" * 16
            self.reply(b"FRICO_POWER_V1 " + terminal + b" ? ? ? ? ? ???")
            if case in ("late", "token"):
                return
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotEqual(challenge, terminal)
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        with patch.object(transfer, "time", wraps=time) as clock:
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            code = self.attach(
                peer,
                "--extra-minutes",
                "1",
                "--power",
                "--reboot-bootloader",
                *([] if case == "default" else ["--setup-power"]),
            )
        out = self.output.getvalue()
        success = case in ("default", "unknown")
        self.assertEqual(code, int(not success), self.errors.getvalue())
        self.assertEqual("root USB detached" in out, success)
        self.assertEqual("setup-power-timing " in out, case == "unknown")
        self.assertEqual("setup-power " in out, case in ("unknown", "late", "token"))
        if success:
            (line,) = [line for line in out.splitlines() if line.startswith("power ")]
            self.assertEqual(list(json.loads(line[6:]).values()), [None] * 8)


class EntryTiming(unittest.TestCase):
    def test_window(self) -> None:
        for mode in (
            "pair",
            "finish",
            "during-psi",
            "during-power",
            "budget",
            "late",
            "transport",
        ):
            with self.subTest(mode=mode):
                self.simulate(mode)

    def simulate(self, mode: str) -> None:
        now = 100.0
        finish = False
        statuses: list[float] = []
        requests: list[float] = []

        def pause(seconds: float) -> None:
            nonlocal now
            now += seconds

        def status(fd: int, timeout: int) -> str:
            nonlocal finish
            statuses.append(now)
            if mode == "finish":
                finish = True
            return "running"

        def progress(*_: object) -> None:
            nonlocal finish, now
            if mode == "during-psi":
                finish = True
            if len(statuses) == 1 and mode == "budget":
                now += 20  # Only ten seconds remain, so the entry read must skip.

        def power(fd: int, timeout: int, *, strict: bool) -> dict[str, int]:
            nonlocal finish, now
            self.assertEqual((fd, timeout, strict), (7, 10, True))
            requests.append(now)
            if mode == "transport":
                raise OSError("disconnected")
            if mode == "during-power":
                finish = True
            now += 10 if mode == "late" else 0.25
            return {"capacity_percent": 50}

        with (
            patch.object(transfer, "time") as clock,
            patch.object(transfer.client, "power", power),
            patch.object(transfer.client, "status_once", status),
            redirect_stdout(io.StringIO()) as out,
        ):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            pair = transfer.SetupPower(transfer.client, clock.monotonic)
            observer = Mock()
            observer.sample.side_effect = progress
            check = Mock()

            def window() -> None:
                transfer._setup_window(7, 1, check, lambda: finish, observer, pair)

            if mode in ("late", "transport"):
                with self.assertRaises(TimeoutError if mode == "late" else OSError):
                    window()
                self.assertEqual(requests, [100])
                return
            window()
            skipped = mode in ("finish", "during-psi", "budget")
            self.assertEqual(requests, [] if skipped else [100])
            if not finish:
                self.assertEqual(statuses, [100, 130, 160])
            pair.observe(7, check)
            text = out.getvalue()
            timing = json.loads(text.split("setup-power-timing ")[1])
            if skipped:
                self.assertIsNone(timing["interval"])
                self.assertIn(
                    "skipped_budget" if mode == "budget" else "skipped_finish", text
                )
            elif mode == "pair":
                self.assertEqual(
                    timing["interval"],
                    {
                        "elapsed_min_us": 59_750_000,
                        "elapsed_max_us": 60_250_000,
                    },
                )
