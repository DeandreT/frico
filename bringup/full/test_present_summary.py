# SPDX-License-Identifier: MIT
"""Generated installed-only presentation slots over one exclusive PTY."""

import json
import time
import unittest
from unittest.mock import patch

import test_installed_trial_host as installed
import transfer


class PresentTests(unittest.TestCase):
    def test_strict_projection(self) -> None:
        decode = transfer.client.observations.present_summary
        result = decode(
            "observed/truncated/rt/timeout-rt/advanced-nextadvanced phase-race/unknown"
        )
        self.assertEqual(result["first"]["later"], ["advanced", "nextadvanced"])
        self.assertIsNone(result["replacement"]["through_failure"])
        for bad in (
            "missing",
            "missing missing extra",
            "unknown/leak invalid",
            "observed/unknown/none/ok-ok/unknown missing",
            "observed/unknown/rt/timeout-other/unknown missing",
            "observed/unknown/none/base/advanced missing",
        ):
            with self.assertRaises(ValueError):
                decode(bad)


class InstalledPresent(installed.InstalledTrialFixture):
    def test_order_and_return(self) -> None:
        self.schedule(b"observed/truncated/rt/timeout-rt/advanced-nextadvanced missing")

    def test_no_slots_still_returns(self) -> None:
        self.schedule(b"invalid missing")

    def test_phase_race_still_returns(self) -> None:
        self.schedule(b"phase-race/truncated unknown/unknown")

    def schedule(self, slots: bytes) -> None:
        now = 0.0

        def pause(seconds: float) -> None:
            nonlocal now
            if seconds <= 0.05:
                time.sleep(seconds)
            else:
                now += seconds

        def peer(status: bytes) -> None:
            self.status(status)

            def answer(kind: bytes, body: bytes) -> bytes:
                token = self.token(kind)
                self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + body)
                return token

            for i in range(2):
                self.login_samples([], 1)
                self.assertEqual(now, 30 * i)
                answer(
                    b"DISPLAY",
                    b"unknown/unknown/unknown/? " * 4
                    + b"????????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?",
                )
                for slot in range(1 if i else 6):
                    token = self.token(b"STARTUP2")
                    # Releasing the reply lets the observer advance the clock.
                    self.assertEqual(now, 30 * i + 5 * slot)
                    self.reply(
                        b"FRICO_STARTUP2_V1 "
                        + token
                        + b" ???? ? ? ? ? ? ? ? 100 ??? ? ? ? ? ? ? ? ? ? 0 0 0/0"
                    )
                    if not slot:
                        answer(
                            b"TRACKING3",
                            f"{i * 30000} {(i + 1) * 30000} ok/0 ok/0 15/{'sample' if i else 'baseline'}/{500 + 250 * i}/{470 + 200 * i}/3/tracked/on/9/8/untracked/on/2/1".encode(),
                        )
                    stamp = int(now * 1000000) + 100
                    answer(
                        b"PSI2",
                        f"{stamp} {stamp + 30} 1 8 3 7 0 / {stamp + 40} {stamp + 50} 0 0 1 2 {stamp} 5 0 0 0 0".encode(),
                    )
            answer(b"VOLUME", b"same 2 1")
            prior = answer(b"PRESENT", slots)
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotIn(challenge, (status, prior))
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            cmd = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(cmd)), cmd)
            self.link.unlink()

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(
                transfer.client, "_query", wraps=transfer.client._query
            ) as query,
        ):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            result = self.attach(
                peer,
                "--display",
                "--startup",
                "--startup2",
                "--tracking",
                "--tracking2",
                "--tracking-detail",
                "--psi",
                "--interface-progress",
                "--volume-metadata",
                "--present-summary",
                "--reboot-bootloader",
                "--return-on-unavailable",
            )
            self.assertEqual(result, 0, self.errors.getvalue())
            for kind, timeout, count in (
                (b"TRACKING3", 4.5, 2),
                (b"PSI2", 0.5, 7),
                (b"PRESENT", 1.0, 1),
            ):
                calls = [c for c in query.call_args_list if c.args[3:] == (kind,)]
                self.assertEqual(len(calls), count)
                self.assertTrue(
                    all(c.args[1] == timeout and c.kwargs["strict"] for c in calls)
                )
        out = self.output.getvalue()
        rows = [
            json.loads(l.split(" ", 2)[2])
            for l in out.splitlines()
            if l.startswith("tracking ")
        ]
        self.assertEqual([r["controllers"]["sets"] for r in rows], [500, 750])
        self.assertIn('present-summary {"order": "claim-only"', out)
        self.assertIn("root USB detached", out)
