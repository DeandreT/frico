# SPDX-License-Identifier: MIT
"""Generated installed-only presentation slots over one exclusive PTY."""

import json
import time
import unittest
from unittest.mock import patch

import test_installed_trial_host as installed
import transfer

POLL = b"observed/time/wait-zero/?/?/?/?/?/? overlap"
INIT = b"partial ready valid/8/1 ok ? ? ? ? ?"
UPDATE = b"appended/0/00100100 tail/0/00000100 tail/0/01100000"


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
    def test_preflight(self) -> None:
        graphical = [*self.args, "--display"]
        with patch.object(transfer, "_installed") as attach:
            for name in ("present_poll", "pico_init"):
                flag = "--" + name.replace("_", "-")
                for args in (self.args, ["1-3", "stream", "pin", "--display"]):
                    with self.assertRaises(SystemExit):
                        transfer.main([*args, flag])
                for target in (transfer.client, transfer.client.observations):
                    with (
                        patch.object(target, name, None),
                        self.assertRaises(SystemExit),
                    ):
                        transfer.main([*graphical, "--present-poll", "--pico-init"])
            with self.assertRaises(SystemExit):
                transfer.main([*graphical, "--present-summary", "--present-poll"])
            with (
                patch.object(transfer.client, "observations", None),
                self.assertRaises(SystemExit),
            ):
                transfer.main([*graphical, "--pico-init"])
            attach.assert_not_called()

    def test_default(self) -> None:
        self.schedule()

    def test_updater(self) -> None:
        self.schedule(poll=POLL, init=INIT, update=UPDATE)

    def test_updater_missing(self) -> None:
        self.schedule(update=b"changed unavailable unavailable")

    def test_updater_malformed(self) -> None:
        self.schedule(update=b"private", failure=b"UPDATER")

    def test_updater_replaced(self) -> None:
        self.schedule(update=UPDATE, failure=b"UPDATER", replace=True)

    def test_updater_preflight(self) -> None:
        with patch.object(transfer, "_installed") as attach:
            with self.assertRaises(SystemExit):
                transfer.main([*self.args, "--updater"])
            for module in (transfer.client, transfer.client.observations):
                for name in ("update_base", "updater"):
                    with (
                        patch.object(module, name, None),
                        self.assertRaises(SystemExit),
                    ):
                        transfer.main([*self.args, "--display", "--updater"])
            attach.assert_not_called()

    def test_poll(self) -> None:
        self.schedule(poll=POLL)

    def test_init(self) -> None:
        self.schedule(init=INIT)

    def test_both(self) -> None:
        self.schedule(poll=POLL, init=INIT, persistence=True)

    def test_unavailable_preserves_incomplete(self) -> None:
        self.schedule(poll=b"missing lost", init=b"unavailable", incomplete=True)

    def test_v1_with_init(self) -> None:
        self.schedule(b"missing missing", init=b"ambiguous")

    def test_malformed_poll_stops(self) -> None:
        self.schedule(poll=b"missing private", init=INIT, failure=b"PRESENT2")

    def test_malformed_init_stops(self) -> None:
        self.schedule(poll=POLL, init=b"private", failure=b"PICOINIT")

    def test_replaced_poll_stops(self) -> None:
        self.schedule(poll=POLL, init=INIT, failure=b"PRESENT2", replace=True)

    def test_replaced_init_stops(self) -> None:
        self.schedule(poll=POLL, init=INIT, failure=b"PICOINIT", replace=True)

    def test_timeout_stops(self) -> None:
        self.schedule(poll=POLL, init=INIT, failure=b"PRESENT2", timeout=True)

    def test_order_and_return(self) -> None:
        self.schedule(b"observed/truncated/rt/timeout-rt/advanced-nextadvanced missing")

    def test_no_slots_still_returns(self) -> None:
        self.schedule(b"invalid missing")

    def test_phase_race_still_returns(self) -> None:
        self.schedule(b"phase-race/truncated unknown/unknown")

    def schedule(
        self,
        slots: bytes | None = None,
        *,
        poll: bytes | None = None,
        init: bytes | None = None,
        update: bytes | None = None,
        failure: bytes | None = None,
        replace: bool = False,
        timeout: bool = False,
        incomplete: bool = False,
        persistence: bool = False,
    ) -> None:
        now = 0.0
        probes = [
            (b"PRESENT", "present-summary", slots, 1.0),
            (b"PRESENT2", "present-poll", poll, 1.0),
            (b"PICOINIT", "pico-init", init, 8.0),
            (b"UPDATER", "updater", update, 4.0),
        ]
        requested = [
            "--" + label for _, label, body, _ in reversed(probes) if body is not None
        ]
        tokens: list[bytes] = []
        received: list[bytes] = []
        if persistence:
            requested.append("--persistence")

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

            if update is not None:
                tokens.append(answer(b"UPDATEBASE", b"existing/1/10000000"))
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
            tokens.append(
                answer(b"VOLUME", b"unavailable" if incomplete else b"same 2 1")
            )
            for kind, _, body, _ in probes:
                if body is None:
                    continue
                token = self.token(kind)
                self.assertEqual(now, 30)
                tokens.append(token)
                received.append(kind)
                if kind == failure:
                    if timeout:
                        return
                    if replace:
                        (self.device / "devnum").write_text("18\n")
                self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + body)
                if kind == failure:
                    return
            if persistence:
                tokens.append(answer(b"PERSISTENCE", b"verified"))
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotIn(challenge, (status, *tokens))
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
                *requested,
                "--reboot-bootloader",
                *(["--return-on-unavailable"] if incomplete or failure else []),
            )
            self.assertEqual(
                result, int(incomplete or failure is not None), self.errors.getvalue()
            )
            for kind, budget, count in (
                (b"UPDATEBASE", 1, int(update is not None)),
                (b"TRACKING3", 4.5, 2),
                (b"PSI2", 0.5, 7),
                *((k, budget, int(k in received)) for k, _, _, budget in probes),
                (b"STATUS_BOOTLOADER", 10, int(failure is None)),
            ):
                calls = [c for c in query.call_args_list if c.args[3:] == (kind,)]
                self.assertEqual(len(calls), count)
                self.assertTrue(
                    all(c.args[1] == budget and c.kwargs["strict"] for c in calls)
                )
        out = self.output.getvalue()
        self.assertEqual("update-base " in out, update is not None)
        rows = [
            json.loads(l.split(" ", 2)[2])
            for l in out.splitlines()
            if l.startswith("tracking ")
        ]
        self.assertEqual([r["controllers"]["sets"] for r in rows], [500, 750])
        errors = self.errors.getvalue()
        self.assertNotIn("private", out + errors)
        for token in tokens:
            self.assertNotIn(token.decode(), out + errors)
        for kind, label, body, _ in probes:
            lines = [
                line.split(" ", 1)[1]
                for line in out.splitlines()
                if line.startswith(label + " ")
            ]
            if kind not in received or kind == failure:
                self.assertEqual(lines, [])
            else:
                assert body is not None
                decoder = getattr(transfer.client.observations, label.replace("-", "_"))
                self.assertEqual(lines, [json.dumps(decoder(body.decode()))])
        self.assertEqual("root USB detached" in out, failure is None)
        if failure:
            self.assertEqual(received[-1], failure)
            if replace:
                self.assertIn("changed", errors)
            if timeout:
                self.assertIn("no matching", errors)
        if incomplete:
            self.assertIn("Incomplete observations: volume-metadata", errors)
