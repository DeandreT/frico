# SPDX-License-Identifier: MIT
"""Synthetic sysfs, private PTYs and the production feeder and status client."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

import root_acm
import transfer

sys.path.append(str(Path(__file__).resolve().parents[1] / "root-status"))
import client
from test_root_acm import RootAcmFixture


class TransferCliTests(unittest.TestCase):
    def test_early_platform_independent_windows(self) -> None:
        marker = {"source": "steamvr", "event": "platform_rejection", "ms": 245852}
        report = {
            "journal_first": [marker, dict(marker, source="vrstartup")],
            "journal_last": [marker, dict(marker, event="repair", ms=20)],
            "vrcompositor": {"events": ["platform_rejection"]},
        }
        self.assertEqual(transfer._rejections(report), {245852})
        report.update(
            journal_first=None, journal_last=[dict(marker, source="vrserver")]
        )
        self.assertEqual(transfer._rejections(report), set())
        for body, timing in (
            ("limited 512 0 0 ? ? ?", "missed"),
            ("unavailable ? ? ? ? ? ?", "unavailable"),
            (
                "tail 1 0 1 other 245852999/other/unknown 245852999/other/unknown",
                "same_ms",
            ),
            (
                "tail 1 0 1 other 245853000/other/unknown 245853000/other/unknown",
                "unrelated",
            ),
            (
                "tail 2 0 2 other 245851999/other/unknown 245853000/other/unknown",
                "unrelated",
            ),
            (
                "tail 3 0 3 other 245851999/other/unknown 245853000/other/unknown",
                "ambiguous",
            ),
            (
                "tail 2 0 2 other 245852001/other/unknown 245852001/other/unknown",
                "ambiguous",
            ),
        ):
            with patch.object(
                client, "_query", return_value="virt virt virt virt " + body
            ):
                window = transfer._early_window({245852}, client.platform(1))
            self.assertEqual(window["timing"], timing)
            self.assertNotIn("journal_exe", json.dumps(window))

    def test_direct_terminal_validation(self) -> None:
        for legacy in (1, 2):
            report = transfer._direct(f"passed 10 1 ? 90 3 1 2 {legacy}")
            self.assertEqual(report["release"], 2)
            self.assertIs(report["legacy_fb"], legacy == 2)
        self.assertEqual(
            transfer._direct("timeout 7 0 ? 90 1 1 1 1")["state"], "timeout"
        )
        self.assertIsNone(transfer._direct("failed 6 9 ? 90 3 2 2 0")["legacy_fb"])
        for payload in (
            "failed",
            "passed 10 1 ? 90 3 1 2",
            "failed 6 9 ? 90 3 2 2",
            "passed 10 1 ? 90 3 1 2 0",
            "passed 10 1 ? 90 3 1 1 1",
            "failed 6 9 ? 90 3 13 2 1",
            "unavailable extra",
            "failed 10 1 ? 90 3 1 2 1",
            "pending 7 0 -2147483649 90 1 1 1 2",
            "failed 1 3 ? 0 0 0 0 0 extra",
        ):
            with self.assertRaises(ValueError):
                transfer._direct(payload)

    def test_isolated_help_outside_checkout(self) -> None:
        script = Path(__file__).resolve().with_name("transfer.py")
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(
                [sys.executable, "-IB", script, "--help"],
                cwd=cwd,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
        self.assertIn("--feed-only", result.stdout)
        self.assertIn("--login-samples COUNT", result.stdout)
        self.assertIn("--return-on-unavailable", result.stdout)
        self.assertIn("--sharp-panel", result.stdout)
        for name in (
            "--steamvr",
            "--platform",
            "--vkd3d",
            "--dxvk",
            "--audio",
            "--hands",
        ):
            self.assertIn(name, result.stdout)
        self.assertNotIn("--pair", result.stdout)


class ObservationDeadlines(RootAcmFixture):
    def test_detach_observation(self) -> None:
        for replaced in (False, True):
            for wake, observed in ((0, 0), (29, 29.999), (29, 30), (29, 31), (31, 31)):
                with self.subTest(replaced=replaced, wake=wake, observed=observed):
                    self.detach(replaced, wake, observed)

    def detach(self, replaced: bool, wake: float, observed: float) -> None:
        original = termios.tcgetattr(self.slave)
        initial = self.link.stat()
        other = self.root.stat()
        now = 0.0
        calls = 0

        def lookup() -> os.stat_result:
            nonlocal calls, now
            calls += 1
            if calls == 1 or (wake and calls == 2):
                return initial
            now = observed
            if replaced:
                return other
            raise FileNotFoundError

        def pause(seconds: float) -> None:
            nonlocal now
            self.assertEqual(seconds, 0.05)
            now = wake

        with (
            patch.object(Path, "stat", side_effect=lookup),
            patch.object(transfer, "time") as clock,
            patch.object(
                client, "reboot_bootloader", return_value="running"
            ) as request,
        ):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = pause
            if observed < 30:
                self.assertEqual(transfer._return(self.slave, "1-3"), "running")
            else:
                with self.assertRaisesRegex(
                    TimeoutError,
                    "request written; late observation; return unconfirmed",
                ):
                    transfer._return(self.slave, "1-3")
            request.assert_called_once_with(self.slave)
            self.assertEqual(clock.sleep.call_count, int(bool(wake)))
        self.assertEqual(termios.tcgetattr(self.slave), original)

    def test_pending_output_still_stops_after_two_seconds(self) -> None:
        original = termios.tcgetattr(self.slave)
        with (
            patch.object(transfer, "time") as clock,
            patch.object(transfer.fcntl, "ioctl") as drain,
            patch.object(
                client, "reboot_bootloader", return_value="running"
            ) as request,
        ):
            clock.monotonic.side_effect = [0, 0, 2]
            with self.assertRaisesRegex(TimeoutError, "output did not drain"):
                transfer._return(self.slave, "1-3")
            request.assert_called_once_with(self.slave)
            self.assertEqual(drain.call_count, 2)
        self.assertEqual(termios.tcgetattr(self.slave), original)

    def test_strict_passive_replies(self) -> None:
        (self.device / "devnum").write_text("17\n")
        for kind, budget in ((b"VOLUME", 8), (b"POWER", 10)):
            for arrival in (0, budget - 0.001, budget, budget + 1):
                with self.subTest(kind=kind, arrival=arrival):
                    self.passive(kind, budget, arrival)

    def passive(self, kind: bytes, budget: int, arrival: float) -> None:
        now = 0.0
        duration = 4 if arrival else 0
        payload = b"same 2 1" if kind == b"VOLUME" else b"80 charging 310 ? ? 001"
        args = ["1-3", "--installed-trial", "--reboot-bootloader"]
        args.append("--volume-metadata" if kind == b"VOLUME" else "--power")

        def send(fd: int, data: bytes, deadline: float) -> None:
            nonlocal now
            self.assertEqual(deadline, budget)
            self.assertEqual(data, b"\nFRICO_OS_" + kind + b" aaaaaaaaaaaaaaaa\n")
            now = duration

        def wait(
            readers: list[int], writers: list[int], errors: list[int], left: float
        ) -> tuple[list[int], list[int], list[int]]:
            nonlocal now
            if arrival > now + left:
                now += left
                return [], [], []
            now = arrival
            os.write(
                self.master,
                b"FRICO_" + kind + b"_V1 aaaaaaaaaaaaaaaa " + payload + b"\n",
            )
            return select.select(readers, writers, errors, 1)

        with (
            patch.object(transfer, "_installed", return_value=nullcontext(self.slave)),
            patch.object(transfer, "time"),
            patch.object(client, "status", return_value="running"),
            patch.object(client, "login", return_value={}),
            patch.object(client, "time") as clock,
            patch.object(client.secrets, "token_hex", return_value="a" * 16),
            patch.object(client, "_send", side_effect=send) as sent,
            patch.object(client, "select") as poll,
            patch.object(transfer, "_return", return_value="running") as challenge,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as error,
        ):
            clock.monotonic.side_effect = lambda: now
            poll.select.side_effect = wait
            try:
                result = transfer.main(args)
            finally:
                termios.tcflush(self.slave, termios.TCIFLUSH)
            sent.assert_called_once()
            self.assertEqual(challenge.call_count, int(arrival < budget))
            self.assertEqual(result, int(arrival >= budget), error.getvalue())
            poll.select.assert_called_once_with([self.slave], [], [], budget - duration)


class EarlyPlatformTests(RootAcmFixture):
    def test_incomplete_kit_rejected_before_open(self) -> None:
        for mode in ("--display", "--direct"):
            with (
                patch.object(client, "HAS_OBSERVATIONS", False),
                patch.object(root_acm, "open_root") as opened,
                redirect_stderr(io.StringIO()) as errors,
                self.assertRaises(SystemExit),
            ):
                transfer.main(self.command(mode))
            opened.assert_not_called()
            self.assertIn("status_observations.py", errors.getvalue())

    def test_generated_rejections_and_missing_terminal_tail(self) -> None:
        self.schedule(False)

    def test_final_volume_after_all_windows(self) -> None:
        self.schedule(True)

    def test_startup2_and_final_volume_share_schedule(self) -> None:
        self.schedule(volume=True, paired=True)

    def test_psi_uses_only_remaining_slot_time(self) -> None:
        self.schedule(volume=True, paired=True, psi=True)

    def test_psi_with_legacy_startup(self) -> None:
        self.schedule(volume=False, psi=True)

    def test_tracking2_replaces_tracking_in_combined_schedule(self) -> None:
        self.schedule(volume=True, paired=True, interval=True)

    def test_graphical_diagnostics_together(self) -> None:
        self.schedule(volume=True, paired=True, interval=True, psi=True)

    def test_stock_replaces_tracking_in_graphical_schedule(self) -> None:
        self.schedule(volume=True, paired=True, stock=True, psi=True)

    def test_tracking_detail_in_basalt_schedule(self) -> None:
        self.schedule(volume=True, paired=True, interval=True, psi=True, optical=True)

    def test_tracking_detail_in_stock_schedule(self) -> None:
        self.schedule(volume=True, paired=True, stock=True, psi=True, optical=True)

    def test_interface_uses_existing_pressure_slot(self) -> None:
        self.schedule(
            volume=True,
            paired=True,
            interval=True,
            psi=True,
            optical=True,
            progress=True,
        )

    def schedule(
        self,
        volume: bool,
        paired: bool = False,
        interval: bool = False,
        psi: bool = False,
        stock: bool = False,
        optical: bool = False,
        progress: bool = False,
    ) -> None:
        (self.device / "devnum").write_text("17\n")
        combined = (interval or stock) and psi
        terminal = ["--power", "--services", "--turnip", "--vkd3d", "--audio"]
        args = self.command(
            "--display",
            "--startup",
            *(terminal if combined else []),
            *(["--startup2"] if paired else []),
            "--early-platform",
            "--login-samples",
            "11",
            "--hands",
            "--hands-on-display",
            "--tracking",
            *(["--tracking2"] if interval else []),
            *(["--stock-tracking"] if stock else []),
            *(["--tracking-detail"] if optical else []),
            "--steamvr",
            "--platform",
            "--sharp-panel",
            "--aborts",
            *(["--xcpu"] if paired else []),
            *(["--volume-metadata"] if volume else []),
            *(["--psi"] if psi else []),
            *(["--interface-progress"] if progress else []),
            "--return-on-unavailable",
            "--reboot-bootloader",
        )
        now = [0.0]

        def answer(kind: bytes, data: bytes, cost: float = 0) -> None:
            token = self.token(kind)
            now[0] += cost
            self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + data)

        def peer() -> None:
            self.accept_root()
            status = self.token(b"STATUS")
            self.reply(b"FRICO_OS_V1 " + status + b" pid1=systemd state=running")
            for sample in range(1, 12):
                self.login_samples([], 1)
                start = (sample - 1) * 30
                self.assertEqual(now[0], start)
                answer(
                    b"DISPLAY",
                    b"unknown/unknown/unknown/? " * 4
                    + (b"?????1011" if sample == 2 else b"?????????")
                    + b" ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?",
                    23 if sample == 11 else 0,
                )
                for slot in range(1 if sample == 11 else 6):
                    if (sample, slot) == (9, 3):
                        continue  # Slow second classification consumed this slot.
                    kind = b"STARTUP2" if paired else b"STARTUP"
                    token = self.token(kind)
                    self.assertEqual(now[0], start + (23 if sample == 11 else slot * 5))
                    head = b"1-7-245852" if sample > 1 else b"0"
                    tail = b"0"
                    if (sample, slot) == (1, 5):
                        tail = b"1-7-245852"
                    if (sample, slot) >= (9, 2):
                        tail = b"1-7-471662"
                    if sample == 11:
                        tail = b"1-7-500000"
                    self.reply(
                        b"FRICO_"
                        + kind
                        + b"_V1 "
                        + token
                        + b" ???? ? ? ? ? ? ? ? 100 ??? ? ? ? ? ? ? ? ? ? "
                        + head
                        + b" "
                        + tail
                        + (b" late" if paired and slot else b" 0/0" if paired else b"")
                    )
                    if slot == 0:
                        if sample == 2:
                            answer(b"HANDS", b"unknown unknown", 1)
                        hands = b" 10/sample/500/470/2/tracked/on/7/5/untracked/off/0/0"
                        if stock:
                            state = (
                                "baseline"
                                if sample == 1
                                else "changed"
                                if sample == 5
                                else "same"
                            )
                            detail = (
                                "advancing advancing advancing fresh positive"
                                if state == "same"
                                else "unknown unknown unknown unknown unknown"
                            )
                            answer(
                                b"STOCK2" if optical else b"STOCK",
                                f"{(start + 30) * 1000} completed running running running initialized {state} {detail} recent".encode()
                                + (
                                    f" {start * 1000}".encode()
                                    + hands
                                    + b" 12/sample/219/9000/0/7/93/0/0"
                                    if optical
                                    else b""
                                ),
                                1,
                            )
                        elif interval:
                            lane = "gap/0" if combined and sample == 5 else "ok/0"
                            data = f"{start * 1000} {(start + 30) * 1000} {lane} ok/0".encode()
                            answer(
                                b"TRACKING3" if optical else b"TRACKING2",
                                data + (hands if optical else b""),
                                1,
                            )
                        else:
                            answer(b"TRACKING", b"550000 ok ok", 1)
                    if (sample, slot) == (2, 0):
                        answer(
                            b"PLATFORM",
                            b"virt virt virt virt tail 1 0 1 other 245852123/other/vrserver 245852123/other/vrserver",
                            1,
                        )
                    if (sample, slot) == (9, 2):
                        answer(
                            b"PLATFORM",
                            b"virt virt virt virt unavailable ? ? ? ? ? ?",
                            7,
                        )
                    if psi and (sample, slot) != (9, 2):
                        stamp = int(now[0] * 1_000_000)
                        payload = f"{stamp} {stamp + 30} {stamp // 2} 8 3 7 0".encode()
                        if (sample, slot) == (10, 3):
                            payload = b"unavailable"
                        if progress:
                            payload += b" / " + (
                                b"unavailable"
                                if (sample, slot) == (10, 5)
                                else f"{stamp + 40} {stamp + 50} 0 0 1 2 {stamp} 5 0 0 0 0".encode()
                            )
                        answer(b"PSI2" if progress else b"PSI", payload, 0.25)
            if combined:
                answer(b"POWER", b"? ? ? ? ? ???")
                answer(b"SERVICES", b"missing/unknown/unknown/? " * 17 + b"0?")
            answer(b"STEAMVR", b"boot-tail ???????")
            answer(b"PLATFORM", b"virt virt virt virt limited 512 0 0 ? ? ?")
            if combined:
                answer(b"TURNIP", b"a650 1111111111111")
                answer(b"VKD3D", b"a650 1111111111111 111 1")
                answer(b"AUDIO", b"active/running/success/? " * 3 + b"110???")
            answer(b"PANEL", b"1 2 0 empty ? ? ? ?")
            answer(b"ABORTS", b"6 1 1 1 1 2 3 1", 7)
            if paired:
                answer(b"XCPU", b"1 1 123 unlimited/unlimited 100000/200000", 7)
            if volume:
                answer(b"VOLUME", b"same 2 1", 6)
            self.challenge(status)

        def pause(delay: float) -> None:
            if delay <= 0.05:
                time.sleep(delay)
            else:
                now[0] += delay

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.monotonic.side_effect = lambda: now[0]
            clock.sleep.side_effect = pause
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
        self.assertEqual(code, 1)
        self.assertIn("Incomplete observations: early-platform 9.2", errors.getvalue())
        lines = output.getvalue().splitlines()
        early = [s.split(" ", 2) for s in lines if s.startswith("early-platform ")]
        self.assertEqual([s[1] for s in early], ["2.0", "9.2", "skipped_budget"])
        first, second, skipped = [json.loads(s[2]) for s in early]
        self.assertEqual(first["marker_ms"], [245852])
        self.assertEqual(first["first"], {"monotonic_us": 245852123, "class": "other"})
        self.assertEqual(second["marker_ms"], [471662])
        self.assertEqual(second["timing"], "unavailable")
        self.assertEqual(skipped["marker_ms"], [500000])
        self.assertEqual(sum(s.startswith("startup ") for s in lines), 60)
        for line in lines:
            if line.startswith("startup "):
                _, number, data = line.split(" ", 2)
                report = json.loads(data)
                if paired:
                    self.assertEqual(
                        report["named_shm"],
                        {"status": "ok", "count": 0, "blocks_512": 0}
                        if number.endswith(".0")
                        else {"status": "late"},
                    )
                else:
                    self.assertNotIn("named_shm", report)
        self.assertEqual(sum(s.startswith("tracking ") for s in lines), 11)
        if combined:
            tracking = [
                json.loads(s.split(" ", 2)[2])
                for s in lines
                if s.startswith("tracking ")
            ]
            self.assertEqual(
                [t["gap"] for t in tracking], [i == 5 for i in range(1, 12)]
            )
            self.assertEqual(
                [t["previous_sample"] for t in tracking], [None, *range(1, 11)]
            )
            self.assertIn(
                "Incomplete observations: early-platform 9.2, psi 10.3",
                errors.getvalue(),
            )
        pressure = dict(s.split(" ", 2)[1:] for s in lines if s.startswith("psi "))
        network = dict(s.split(" ", 2)[1:] for s in lines if s.startswith("interface "))
        if progress:
            self.assertEqual(network.keys(), pressure.keys())
            self.assertEqual(network["9.2"], "skipped_budget")
            self.assertEqual(json.loads(network["9.4"])["interval"], "baseline")
            self.assertEqual(
                json.loads(network["10.3"])["delta"]["rx_bytes"], 5_000_000
            )
            self.assertEqual(network["10.5"], "unavailable")
            self.assertEqual(json.loads(network["11.0"])["interval"], "baseline")
            self.assertIn("interface 10.5", errors.getvalue())
        else:
            self.assertFalse(network)
        if psi:
            self.assertEqual(len(pressure), 60)
            self.assertEqual(pressure["9.2"], "skipped_budget")
            self.assertNotIn("9.3", pressure)
            self.assertIsNone(json.loads(pressure["9.4"])["delta_us"])
            self.assertEqual(pressure["10.3"], "unavailable")
            self.assertIsNone(json.loads(pressure["10.4"])["delta_us"])
            self.assertEqual(
                json.loads(pressure["1.2"])["delta_us"]["cpu_some"], 2_500_000
            )
        else:
            self.assertFalse(pressure)
        self.assertEqual(sum(s.startswith("xcpu ") for s in lines), int(paired))
        self.assertEqual(
            sum(s.startswith("volume-metadata ") for s in lines), int(volume)
        )
        self.assertTrue(
            any(s.startswith("platform ") and '"matches": 0' in s for s in lines)
        )
        self.assertTrue(
            any(s.startswith("aborts ") and '"perception": 1' in s for s in lines)
        )
        self.assertIn("root USB detached", lines[-1])

    def challenge(self, initial: bytes | None = None) -> None:
        token = self.token(b"STATUS_BOOTLOADER")
        self.assertNotEqual(token, initial)
        self.reply(b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=running")
        command = b"FRICO_OS_REBOOT_BOOTLOADER " + token + b"\n"
        self.assertEqual(self.read(len(command)), command)
        self.link.unlink()

    def test_independent_abort_counts_unavailable(self) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command(
            "--aborts", "--return-on-unavailable", "--reboot-bootloader"
        )

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            self.reply(b"FRICO_ABORTS_V1 " + self.token(b"ABORTS") + b" unavailable")
            self.challenge()

        with (
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            future.result()
        self.assertIn("aborts null", out.getvalue())
        self.assertIn("Incomplete observations: aborts", err.getvalue())
        self.assertIn("root USB detached", out.getvalue())

    def xcpu_return(self, payload: bytes, allow: bool, returns: bool) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command("--xcpu", "--reboot-bootloader")
        if allow:
            args.append("--return-on-unavailable")

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            self.reply(b"FRICO_XCPU_V1 " + self.token(b"XCPU") + b" " + payload)
            if returns:
                self.challenge()

        with (
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            future.result()
        self.assertEqual("root USB detached" in out.getvalue(), returns)
        self.assertIn("xcpu", err.getvalue())
        self.assertNotIn("private", out.getvalue() + err.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_xcpu_unavailable_return(self) -> None:
        self.xcpu_return(b"unavailable", True, True)

    def test_xcpu_default_stop(self) -> None:
        self.xcpu_return(b"unavailable", False, False)

    def test_xcpu_malformed_stops(self) -> None:
        self.xcpu_return(b"1 1 0 private absent", True, False)

    def volume_return(self, payload: bytes, allow: bool, returns: bool) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command("--volume-metadata", "--reboot-bootloader")
        if allow:
            args.append("--return-on-unavailable")

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            token = self.token(b"VOLUME")
            if payload:
                self.reply(b"FRICO_VOLUME_V1 " + token + b" " + payload)
            else:
                os.write(self.master, b"FRICO_VOLUME_V1 " + token + b" same 1")
            if returns:
                self.challenge()

        query = client._query

        def shortened(
            fd: int,
            timeout: float,
            reboot: bool,
            kind: bytes = b"STATUS",
            *,
            strict: bool = False,
            before_return: Callable[[], None] | None = None,
        ) -> str:
            return query(
                fd,
                0.25 if kind == b"VOLUME" else timeout,
                reboot,
                kind,
                strict=strict,
                before_return=before_return,
            )

        with (
            patch.object(client, "_query", shortened),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            future.result()
        self.assertEqual("root USB detached" in out.getvalue(), returns)
        self.assertIn("volume-metadata", err.getvalue())
        self.assertNotIn("private", out.getvalue() + err.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_volume_unavailable_allows_explicit_return(self) -> None:
        self.volume_return(b"unavailable", True, True)

    def test_volume_changed_stops_by_default(self) -> None:
        self.volume_return(b"changed", False, False)

    def test_volume_partial_timeout_stops_without_retry(self) -> None:
        self.volume_return(b"", True, False)

    def test_volume_malformed_blocks_return(self) -> None:
        self.volume_return(b"same private 1", True, False)


class HandsWindowTests(RootAcmFixture):
    def trial(self, case: str, paired: bool = False, interval: bool = False) -> None:
        (self.device / "devnum").write_text("17\n")
        tracking = case.startswith("tracking")
        startup = tracking or case in ("early", "unavailable")
        fallback = case == "fallback"
        fatal = case in (
            "malformed",
            "timeout",
            "disconnect",
            "tracking-bad",
            "tracking-timeout",
            "tracking-disconnect",
        )
        # Four trailing bits: server, compositor (irrelevant), Monado, socket.
        windows = [(b"1011", 18), (b"1011", 18)]
        if startup:
            # Second snapshot has room before STARTUP but not after.
            windows = [(b"111?", 0), (b"1011", 17), (b"1011", 1), (b"1011", 1)]
        elif fallback:
            windows = [(b"0111", 18), (b"11?1", 18), (b"1110", 18), (b"1011", 19)]
        args = self.command("--display", "--hands", "--hands-on-display", "--power")
        args.extend(["--login-samples", str(len(windows)), "--reboot-bootloader"])
        if startup:
            args.extend(["--startup", "--return-on-unavailable"])
        if paired:
            args.append("--startup2")
        if tracking:
            args.append("--tracking")
            if interval:
                args.append("--tracking2")
            windows[1] = (b"1011", 24)
        if case == "tracking-panel":
            args.extend(["--steamvr", "--platform", "--sharp-panel"])
        now = [0.0]
        observed = []

        def hands() -> None:
            token = self.token(b"HANDS")
            observed.append(now[0])
            if case == "timeout":
                return
            if case == "disconnect":
                self.master_file.close()
                return
            now[0] += 11
            payload = {
                "unavailable": b"unavailable",
                "malformed": b"connected away extra",
            }.get(case, b"connected away")
            self.reply(b"FRICO_HANDS_V1 " + token + b" " + payload)

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=degraded"
            )
            for i, (bits, latency) in enumerate(windows):
                self.login_samples([], 1)
                self.assertEqual(now[0], 30 * i)
                token = self.token(b"DISPLAY")
                now[0] += latency
                data = (
                    b"unknown/unknown/unknown/? " * 4
                    + b"?????"
                    + bits
                    + b" ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?"
                )
                self.reply(b"FRICO_DISPLAY_V1 " + token + b" " + data)
                if startup:
                    # Timely .0, no burst after slow DISPLAY or HANDS.
                    slots = [(0, 5, 10, 15, 20, 25), (17, 25), (1, 15, 20, 25), (1,)]
                    if tracking:
                        slots[1] = (24,)
                    for offset in slots[i]:
                        kind = b"STARTUP2" if paired else b"STARTUP"
                        token = self.token(kind)
                        self.assertEqual(now[0], 30 * i + offset)
                        now[0] += 2
                        self.reply(
                            b"FRICO_"
                            + kind
                            + b"_V1 "
                            + token
                            + b" ???? ? ? ? ? ? ? ? 100 ??? ? ? ? ? ? ? ? ? ? 0 0"
                            + (b" late" if paired else b"")
                        )
                        if i == 2 and offset == 1:
                            hands()
                        if tracking and offset == latency and i != 1:
                            kind = b"TRACKING2" if interval else b"TRACKING"
                            token = self.token(kind)
                            if case == "tracking-disconnect":
                                self.master_file.close()
                                return
                            if case == "tracking-timeout":
                                return
                            payload = {
                                0: b"100 ok ok imu-request/90/90",
                                2: b"unavailable",
                                3: b"500 ok ok imu-request/90/90 pose-thread/490/490",
                            }[i]
                            if interval:
                                payload = {
                                    0: b"0 100 ok/1 ir/90 ok/0",
                                    2: b"unavailable",
                                    3: b"100 500 ok/1 pt/490 ok/0",
                                }[i]
                            if case == "tracking-bad":
                                payload = b"100 ok ok imu-request/90/101"
                            self.reply(
                                b"FRICO_" + kind + b"_V1 " + token + b" " + payload
                            )
                            if fatal:
                                return
                elif not fallback and i == 0:
                    hands()
                    if fatal:
                        return
            self.reply(b"FRICO_POWER_V1 " + self.token(b"POWER") + b" ? ? ? ? ? ???")
            if fallback:
                hands()
            if case == "tracking-panel":
                self.reply(
                    b"FRICO_STEAMVR_V1 "
                    + self.token(b"STEAMVR")
                    + b" boot-tail ?1?????"
                )
                self.reply(
                    b"FRICO_PLATFORM_V1 "
                    + self.token(b"PLATFORM")
                    + b" virt virt virt virt tail 0 0 0 ? ? ?"
                )
                self.reply(
                    b"FRICO_PANEL_V1 " + self.token(b"PANEL") + b" 1 2 0 empty ? ? ? ?"
                )
            token = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=degraded"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + token + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        def pause(delay: float) -> None:
            if delay <= 0.05:
                time.sleep(delay)
            else:
                now[0] += delay

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = pause
            clock.monotonic.side_effect = lambda: now[0]
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
            opened.assert_called_once()
        self.assertEqual(
            code, int(fatal or tracking or case == "unavailable"), errors.getvalue()
        )
        if tracking and fatal:
            self.assertIn("tracking 1:", errors.getvalue())
            self.assertFalse(observed)
            self.assertNotIn("root USB detached", output.getvalue())
            if not self.master_file.closed:
                self.assertFalse(select.select([self.master], [], [], 0)[0])
            return
        self.assertEqual(observed, [109 if fallback else 63 if startup else 18])
        if not self.master_file.closed:
            self.assertFalse(select.select([self.master], [], [], 0)[0])
        self.assertEqual("root USB detached" in output.getvalue(), not fatal)
        if fatal:
            self.assertIn("hands:", errors.getvalue())
            self.assertNotIn("hands-window", output.getvalue())
            return
        lines = output.getvalue().splitlines()
        if tracking:
            baseline, skip, missing, final = [
                s for s in lines if s.startswith("tracking ")
            ]
            first = json.loads(baseline.split(" ", 2)[2])
            self.assertEqual(skip, "tracking 2 skipped_budget")
            self.assertIsNone(json.loads(missing.split(" ", 2)[2])["sample_ms"])
            result = json.loads(final.split(" ", 2)[2])
            self.assertTrue(result["gap"])
            self.assertEqual(result["previous_sample"], 1)
            if interval:
                self.assertTrue(first["baseline"])
                self.assertEqual(
                    result["lifecycle"]["events"], [{"event": "pose-thread", "ms": 490}]
                )
            else:
                self.assertEqual(first["events"]["imu-request"]["latest"], "baseline")
                self.assertEqual(result["events"]["imu-request"]["latest"], "previous")
                self.assertEqual(
                    result["events"]["pose-thread"]["latest"], "since_previous"
                )
            self.assertIn("Incomplete observations: tracking 3", errors.getvalue())
        (record,) = [line for line in lines if line.startswith("hands-window ")]
        self.assertEqual(
            json.loads(record.split(" ", 1)[1]),
            {
                "display_sample": None if fallback else 3 if startup else 1,
                "after_display_ms": None if fallback else 2000 if startup else 0,
                "duration_ms": 11000,
                "result": "unavailable" if case == "unavailable" else "answered",
            },
        )
        self.assertEqual(
            'hands {"left": "connected", "right": "away"}' in lines,
            case != "unavailable",
        )
        if case == "unavailable":
            self.assertIn("Incomplete observations: hands", errors.getvalue())

    def test_first_fitting_window_after_immediate_startup(self) -> None:
        self.trial("early")

    def test_tracking_after_hands_and_budget_gap(self) -> None:
        self.trial("tracking")

    def test_interval_budget_gap_and_return(self) -> None:
        self.trial("tracking", interval=True)

    def test_interval_timeout_stops(self) -> None:
        self.trial("tracking-timeout", interval=True)

    def test_panel_after_timed_hands_tracking_and_platform(self) -> None:
        self.trial("tracking-panel")

    def test_late_startup2_preserves_priority_and_return(self) -> None:
        self.trial("tracking-panel", paired=True)

    def test_tracking_malformed_stops(self) -> None:
        self.trial("tracking-bad")

    def test_tracking_timeout_stops(self) -> None:
        self.trial("tracking-timeout")

    def test_tracking_disconnect_stops(self) -> None:
        self.trial("tracking-disconnect")

    def test_unavailable_consumes_only_attempt_and_returns(self) -> None:
        self.trial("unavailable")

    def test_no_startup_exact_budget(self) -> None:
        self.trial("exact")

    def test_missing_flags_or_budget_falls_back_after_power(self) -> None:
        self.trial("fallback")

    def test_malformed_stops_before_return(self) -> None:
        self.trial("malformed")

    def test_disconnect_stops_before_return(self) -> None:
        self.trial("disconnect")

    def test_timeout_stops_without_retry(self) -> None:
        self.trial("timeout")
