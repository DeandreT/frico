# SPDX-License-Identifier: MIT
"""Synthetic sysfs, private PTYs and the production feeder and status client."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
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

import feed
import root_acm
import transfer

sys.path.append(str(Path(__file__).resolve().parents[1] / "root-status"))
import client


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
        for name in ("--steamvr", "--platform", "--vkd3d", "--audio", "--hands"):
            self.assertIn(name, result.stdout)
        self.assertNotIn("--pair", result.stdout)


class RootAcmFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.master, self.slave = os.openpty()
        self.master_file = self.enterContext(os.fdopen(self.master, "r+b", buffering=0))
        self.addCleanup(os.close, self.slave)
        self.node = Path(os.ttyname(self.slave))
        self.enterContext(patch.object(root_acm, "_SYS", self.root))
        self.enterContext(patch.object(root_acm, "_node", self.node_for))
        self.devices = self.root / "bus/usb/devices"
        self.device = self.devices / "usb1/1-3"
        self.tty = self.device / "1-3:1.0/tty/ttyACM17"
        self.tty.mkdir(parents=True)
        (self.device / "1-3:1.1").mkdir()
        self.link = self.devices / "1-3"
        self.link.symlink_to(self.device)
        self.alias = self.root / "class/tty/ttyACM17"
        self.alias.parent.mkdir(parents=True)
        self.alias.symlink_to(self.tty)
        dev = self.node.stat().st_rdev
        for name, value in {
            "idVendor": "1d6b",
            "idProduct": "0104",
            "product": "Frico Phoenix root",
            "bConfigurationValue": "1",
            "bNumInterfaces": " 2",
            "1-3:1.0/bInterfaceClass": "02",
            "1-3:1.0/bInterfaceSubClass": "02",
            "1-3:1.1/bInterfaceClass": "0a",
            "1-3:1.0/tty/ttyACM17/dev": f"{os.major(dev)}:{os.minor(dev)}",
        }.items():
            (self.device / name).write_text(value + "\n")

    def node_for(self, name: str) -> Path:
        self.assertEqual(name, "ttyACM17")
        return self.node

    def read(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            self.assertTrue(select.select([self.master], [], [], 2)[0])
            buf.extend(os.read(self.master, size - len(buf)))
        return bytes(buf)

    def command(self, *options: str) -> list[str]:
        self.payload = gzip.compress(b"synthetic root")
        self.pin = hashlib.sha256(b"synthetic root").hexdigest()
        stream = self.root / "root.gz"
        stream.write_bytes(self.payload)
        pin = self.root / "root.sha256"
        pin.write_text(self.pin + "\n")
        return ["1-3", str(stream), str(pin), *options]

    def reply(self, data: bytes) -> None:
        os.write(self.master, data[:5])
        time.sleep(0.01)
        os.write(self.master, data[5:] + b"\n")

    def accept_root(self) -> None:
        self.assertEqual(self.read(1), b"?")
        self.reply(f"FRICO_ROOT_V1 {self.pin}".encode())
        self.assertEqual(self.read(len(self.payload)), self.payload)
        self.reply(b"FRICO_ROOT_VERIFIED")

    def token(self, kind: bytes) -> bytes:
        prefix = b"\nFRICO_OS_" + kind + b" "
        detail = None
        if kind == b"PANEL":
            detail = self.token(b"PANEL_REASON")
            prefix = prefix[1:]
        self.assertEqual(self.read(len(prefix)), prefix)
        token = self.read(16)
        if detail is not None:
            self.assertEqual(token, detail)
        self.assertEqual(self.read(1), b"\n")
        return token

    def login_samples(self, elapsed: list[int], count: int = 2) -> None:
        for index in range(count):
            token = self.token(b"LOGIN")
            self.assertEqual(elapsed, [30] * index)
            self.reply(
                b"FRICO_LOGIN_V1 "
                + token
                + b" "
                + b"inactive/dead/success/? " * 4
                + (b"111111" if count > 2 and index == 1 else b"0?????")
            )


class EarlyPlatformTests(RootAcmFixture):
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

    def schedule(
        self,
        volume: bool,
        paired: bool = False,
        interval: bool = False,
        psi: bool = False,
        stock: bool = False,
        optical: bool = False,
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
                        answer(
                            b"PSI",
                            b"unavailable" if (sample, slot) == (10, 3) else payload,
                            0.25,
                        )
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


class RootAcmTests(RootAcmFixture):
    def test_startup2_requires_selection_and_client_before_open(self) -> None:
        args = self.command("--display", "--startup2")
        with (
            patch.object(root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit):
                transfer.main(args)
            with patch.object(client, "startup2", None), self.assertRaises(SystemExit):
                transfer.main([*args, "--startup"])
            opened.assert_not_called()

    def trial(self, case: str, samples: int | None = None) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command(
            "--return-on-unavailable",
            "--reboot-bootloader",
            "--steamvr",
            "--turnip",
            "--vkd3d",
            "--hands",
        )
        if case in ("complete", "incomplete"):
            args.extend(["--platform", "--sharp-panel"])
        if samples is not None:
            args.extend(["--login-samples", str(samples)])
        elapsed: list[int] = []
        slow = case in ("together", "spill", "flushed", "bad_status")
        returned = case in ("complete", "incomplete", "partial") or (
            slow and case != "bad_status"
        )

        def peer() -> None:
            if case == "feed":
                self.assertEqual(self.read(1), b"?")
                os.write(self.master, b"wrong\n")
                return
            self.accept_root()
            status = self.token(b"STATUS")
            if slow:
                # systemctl show can take longer than the discovery interval.
                time.sleep(1.1)
                first = b"FRICO_OS_V1 " + status + b" pid1=systemd state=starting\n"
                if case == "spill":
                    os.write(self.master, first)
                second = self.token(b"STATUS")
                self.assertNotEqual(status, second)
                latest = b"FRICO_OS_V1 " + second + b" pid1=systemd state=running\n"
                if case == "spill":
                    time.sleep(0.05)
                    self.assertFalse(select.select([self.master], [], [], 0)[0])
                if case == "bad_status":
                    os.write(
                        self.master, first + latest.replace(b"running", b"invalid")
                    )
                    return
                os.write(self.master, (first if case == "together" else b"") + latest)
            else:
                self.reply(
                    b"FRICO_OS_V1 "
                    + status
                    + b" pid1=systemd state="
                    + (b"offline" if case == "startup" else b"degraded")
                )
            if case == "startup":
                return
            self.login_samples(elapsed, samples or 2)
            token = self.token(b"STEAMVR")
            if case == "journal":
                self.reply(b"FRICO_STEAMVR_V1 " + token + b" unavailable 1??????")
                return
            self.reply(
                b"FRICO_STEAMVR_V1 "
                + token
                + (
                    b" boot-tail ?1?????"
                    if case == "complete"
                    else b" unavailable ???????"
                )
            )
            if case in ("complete", "incomplete"):
                self.reply(
                    b"FRICO_PLATFORM_V1 "
                    + self.token(b"PLATFORM")
                    + b" virt virt virt virt "
                    + (
                        b"tail 0 0 0 ? ? ?"
                        if case == "complete"
                        else b"unavailable ? ? ? ? ? ?"
                    )
                )
            self.reply(
                b"FRICO_TURNIP_V1 "
                + self.token(b"TURNIP")
                + {
                    "graphics": b" unknown 1????????????",
                    "incomplete": b" unknown ?????????????",
                }.get(case, b" a650 1111111111111")
            )
            if case == "graphics":
                return
            token = self.token(b"VKD3D")
            if case == "timeout":
                return
            if case == "lost":
                self.master_file.close()
                return
            self.reply(
                b"FRICO_VKD3D_V1 "
                + token
                + {
                    "complete": b" a650 1111111111111 111 1",
                    "partial": b" unavailable 1???????????? ??? ?",
                    "invalid": b" unknown 1???????????? ??? ?",
                }.get(case, b" unknown ????????????? ??? ?")
            )
            if case == "invalid":
                return
            self.reply(
                b"FRICO_HANDS_V1 "
                + self.token(b"HANDS")
                + {
                    "complete": b" unknown away",
                    "station": b" unavailable extra",
                }.get(case, b" unavailable")
            )
            if case == "station":
                return
            if case in ("complete", "incomplete"):
                self.reply(
                    b"FRICO_PANEL_V1 "
                    + self.token(b"PANEL")
                    + b" 100 101 0 "
                    + (
                        b"limited 70/80/read ? ? 90/95/short"
                        if case == "complete"
                        else b"unavailable ? ? ? ? message"
                    )
                )
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotEqual(challenge, status)
            if case == "replacement":
                (self.device / "devnum").write_text("18\n")
            if case == "challenge":
                self.reply(b"FRICO_OS_V1 " + challenge + b" pid1=systemd state=running")
                return
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            if returned:
                command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
                self.assertEqual(self.read(len(command)), command)
                self.link.unlink()

        vkd3d = client.vkd3d
        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(
                client,
                "vkd3d",
                side_effect=lambda fd, strict: vkd3d(fd, 0.3, strict=strict),
            ),
            patch.object(client, "_query", wraps=client._query) as queries,
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            patch.object(feed, "feed", wraps=feed.feed) as sender,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: (
                elapsed.append(30) if delay == 30 else time.sleep(delay)
            )
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
            self.assertEqual(code, int(case != "complete"), error.getvalue())
            opened.assert_called_once()
            fd = sender.call_args.args[0]
            self.assertTrue(all(c.args[0] == fd for c in queries.call_args_list))
        self.assertEqual("root USB detached" in output.getvalue(), returned)
        if case in ("complete", "incomplete"):
            (sample,) = [
                json.loads(line.removeprefix("sharp-panel "))
                for line in output.getvalue().splitlines()
                if line.startswith("sharp-panel ")
            ]
            self.assertIs(sample["dsi_enabled"], False)
            self.assertEqual((sample["before_us"], sample["after_us"]), (100, 101))
            if case == "complete":
                self.assertEqual(sample["latest"]["prepare0"]["source_us"], 70)
                self.assertEqual(sample["latest"]["wake1"]["result"], "short")
            else:
                self.assertEqual(sample["journal"], "unavailable")
                self.assertEqual(sample["journal_reason"], "message")
        if samples is not None:
            self.assertEqual(elapsed, [30] * (samples - 1))
            self.assertIn(f"login {samples} ", output.getvalue())
            self.assertIn("login 1 ", output.getvalue())
            self.assertIn('"gamescope_notify_ready": null', output.getvalue())
            self.assertIn('"gamescope_notify_ready": true', output.getvalue())
            if case == "station":
                self.assertIn("invalid station reply", error.getvalue())
                self.assertIn("vkd3d ", output.getvalue())
        if slow and returned:
            self.assertIn("systemd state=running", output.getvalue())
            self.assertIn("login 2", output.getvalue())
        if returned and case != "complete":
            missing = (
                "steamvr, platform, turnip, vkd3d, hands, sharp-panel"
                if case == "incomplete"
                else "steamvr, vkd3d, hands"
            )
            self.assertIn("Incomplete observations: " + missing, error.getvalue())
            self.assertIn('"scope": "unavailable"', output.getvalue())
        if case == "partial":
            self.assertIn('"loaderVulkan1.3": true', output.getvalue())
        if case != "lost":
            self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_optional_return_complete(self) -> None:
        self.trial("complete")

    def panel_trial(self, payload: bytes, *, tolerate: bool, success: bool) -> str:
        (self.device / "devnum").write_text("17\n")
        args = self.command("--sharp-panel", "--reboot-bootloader")
        if tolerate:
            args.append("--return-on-unavailable")

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            self.reply(b"FRICO_PANEL_V1 " + self.token(b"PANEL") + b" " + payload)
            if success:
                token = self.token(b"STATUS_BOOTLOADER")
                self.reply(
                    b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=running"
                )
                request = b"FRICO_OS_REBOOT_BOOTLOADER " + token + b"\n"
                self.assertEqual(self.read(len(request)), request)
                self.link.unlink()

        with (
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
        self.assertEqual(code, int(not success), error.getvalue())
        self.assertEqual("root USB detached" in output.getvalue(), success)
        self.assertFalse(select.select([self.master], [], [], 0)[0])
        return output.getvalue()

    def test_panel_empty_history_allows_return_without_login(self) -> None:
        text = self.panel_trial(b"1 2 ? empty ? ? ? ?", tolerate=False, success=True)
        self.assertIn('"journal": "empty"', text)

    def test_panel_unavailable_keeps_dsi_before_stopping(self) -> None:
        text = self.panel_trial(
            b"1 2 1 unavailable ? ? ? ?", tolerate=False, success=False
        )
        self.assertIn('"dsi_enabled": true', text)
        self.assertIn('"journal": "unavailable"', text)

    def test_invalid_panel_blocks_even_optional_return(self) -> None:
        text = self.panel_trial(b"2 1 0 tail ? ? ? ?", tolerate=True, success=False)
        self.assertNotIn("sharp-panel ", text)

    def display_trial(self, malformed: bool) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command(
            "--display", "--return-on-unavailable", "--reboot-bootloader", "--power"
        )
        pauses: list[float] = []

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=degraded"
            )
            for i in range(2):
                self.login_samples([], 1)
                self.assertEqual(len(pauses), i)
                token = self.token(b"DISPLAY")
                data = (
                    b"unknown/unknown/unknown/? " * 4
                    + b"????????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                )
                data += (
                    (b"unavailable " if i == 0 else b"boot-tail ")
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?"
                )
                if i and malformed:
                    self.reply(b"FRICO_DISPLAY_V1 " + token + b" " + data + b" extra")
                    return
                self.reply(b"FRICO_DISPLAY_V1 " + token + b" " + data)
            self.reply(b"FRICO_POWER_V1 " + self.token(b"POWER") + b" ? ? ? ? ? ???")
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: (
                pauses.append(delay) if delay > 1 else time.sleep(delay)
            )
            future = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            future.result()
            opened.assert_called_once()
        self.assertIn('"mem_available_kib": 123', output.getvalue())
        self.assertEqual("root USB detached" in output.getvalue(), not malformed)
        self.assertIn(
            "display 2:" if malformed else "Incomplete observations: display 1",
            errors.getvalue(),
        )
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_display_unavailable_preserves_later_samples_power_and_return(self) -> None:
        self.display_trial(False)

    def test_bad_second_display_stops_before_power_and_return(self) -> None:
        self.display_trial(True)

    def direct_trial(self, result: bytes, malformed: bool = False) -> None:
        (self.device / "devnum").write_text("17\n")
        saw_seven = result.startswith((b"passed", b"timeout"))
        late = result.startswith(b"passed")
        args = self.command(
            "--direct", "--power", "--return-on-unavailable", "--reboot-bootloader"
        )

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=starting"
            )
            reports = [b"pending 7 0 ? 90 1 1 1 1" if saw_seven else b"pending"]
            if late:
                # The helper starts black before the first DISPLAY read.
                reports.append(b"pending 8 0 ? 90 1 1 1 1")
            for payload in [*reports, result]:
                self.reply(
                    b"FRICO_DIRECT2_V1 " + self.token(b"DIRECT2") + b" " + payload
                )
                if malformed and payload == result:
                    return
                if payload == b"pending" or payload.startswith(b"pending 8 "):
                    continue
                data = (
                    b"unknown/unknown/unknown/? " * 4
                    + (b"101" if late and payload != result else b"111")
                    + b"?????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                    + b"boot-tail "
                    + b"?" * 38
                    + b" ? ? ? ? ? ? ?/?/? ?/?/?"
                )
                self.reply(b"FRICO_DISPLAY_V1 " + self.token(b"DISPLAY") + b" " + data)
            self.reply(b"FRICO_POWER_V1 " + self.token(b"POWER") + b" ? ? ? ? ? ???")
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=degraded"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(command)), command)
            self.link.unlink()

        with (
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            patch.object(transfer, "time", wraps=time) as clock,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()),
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: time.sleep(min(delay, 0.05))
            future = pool.submit(peer)
            self.assertEqual(
                transfer.main(args), 0 if result.startswith(b"passed") else 1
            )
            future.result()
            opened.assert_called_once()
        text = output.getvalue()
        self.assertNotIn("display hold", text)
        self.assertEqual(text.count("display after-stage-7 "), int(saw_seven))
        self.assertEqual(text.count("display final "), int(not malformed))
        if late:
            first, black, complete, final = text.split("display after-stage-7 ")[
                1
            ].splitlines()[:4]
            self.assertIs(json.loads(first)["dsi_enabled"], False)
            self.assertIn('"stage": 8', black)
            self.assertIn('"state": "passed"', complete)
            self.assertIs(
                json.loads(final.removeprefix("display final "))["dsi_enabled"], True
            )
        if result.startswith(b"failed 6 9"):
            self.assertIn('"kms_result": "ambiguous"', output.getvalue())
            self.assertIn('"legacy_fb": true', output.getvalue())
        self.assertEqual("root USB detached" in output.getvalue(), not malformed)
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_direct_failed_return(self) -> None:
        self.direct_trial(b"failed 1 3 ? 0 0 0 0 0")

    def test_direct_ambiguous_return(self) -> None:
        self.direct_trial(b"failed 6 9 ? 90 3 8 2 2")

    def test_direct_unavailable_return(self) -> None:
        self.direct_trial(b"unavailable")

    def test_direct_timeout_return(self) -> None:
        self.direct_trial(b"timeout 7 0 ? 90 1 1 1 1")

    def test_direct_late_stage_seven_then_black_and_passed_return(self) -> None:
        self.direct_trial(b"passed 10 1 ? 90 3 1 2 1")

    def test_direct_malformed_stops(self) -> None:
        self.direct_trial(b"failed 1 3 ? 0 0 0 0 0 extra", True)

    def startup_trial(self, malformed: bool, paired: bool = False) -> None:
        (self.device / "devnum").write_text("17\n")
        args = self.command(
            "--startup", "--display", "--return-on-unavailable", "--reboot-bootloader"
        )
        if paired:
            args.append("--startup2")
        now = [0.0]
        times = []

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=degraded"
            )
            for sample in range(2):
                self.login_samples([], 1)
                self.assertEqual(now[0], sample * 30)
                token = self.token(b"DISPLAY")
                data = (
                    b"unknown/unknown/unknown/? " * 4
                    + b"????????? ? ? 123 456 77 2 "
                    + b"?/?/?/?/? " * 3
                )
                data += b"boot-tail " + b"?" * 38 + b" ? ? ? ? ? ? ?/?/? ?/?/?"
                if sample == 0:
                    now[0] += 7
                self.reply(b"FRICO_DISPLAY_V1 " + token + b" " + data)
                for _ in range(4 if sample == 0 else 1):
                    kind = b"STARTUP2" if paired else b"STARTUP"
                    token = self.token(kind)
                    header = b"FRICO_" + kind + b"_V1 " + token
                    times.append(now[0])
                    if malformed and len(times) == 2:
                        self.reply(
                            header
                            + (
                                b" unavailable unavailable 0/1"
                                if paired
                                else b" unavailable extra"
                            )
                        )
                        return
                    now[0] += 3
                    self.reply(
                        header
                        + b" unavailable unavailable"
                        + (b" late" if paired else b"")
                    )
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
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
            self.assertEqual(transfer.main(args), 1)
            future.result()
            opened.assert_called_once()
        self.assertEqual(times, [7, 15] if malformed else [7, 15, 20, 25, 30])
        self.assertIn("startup 1.0", output.getvalue())
        self.assertEqual("root USB detached" in output.getvalue(), not malformed)
        self.assertIn(
            "startup 1.3:" if malformed else "Incomplete observations:",
            errors.getvalue(),
        )
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_unavailable_startup_skips_missed_slots_and_returns(self) -> None:
        self.startup_trial(False)

    def test_bad_startup_reply_prevents_return(self) -> None:
        self.startup_trial(True)

    def test_startup2_same_slots_and_fresh_return(self) -> None:
        self.startup_trial(False, paired=True)

    def test_bad_startup2_prevents_return(self) -> None:
        self.startup_trial(True, paired=True)

    def test_maximum_samples_before_probes_and_challenge(self) -> None:
        self.trial("complete", 11)

    def test_extended_login_visible_after_late_probe_failure(self) -> None:
        self.trial("station", 4)

    def test_sample_count_alone_implies_login_without_return(self) -> None:
        args = self.command("--wait-root", "3", "--login-samples", "3")
        (self.device / "devnum").write_text("17\n")
        elapsed: list[int] = []

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=degraded"
            )
            self.login_samples(elapsed, 3)

        with (
            patch.object(transfer, "time") as clock,
            redirect_stdout(io.StringIO()) as output,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = elapsed.append
            future = pool.submit(peer)
            self.assertEqual(transfer.main(args), 0)
            future.result()
        self.assertEqual(elapsed, [30, 30])
        self.assertIn("login 3 ", output.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_slow_discovery_coalesced_replies(self) -> None:
        self.trial("together")

    def test_slow_discovery_separate_replies(self) -> None:
        self.trial("spill")

    def test_discovery_first_request_flushed(self) -> None:
        self.trial("flushed")

    def test_slow_discovery_invalid_second_reply(self) -> None:
        self.trial("bad_status")

    def test_optional_return_incomplete(self) -> None:
        self.trial("incomplete")

    def test_optional_return_partial_loader(self) -> None:
        self.trial("partial")

    def test_failed_feed_blocks_return(self) -> None:
        self.trial("feed")

    def test_offline_startup_blocks_return(self) -> None:
        self.trial("startup")

    def test_invalid_journal_blocks_return(self) -> None:
        self.trial("journal")

    def test_invalid_turnip_blocks_return(self) -> None:
        self.trial("graphics")

    def test_invalid_unknown_blocks_return(self) -> None:
        self.trial("invalid")

    def test_vkd3d_timeout_blocks_return(self) -> None:
        self.trial("timeout")

    def test_disconnect_blocks_return(self) -> None:
        self.trial("lost")

    def test_invalid_station_blocks_return(self) -> None:
        self.trial("station")

    def test_replacement_during_challenge_blocks_return(self) -> None:
        self.trial("replacement")

    def test_unexpected_challenge_blocks_return(self) -> None:
        self.trial("challenge")

    def test_transfer_observes_login_before_probes_and_requests_return(self) -> None:
        args = self.command(
            "--hands",
            "--audio",
            "--vkd3d",
            "--turnip",
            "--steamvr",
            "--services",
            "--power",
            "--reboot-bootloader",
            "--wait",
        )
        elapsed: list[int] = []

        def ready(_: str) -> str:
            # The prepared files must survive a rename before enumeration.
            Path(args[1]).unlink()
            Path(args[2]).unlink()
            return ""

        def peer() -> None:
            self.accept_root()
            token = self.token(b"STATUS")
            self.assertEqual(self.token(b"STATUS"), token)  # late responder
            self.reply(b"FRICO_OS_V1 " + token + b" pid1=systemd state=initializing")
            self.login_samples(elapsed)
            self.reply(b"FRICO_POWER_V1 " + self.token(b"POWER") + b" ? ? ? ? ? ???")
            self.reply(
                b"FRICO_SERVICES_V1 "
                + self.token(b"SERVICES")
                + b" "
                + b"missing/unknown/unknown/? " * 17
                + b"0?"
            )
            self.reply(
                b"FRICO_STEAMVR_V1 " + self.token(b"STEAMVR") + b" boot-tail ?1?????"
            )
            self.reply(
                b"FRICO_TURNIP_V1 " + self.token(b"TURNIP") + b" unknown ?????????????"
            )
            self.reply(
                b"FRICO_VKD3D_V1 "
                + self.token(b"VKD3D")
                + b" unavailable 1???????????? ??? ?"
            )
            self.reply(
                b"FRICO_AUDIO_V1 "
                + self.token(b"AUDIO")
                + b" "
                + b"active/running/success/? " * 3
                + b"110???"
            )
            self.reply(b"FRICO_HANDS_V1 " + self.token(b"HANDS") + b" unknown away")
            token = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=degraded"
            )
            request = b"FRICO_OS_REBOOT_BOOTLOADER " + token + b"\n"
            self.assertEqual(self.read(len(request)), request)
            time.sleep(0.1)
            self.assertFalse(termios.tcgetattr(self.slave)[3] & termios.ECHO)
            self.link.unlink()

        with (
            patch("builtins.input", ready),
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            patch.object(feed, "feed", wraps=feed.feed) as sender,
            patch.object(client, "_query", wraps=client._query) as queries,
            redirect_stdout(io.StringIO()) as output,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: (
                elapsed.append(30) if delay == 30 else time.sleep(delay)
            )
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 0)
            result.result()
            opened.assert_called_once_with("1-3")
            sender.assert_called_once()
            fd = sender.call_args.args[0]
            self.assertEqual(
                [call.args[0] for call in queries.call_args_list], [fd] * 11
            )
            with self.assertRaises(OSError):
                os.fstat(fd)
        text = output.getvalue()
        for marker in (
            "state=initializing",
            "login 1",
            "login 2",
            '"fan_fresh": null',
            "missing",
            '"direct_enabled": true',
            "turnip",
            '"loaderVulkan1.3": true',
            '"descriptorBuffer": null',
            '"speaker_default": false',
            '"left": "unknown"',
            '"right": "away"',
            "Bootloader request sent",
            "root USB detached",
        ):
            self.assertIn(marker, text)
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def probe_failure(self, kind: bytes, response: bytes, message: str) -> str:
        option = kind.decode().lower()
        args = self.command("--" + option, "--reboot-bootloader")
        elapsed: list[int] = []

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=degraded"
            )
            self.login_samples(elapsed)
            token = self.token(kind)
            time.sleep(0.05)
            self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + response)

        with (
            patch.object(transfer, "time") as clock,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = elapsed.append
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            result.result()
        self.assertIn(f"{option}: ", error.getvalue())
        self.assertIn(message, error.getvalue())
        self.assertIn("login 2", output.getvalue())
        self.assertNotIn("request sent", output.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])
        return output.getvalue()

    def test_malformed_power_reply(self) -> None:
        self.probe_failure(b"POWER", b"42 full 330 50 5000 000", "invalid power reply")

    def test_unavailable_station(self) -> None:
        self.probe_failure(b"HANDS", b"unavailable", "station unavailable")

    def test_failed_journal_probe(self) -> None:
        text = self.probe_failure(
            b"STEAMVR", b"unavailable ???????", "journal query unavailable"
        )
        self.assertIn('"scope": "unavailable"', text)

    def test_invalid_vkd3d_reply(self) -> None:
        text = self.probe_failure(b"VKD3D", b"invalid", "no usable VKD3D")
        self.assertIn('"vkd3d": "unknown"', text)

    def test_explicit_unknown_still_stops_by_default(self) -> None:
        self.probe_failure(b"VKD3D", b"unknown ????????????? ??? ?", "no usable VKD3D")

    def test_malformed_audio_reply(self) -> None:
        self.probe_failure(b"AUDIO", b"invalid", "invalid audio status reply")

    def test_transfer_default_no_reboot(self) -> None:
        args = self.command()

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 "
                + self.token(b"STATUS")
                + b" pid1=systemd state=starting"
            )

        with redirect_stdout(io.StringIO()) as output, ThreadPoolExecutor(1) as pool:
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 0)
            result.result()
        self.assertIn("state=starting", output.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_transfer_feed_only(self) -> None:
        args = self.command("--feed-only")
        with redirect_stdout(io.StringIO()) as output, ThreadPoolExecutor(1) as pool:
            result = pool.submit(self.accept_root)
            self.assertEqual(transfer.main(args), 0)
            result.result()
        self.assertIn("startup unconfirmed", output.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_transfer_missing_status_stops_before_return(self) -> None:
        args = self.command("--reboot-bootloader")
        status = client.status
        with (
            patch.object(client, "status", side_effect=lambda fd: status(fd, 0.1)),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            result = pool.submit(self.accept_root)
            self.assertEqual(transfer.main(args), 1)
            result.result()
        self.token(b"STATUS")
        self.assertFalse(select.select([self.master], [], [], 0)[0])
        self.assertIn("systemd status", error.getvalue())
        self.assertNotIn("request sent", output.getvalue())

    def test_transfer_device_loss(self) -> None:
        args = self.command()

        def peer() -> None:
            self.accept_root()
            self.token(b"STATUS")
            self.master_file.close()

        with (
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            result.result()
        self.assertIn("systemd status", error.getvalue())
        self.assertNotIn("systemd state=", output.getvalue())

    def test_transfer_return_without_detach(self) -> None:
        args = self.command("--reboot-bootloader")

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            token = self.token(b"STATUS_BOOTLOADER")
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + token + b" pid1=systemd state=running"
            )
            request = b"FRICO_OS_REBOOT_BOOTLOADER " + token + b"\n"
            self.assertEqual(self.read(len(request)), request)

        with (
            patch.object(transfer, "_RETURN_SECONDS", 0.15),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            result.result()
        self.assertIn("root USB still present", error.getvalue())
        self.assertNotIn("request sent", output.getvalue())
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_transfer_unsupported_return_has_no_fallback(self) -> None:
        args = self.command("--reboot-bootloader")
        request = client.reboot_bootloader

        def peer() -> None:
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )
            self.token(b"STATUS_BOOTLOADER")

        with (
            patch.object(
                client, "reboot_bootloader", side_effect=lambda fd: request(fd, 0.1)
            ),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 1)
            result.result()
        self.assertFalse(select.select([self.master], [], [], 0)[0])
        self.assertIn("bootloader request", error.getvalue())
        self.assertNotIn("request sent", output.getvalue())

    def test_transfer_errors_before_open(self) -> None:
        args = self.command("--feed-only", "--reboot-bootloader")
        with (
            patch.object(root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            for count in ("0", "1", "12", "2.5", "bad"):
                with self.subTest(count=count), self.assertRaises(SystemExit):
                    transfer.main([*args[:3], "--login-samples", count])
            with self.assertRaises(SystemExit):
                transfer.main([*args[:4], "--login-samples", "2"])
            with self.assertRaises(SystemExit):
                transfer.main([*args[:3], "--direct", "--sharp-panel"])
            for extra in (
                ["--early-platform"],
                ["--direct", "--volume-metadata"],
                ["--feed-only", "--volume-metadata"],
                ["--direct", "--aborts"],
                ["--feed-only", "--aborts"],
                ["--direct", "--xcpu"],
                ["--feed-only", "--xcpu"],
            ):
                with self.assertRaises(SystemExit):
                    transfer.main([*args[:3], *extra])
            with (
                patch.object(client, "volume_metadata", None),
                self.assertRaises(SystemExit),
            ):
                transfer.main([*args[:3], "--volume-metadata"])
            for extra in (
                ["--display"],
                ["--hands"],
                ["--hands", "--display", "--direct"],
            ):
                with self.assertRaises(SystemExit):
                    transfer.main([*args[:3], "--hands-on-display", *extra])
            for extra in (
                ["--hands"],
                ["--reboot-bootloader"],
                ["--feed-only", "--hands", "--reboot-bootloader"],
            ):
                with self.assertRaises(SystemExit):
                    transfer.main([*args[:3], "--return-on-unavailable", *extra])
            for flag in (
                "--reboot-bootloader",
                "--steamvr",
                "--sharp-panel",
                "--vkd3d",
                "--audio",
                "--hands",
            ):
                with self.subTest(flag=flag), self.assertRaises(SystemExit):
                    transfer.main([*args[:4], flag])
            Path(args[2]).write_text("invalid")
            self.assertEqual(transfer.main(args[:3]), 1)
            opened.assert_not_called()

    def test_late_enumeration_and_access_through_status(self) -> None:
        raw = b"synthetic root"
        pin = hashlib.sha256(raw).hexdigest()
        stream = self.root / "stream"
        stream.write_bytes(gzip.compress(raw))
        self.link.unlink()
        self.node.chmod(0)

        def peer() -> None:
            time.sleep(0.05)
            self.link.symlink_to(self.device)
            time.sleep(0.15)
            self.node.chmod(0o600)
            self.assertEqual(self.read(1), b"?")
            os.write(self.master, f"FRICO_ROOT_V1 {pin}\n".encode())
            self.assertEqual(self.read(stream.stat().st_size), stream.read_bytes())
            os.write(self.master, b"FRICO_ROOT_VERIFIED\n")
            prefix = b"\nFRICO_OS_STATUS "
            self.assertEqual(self.read(len(prefix)), prefix)
            challenge = self.read(16)
            self.assertEqual(self.read(1), b"\n")
            os.write(
                self.master,
                b"FRICO_OS_V1 " + challenge + b" pid1=systemd state=running\n",
            )

        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(peer)
            with root_acm.open_root("1-3", 2) as fd:
                feed.feed(fd, stream, pin)
                self.assertEqual(client.status(fd, 2), "running")
                result.result()
                with self.assertRaises(OSError):
                    os.close(os.open(self.node, os.O_RDWR | os.O_NOCTTY))
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_missing_and_denied(self) -> None:
        with (
            self.assertRaisesRegex(TimeoutError, "enumerate"),
            root_acm.open_root("1-4", 0.05),
        ):
            self.fail()
        with (
            patch.object(os, "open", side_effect=PermissionError),
            self.assertRaisesRegex(PermissionError, "scoped tty rule"),
            root_acm.open_root("1-3", 0.05),
        ):
            self.fail()

    def test_decoys_never_open(self) -> None:
        with patch.object(os, "open") as opening:
            for name, value in (
                ("product", "Frico Phoenix bootloader trial"),
                ("idVendor", "ffff"),
                ("idProduct", "0105"),
                ("bNumInterfaces", "4"),
                ("1-3:1.0/bInterfaceSubClass", "0d"),
                ("1-3:1.1/bInterfaceClass", "ff"),
                ("1-3:1.0/tty/ttyACM17/dev", "1:3"),
            ):
                path = self.device / name
                old = path.read_text()
                path.write_text(value)
                with (
                    self.subTest(name=name),
                    self.assertRaises(ValueError),
                    root_acm.open_root("1-3"),
                ):
                    self.fail()
                path.write_text(old)
            with self.assertRaises(ValueError), root_acm.open_root("1-3.1"):
                self.fail()
            self.alias.unlink()
            self.alias.symlink_to(self.root)
            with (
                self.assertRaisesRegex(ValueError, "interface"),
                root_acm.open_root("1-3"),
            ):
                self.fail()
            (self.tty.parent / "ttyACM0").mkdir()
            with (
                self.assertRaisesRegex(ValueError, "ambiguous"),
                root_acm.open_root("1-3"),
            ):
                self.fail()
            opening.assert_not_called()

    def test_replaced_connection_after_open(self) -> None:
        original = os.open

        def replace(path: Path, flags: int) -> int:
            fd = original(path, flags)
            self.link.unlink()
            self.link.symlink_to(self.root)
            return fd

        with (
            patch.object(os, "open", replace),
            self.assertRaisesRegex(ValueError, "direct USB port"),
            root_acm.open_root("1-3"),
        ):
            self.fail()
