# SPDX-License-Identifier: MIT
"""Generated PTY and sysfs controls for opt-in terminal --dxvk in transfer.py."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
from typing import cast
from unittest.mock import patch

import feed
import root_acm
from test_installed_trial_host import InstalledTrialFixture
from test_root_acm import RootAcmFixture, client
import transfer

REV = client._DXVK_REVISION.encode("ascii")
ALL_OBSERVED = b"a650 " + REV + b" " + b"1" * 53 + b" 256 0 1"
MISSING_MAINT6 = b"a650 " + REV + b" " + b"1" * 47 + b"0" + b"1" * 4 + b"? 256 0 1"
MISSING_PUSH = b"a650 " + REV + b" 1110" + b"1" * 49 + b" 128 1 1"
A650_EXT_UNAVAILABLE = b"a650 " + REV + b" " + b"1" * 43 + b"?" * 10 + b" 256 ? 1"
ADAPTER_UNAVAILABLE = b"unavailable " + REV + b" 1" + b"?" * 52 + b" ? ? ?"
ADAPTER_UNAVAILABLE_NO_LOADER = b"unavailable " + REV + b" 0" + b"?" * 52 + b" ? ? ?"
HELPER_UNKNOWN = b"unknown ? " + b"?" * 53 + b" ? ? ?"
DISPLAY_OK = (
    b"unknown/unknown/unknown/? " * 4
    + b"?????1111 ? ? 123 456 77 2 "
    + b"?/?/?/?/? " * 3
    + b"boot-tail "
    + b"?" * 38
    + b" ? ? ? ? ? ? ?/?/? ?/?/?"
)
STARTUP_OK = b"???? ? ? ? ? ? ? ? 100 ??? ? ? ? ? ? ? ? ? ? 0 0"


class DxvkOptionTests(RootAcmFixture):
    def test_validation_and_exclusions_before_open(self) -> None:
        args = self.command()
        with (
            patch.object(root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            with patch.object(client, "dxvk", None), self.assertRaises(SystemExit):
                transfer.main([*args, "--dxvk"])
            for extra in (
                ["--direct", "--dxvk"],
                ["--feed-only", "--dxvk"],
                ["--return-on-unavailable", "--dxvk"],
                [
                    "--return-on-unavailable",
                    "--feed-only",
                    "--dxvk",
                    "--reboot-bootloader",
                ],
            ):
                with self.subTest(extra=extra), self.assertRaises(SystemExit):
                    transfer.main([*args, *extra])
            opened.assert_not_called()

    def test_self_contained_five_file_host_kit_help(self) -> None:
        full_dir = Path(transfer.__file__).resolve().parent
        status_dir = full_dir.parent / "root-status"
        with tempfile.TemporaryDirectory() as tmp:
            kit = Path(tmp)
            (kit / "full").mkdir()
            (kit / "root-status").mkdir()
            for name in ("transfer.py", "feed.py", "root_acm.py", "wait_root.py"):
                shutil.copy2(full_dir / name, kit / "full" / name)
            shutil.copy2(status_dir / "client.py", kit / "root-status" / "client.py")
            result = subprocess.run(
                [sys.executable, "-IB", str(kit / "full/transfer.py"), "--help"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
        self.assertIn("--dxvk", result.stdout)
        self.assertIn("--vkd3d", result.stdout)
        self.assertIn("--return-on-unavailable", result.stdout)


class DxvkTransferTests(RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        (self.device / "devnum").write_text("17\n")

    def reset_connection(self) -> None:
        # open_root applies TIOCEXCL; give each subtest its own PTY pair.
        self.master, self.slave = os.openpty()
        self.master_file = self.enterContext(os.fdopen(self.master, "r+b", buffering=0))
        self.addCleanup(os.close, self.slave)
        self.node = Path(os.ttyname(self.slave))
        dev = self.node.stat().st_rdev
        (self.device / "1-3:1.0/tty/ttyACM17/dev").write_text(
            f"{os.major(dev)}:{os.minor(dev)}\n"
        )
        (self.device / "devnum").write_text("17\n")
        self.link.unlink(missing_ok=True)
        self.link.symlink_to(self.device)

    def run_dxvk(
        self,
        peer: Callable[[list[int]], None],
        *options: str,
        dxvk_timeout: float | None = None,
        expect_call: bool = True,
    ) -> tuple[int, str, str, list[int]]:
        args = self.command(*options)
        elapsed: list[int] = []
        original_dxvk = client.dxvk
        dxvk_calls: list[dict[str, object]] = []

        def wrapped_dxvk(
            fd: int, timeout: float = 11, *, strict: bool = False
        ) -> client.DxvkReport:
            dxvk_calls.append({"timeout": timeout, "strict": strict})
            return original_dxvk(
                fd,
                timeout if dxvk_timeout is None else dxvk_timeout,
                strict=strict,
            )

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(client, "dxvk", side_effect=wrapped_dxvk),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: (
                elapsed.append(30) if delay == 30 else time.sleep(delay)
            )
            future = pool.submit(peer, elapsed)
            code = transfer.main(args)
            future.result()
        if not self.master_file.closed:
            self.assertFalse(select.select([self.master], [], [], 0)[0])
        expected = [{"timeout": 11, "strict": True}] if expect_call else []
        self.assertEqual(dxvk_calls, expected)
        return code, output.getvalue(), errors.getvalue(), elapsed

    def accept_and_login(self, elapsed: list[int], samples: int = 2) -> bytes:
        self.accept_root()
        status = self.token(b"STATUS")
        self.reply(b"FRICO_OS_V1 " + status + b" pid1=systemd state=degraded")
        self.login_samples(elapsed, samples)
        return status

    def complete_return(self, status: bytes) -> None:
        challenge = self.token(b"STATUS_BOOTLOADER")
        self.assertNotEqual(challenge, status)
        self.reply(
            b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
        )
        command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
        self.assertEqual(self.read(len(command)), command)
        self.link.unlink()

    def dxvk_json(self, output: str) -> client.DxvkReport:
        (line,) = (s for s in output.splitlines() if s.startswith("dxvk "))
        return cast("client.DxvkReport", json.loads(line.removeprefix("dxvk ")))

    def test_order_after_vkd3d_before_audio_hands_and_return(self) -> None:
        order: list[str] = []

        def peer(elapsed: list[int]) -> None:
            status = self.accept_and_login(elapsed)
            for kind, body in (
                (b"TURNIP", b"a650 1111111111111"),
                (b"VKD3D", b"a650 1111111111111 111 1"),
                (b"DXVK", ALL_OBSERVED),
                (b"AUDIO", b"active/running/success/? " * 3 + b"111000"),
                (b"HANDS", b"connected away"),
            ):
                token = self.token(kind)
                order.append(kind.decode())
                self.reply(b"FRICO_" + kind + b"_V1 " + token + b" " + body)
            self.complete_return(status)

        with patch.object(feed, "feed", wraps=feed.feed) as sender:
            code, output, errors, elapsed = self.run_dxvk(
                peer,
                "--hands",
                "--dxvk",
                "--audio",
                "--vkd3d",
                "--turnip",
                "--reboot-bootloader",
            )
            sender.assert_called_once()
        self.assertEqual(code, 0)
        self.assertEqual(errors, "")
        self.assertEqual(elapsed, [30])
        self.assertEqual(order, ["TURNIP", "VKD3D", "DXVK", "AUDIO", "HANDS"])
        report = self.dxvk_json(output)
        self.assertEqual(report["dxvk"], "a650")
        self.assertEqual(report["revision"], client._DXVK_REVISION)
        self.assertEqual(report["required"]["status"], "observed")
        self.assertEqual(len(report["required"]["checks"]), 53)
        self.assertIn("root USB detached", output)

    def test_dxvk_and_vkd3d_remain_independent(self) -> None:
        def peer_dxvk_only(elapsed: list[int]) -> None:
            status = self.accept_and_login(elapsed)
            self.reply(b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + ALL_OBSERVED)
            self.complete_return(status)

        code, output, errors, _ = self.run_dxvk(
            peer_dxvk_only, "--dxvk", "--reboot-bootloader"
        )
        self.assertEqual((code, errors), (0, ""))
        self.assertIn("dxvk ", output)
        self.assertNotIn("vkd3d ", output)

        self.reset_connection()

        def peer_vkd3d_only(elapsed: list[int]) -> None:
            status = self.accept_and_login(elapsed)
            self.reply(
                b"FRICO_VKD3D_V1 " + self.token(b"VKD3D") + b" a650 1111111111111 111 1"
            )
            self.complete_return(status)

        code, output, errors, _ = self.run_dxvk(
            peer_vkd3d_only, "--vkd3d", "--reboot-bootloader", expect_call=False
        )
        self.assertEqual((code, errors), (0, ""))
        self.assertIn("vkd3d ", output)
        self.assertNotIn("dxvk ", output)

    def test_sampling_grid_preserved_with_dxvk(self) -> None:
        slots: list[str] = []
        now = [100.0]

        def peer() -> None:
            self.accept_root()
            status = self.token(b"STATUS")
            self.reply(b"FRICO_OS_V1 " + status + b" pid1=systemd state=running")
            for sample in (1, 2):
                self.reply(
                    b"FRICO_LOGIN_V1 "
                    + self.token(b"LOGIN")
                    + b" "
                    + b"active/running/success/? " * 4
                    + b"111111"
                )
                self.reply(
                    b"FRICO_DISPLAY_V1 " + self.token(b"DISPLAY") + b" " + DISPLAY_OK
                )
                for slot in range(6 if sample == 1 else 1):
                    self.reply(
                        b"FRICO_STARTUP_V1 "
                        + self.token(b"STARTUP")
                        + b" "
                        + STARTUP_OK
                    )
                    stamp = int(now[0] * 1_000_000)
                    self.reply(
                        b"FRICO_PSI_V1 "
                        + self.token(b"PSI")
                        + f" {stamp} {stamp + 30} {stamp // 2} 8 3 7 0".encode()
                    )
                    slots.append(f"{sample}.{slot}")
            self.reply(
                b"FRICO_VKD3D_V1 " + self.token(b"VKD3D") + b" a650 1111111111111 111 1"
            )
            self.reply(b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + ALL_OBSERVED)
            self.complete_return(status)

        def fake_sleep(delay: float) -> None:
            if delay <= 0.05:
                time.sleep(delay)
            else:
                now[0] += delay

        args = self.command(
            "--display",
            "--startup",
            "--psi",
            "--vkd3d",
            "--dxvk",
            "--reboot-bootloader",
        )
        with (
            patch.object(transfer, "time", wraps=time) as clock,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.monotonic.side_effect = lambda: now[0]
            clock.sleep.side_effect = fake_sleep
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
        self.assertEqual((code, errors.getvalue()), (0, ""))
        self.assertEqual(slots, ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "2.0"])
        lines = output.getvalue().splitlines()
        psi_end = max(i for i, line in enumerate(lines) if line.startswith("psi "))
        vkd3d_at = next(i for i, line in enumerate(lines) if line.startswith("vkd3d "))
        dxvk_at = next(i for i, line in enumerate(lines) if line.startswith("dxvk "))
        ret_at = next(i for i, line in enumerate(lines) if "root USB detached" in line)
        self.assertTrue(psi_end < vkd3d_at < dxvk_at < ret_at)

    def test_missing_prerequisites_are_valid_negative_evidence(self) -> None:
        for name, body, expected_missing, expected_unavail, heap in (
            (
                "maint6",
                MISSING_MAINT6,
                ["VK_KHR_maintenance6"],
                ["maintenance6"],
                False,
            ),
            ("push", MISSING_PUSH, ["pushConstantsWithoutHeap"], [], True),
        ):
            for strict_flag in ((), ("--return-on-unavailable",)):
                with self.subTest(case=name, strict=bool(strict_flag)):
                    self.reset_connection()

                    def peer(elapsed: list[int], payload: bytes = body) -> None:
                        status = self.accept_and_login(elapsed)
                        self.reply(
                            b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + payload
                        )
                        self.complete_return(status)

                    code, output, errors, _ = self.run_dxvk(
                        peer, "--dxvk", "--reboot-bootloader", *strict_flag
                    )
                    self.assertEqual(code, 0)
                    self.assertEqual(errors, "")
                    report = self.dxvk_json(output)
                    self.assertEqual(report["dxvk"], "a650")
                    self.assertEqual(report["VK_EXT_descriptor_heap"], heap)
                    self.assertEqual(report["required"]["status"], "missing")
                    self.assertEqual(report["required"]["missing"], expected_missing)
                    self.assertEqual(
                        report["required"]["unavailable"], expected_unavail
                    )
                    self.assertIn("root USB detached", output)

    def test_incomplete_outcomes_with_return_on_unavailable(self) -> None:
        cases = (
            ("a650-unavailable", A650_EXT_UNAVAILABLE, "a650", "unavailable"),
            ("adapter-unavailable", ADAPTER_UNAVAILABLE, "unavailable", "unavailable"),
            (
                "adapter-unavailable-no-loader",
                ADAPTER_UNAVAILABLE_NO_LOADER,
                "unavailable",
                "missing",
            ),
            ("helper-unknown", HELPER_UNKNOWN, "unknown", "unavailable"),
        )
        for name, body, stage, req_status in cases:
            with self.subTest(case=name):
                self.reset_connection()

                def peer(elapsed: list[int], payload: bytes = body) -> None:
                    status = self.accept_and_login(elapsed)
                    self.reply(b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + payload)
                    self.complete_return(status)

                code, output, errors, _ = self.run_dxvk(
                    peer, "--dxvk", "--return-on-unavailable", "--reboot-bootloader"
                )
                self.assertEqual(code, 1)
                self.assertIn("Incomplete observations: dxvk", errors)
                self.assertIn("root USB detached", output)
                report = self.dxvk_json(output)
                self.assertEqual(report["dxvk"], stage)
                self.assertEqual(report["required"]["status"], req_status)
                if name == "adapter-unavailable":
                    self.assertIs(report["required"]["checks"]["loaderVulkan1.3"], True)

    def test_non_strict_unavailable_and_unknown_semantics(self) -> None:
        for name, body, expect_code, expect_return in (
            ("adapter-unavailable", ADAPTER_UNAVAILABLE, 0, True),
            ("a650-unavailable", A650_EXT_UNAVAILABLE, 0, True),
            ("helper-unknown", HELPER_UNKNOWN, 1, False),
        ):
            with self.subTest(case=name):
                self.reset_connection()

                def peer(
                    elapsed: list[int], payload: bytes = body, ret: bool = expect_return
                ) -> None:
                    status = self.accept_and_login(elapsed)
                    self.reply(b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + payload)
                    if ret:
                        self.complete_return(status)

                code, output, errors, _ = self.run_dxvk(
                    peer, "--dxvk", "--reboot-bootloader"
                )
                self.assertEqual(code, expect_code)
                self.assertEqual("root USB detached" in output, expect_return)
                self.assertIn("dxvk ", output)
                if not expect_return:
                    self.assertIn("dxvk: no usable DXVK probe reply", errors)

    def test_timeout_malformed_and_disconnect_block_return(self) -> None:
        bad_replies: list[tuple[str, bytes | None]] = [
            ("timeout", None),
            ("disconnect", b""),
            ("wrong-token", b"WRONG_TOKEN"),
            ("invalid-text", b"invalid"),
            ("wrong-revision", ALL_OBSERVED.replace(REV, b"0" * 40)),
            ("unknown-with-bit", b"unknown ? 1" + b"?" * 52 + b" ? ? ?"),
            (
                "bad-push-consistency",
                b"a650 " + REV + b" 1110" + b"1" * 49 + b" 256 0 1",
            ),
            ("trailing-bytes", ALL_OBSERVED + b"\nextra"),
        ]
        for strict_flag in ((), ("--return-on-unavailable",)):
            for name, payload in bad_replies:
                with self.subTest(case=name, strict=bool(strict_flag)):
                    self.reset_connection()

                    def peer(elapsed: list[int], body: bytes | None = payload) -> None:
                        self.accept_and_login(elapsed)
                        token = self.token(b"DXVK")
                        if body is None:
                            return
                        if body == b"":
                            self.master_file.close()
                            return
                        if body == b"WRONG_TOKEN":
                            other = b"0" * 16 if token != b"0" * 16 else b"1" * 16
                            self.reply(b"FRICO_DXVK_V1 " + other + b" " + ALL_OBSERVED)
                            return
                        self.reply(b"FRICO_DXVK_V1 " + token + b" " + body)

                    code, output, errors, _ = self.run_dxvk(
                        peer,
                        "--dxvk",
                        "--reboot-bootloader",
                        *strict_flag,
                        dxvk_timeout=0.15,
                    )
                    self.assertEqual(code, 1)
                    self.assertIn("dxvk: ", errors)
                    self.assertNotIn("dxvk {", output)
                    self.assertNotIn("root USB detached", output)

    def test_endpoint_change_before_during_and_after_dxvk_blocks_return(self) -> None:
        for when in ("before", "during", "challenge"):
            with self.subTest(when=when):
                self.reset_connection()

                def peer(elapsed: list[int], phase: str = when) -> None:
                    self.accept_and_login(elapsed)
                    vkd3d_token = self.token(b"VKD3D")
                    if phase == "before":
                        (self.device / "devnum").write_text("18\n")
                    self.reply(
                        b"FRICO_VKD3D_V1 " + vkd3d_token + b" a650 1111111111111 111 1"
                    )
                    if phase == "before":
                        return
                    token = self.token(b"DXVK")
                    if phase == "during":
                        (self.device / "devnum").write_text("18\n")
                    self.reply(b"FRICO_DXVK_V1 " + token + b" " + ALL_OBSERVED)
                    if phase == "challenge":
                        challenge = self.token(b"STATUS_BOOTLOADER")
                        (self.device / "devnum").write_text("18\n")
                        self.reply(
                            b"FRICO_OS_BOOTLOADER_V1 "
                            + challenge
                            + b" pid1=systemd state=running"
                        )

                code, output, errors, _ = self.run_dxvk(
                    peer,
                    "--vkd3d",
                    "--dxvk",
                    "--return-on-unavailable",
                    "--reboot-bootloader",
                    expect_call=when != "before",
                )
                self.assertEqual(code, 1)
                self.assertIn("Phoenix root connection changed", errors)
                self.assertNotIn("root USB detached", output)
                if when in ("before", "during"):
                    self.assertNotIn("dxvk {", output)


class DxvkInstalledTrialTests(InstalledTrialFixture):
    def test_installed_trial_dxvk_and_challenged_return(self) -> None:
        elapsed: list[int] = []

        def peer(status: bytes) -> None:
            self.status(status)
            self.login_samples(elapsed, 2)
            self.reply(b"FRICO_DXVK_V1 " + self.token(b"DXVK") + b" " + MISSING_PUSH)
            challenge = self.token(b"STATUS_BOOTLOADER")
            self.assertNotEqual(challenge, status)
            self.reply(
                b"FRICO_OS_BOOTLOADER_V1 " + challenge + b" pid1=systemd state=running"
            )
            request = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
            self.assertEqual(self.read(len(request)), request)
            self.link.unlink()

        with patch.object(transfer, "time", wraps=time) as clock:
            clock.sleep.side_effect = lambda delay: (
                elapsed.append(30) if delay == 30 else time.sleep(delay)
            )
            code = self.attach(
                peer, "--dxvk", "--return-on-unavailable", "--reboot-bootloader"
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.errors.getvalue(), "")
        self.assertIn("root USB detached", self.output.getvalue())
        (line,) = (
            s for s in self.output.getvalue().splitlines() if s.startswith("dxvk ")
        )
        report = cast("client.DxvkReport", json.loads(line.removeprefix("dxvk ")))
        self.assertEqual(report["required"]["status"], "missing")
        self.assertEqual(report["required"]["missing"], ["pushConstantsWithoutHeap"])
