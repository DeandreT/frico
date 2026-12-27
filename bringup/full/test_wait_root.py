# SPDX-License-Identifier: MIT
"""Exercise the armed transfer against synthetic sysfs and a private PTY."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import select
import time
from unittest.mock import patch

import root_acm
from test_root_acm import RootAcmFixture
import transfer
from wait_root import wait_root


class WaitRootTests(RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        (self.device / "devnum").write_text("17\n")
        self.saved = self.root / "pending"

    def fastboot(self) -> None:
        self.device.rename(self.saved)
        interface = self.device / "1-3:1.0"
        interface.mkdir(parents=True)
        for name, value in {
            "devnum": "16",
            "bConfigurationValue": "1",
            "bNumInterfaces": " 1",
            "1-3:1.0/bInterfaceClass": "ff",
            "1-3:1.0/bInterfaceSubClass": "42",
            "1-3:1.0/bInterfaceProtocol": "03",
        }.items():
            (self.device / name).write_text(value + "\n")

    def test_delayed_transition_and_access(self) -> None:
        args = self.command("--wait-root", "4")
        self.fastboot()
        self.node.chmod(0)
        (self.saved / "product").unlink()
        (self.saved / "bConfigurationValue").write_text("0\n")

        def peer() -> None:
            self.assertFalse(select.select([self.master], [], [], 0.2)[0])
            Path(args[1]).unlink()
            Path(args[2]).unlink()
            self.device.rename(self.root / "gone")
            time.sleep(0.1)
            self.saved.rename(self.device)
            time.sleep(0.1)
            (self.device / "bConfigurationValue").write_text("1\n")
            time.sleep(0.1)
            (self.device / "product").write_text("Frico Phoenix root\n")
            time.sleep(0.15)
            self.node.chmod(0o600)
            self.accept_root()
            self.reply(
                b"FRICO_OS_V1 " + self.token(b"STATUS") + b" pid1=systemd state=running"
            )

        with (
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            redirect_stdout(io.StringIO()) as output,
            ThreadPoolExecutor(1) as pool,
        ):
            result = pool.submit(peer)
            self.assertEqual(transfer.main(args), 0)
            result.result()
        opened.assert_called_once()
        self.assertIn("systemd state=running", output.getvalue())

    def test_empty_port_then_feed_only(self) -> None:
        self.link.unlink()

        def peer() -> None:
            time.sleep(0.1)
            self.link.symlink_to(self.device)
            self.accept_root()

        with ThreadPoolExecutor(1) as pool, redirect_stdout(io.StringIO()):
            result = pool.submit(peer)
            self.assertEqual(
                transfer.main(self.command("--wait-root", "3", "--feed-only")), 0
            )
            result.result()

    def test_fastboot_never_opens_and_expires(self) -> None:
        self.fastboot()
        with (
            patch.object(root_acm, "open_root") as opened,
            self.assertRaisesRegex(TimeoutError, "transition"),
            wait_root("1-3", 1),
        ):
            self.fail()
        opened.assert_not_called()

    def test_wrong_intermediate_and_decoy(self) -> None:
        with patch.object(os, "open") as opening:
            (self.device / "product").write_text("Frico Phoenix bootloader trial\n")
            with self.assertRaisesRegex(ValueError, "gadget"), wait_root("1-3", 1):
                self.fail()
            self.fastboot()
            (self.device / "1-3:1.0/bInterfaceProtocol").write_text("01\n")
            with self.assertRaisesRegex(ValueError, "unexpected"), wait_root("1-3", 1):
                self.fail()
            opening.assert_not_called()

    def test_replacement_before_tty_exists(self) -> None:
        self.alias.unlink()

        def replace() -> None:
            time.sleep(0.15)
            (self.device / "devnum").write_text("18\n")
            self.alias.symlink_to(self.tty)

        with ThreadPoolExecutor(1) as pool, patch.object(os, "open") as opening:
            result = pool.submit(replace)
            with self.assertRaisesRegex(ValueError, "changed"), wait_root("1-3", 2):
                self.fail()
            result.result()
            opening.assert_not_called()

    def test_replaced_fastboot(self) -> None:
        self.fastboot()

        def replace() -> None:
            time.sleep(0.15)
            (self.device / "devnum").write_text("19\n")

        with (
            ThreadPoolExecutor(1) as pool,
            patch.object(root_acm, "open_root") as opened,
        ):
            result = pool.submit(replace)
            with (
                self.assertRaisesRegex(ValueError, "replacement|changed"),
                wait_root("1-3", 2),
            ):
                self.fail()
            result.result()
            opened.assert_not_called()

    def test_cli_limits(self) -> None:
        for options in (["0"], ["301"], ["1.2"], ["1", "--wait"]):
            with (
                self.subTest(options=options),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as error,
            ):
                transfer.main(self.command("--wait-root", *options))
            self.assertEqual(error.exception.code, 2)
