# SPDX-License-Identifier: MIT
"""Exercise the trial host command with private PTYs and constructed sysfs."""

from __future__ import annotations

from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest.mock import patch

import trial_acm

BEACON = b"FRICO_TRIAL PID1 board=phoenix pid=1 udc=configured return=bootloader\n"
REQUEST = b"FRICO_PID1_REBOOT_BOOTLOADER\n"


class TrialTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sys = Path(tmp.name)
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.slave)
        self.addCleanup(self.close_master)
        self.node = Path(os.ttyname(self.slave))
        devices = self.sys / "bus/usb/devices"
        self.device = devices / "usb1/1-3"
        self.tty = self.device / "1-3:1.0/tty/ttyACM7"
        self.tty.mkdir(parents=True)
        (devices / "1-3").symlink_to(self.device)
        self.alias = self.sys / "class/tty/ttyACM7"
        self.alias.parent.mkdir(parents=True)
        self.alias.symlink_to(self.tty)
        dev = self.node.stat().st_rdev
        for name, value in {
            "idVendor": "1d6b",
            "idProduct": "0104",
            "product": "Frico Phoenix bootloader trial",
            "manufacturer": "Frico",
            "bConfigurationValue": "1",
            "bNumInterfaces": " 4",
            "1-3:1.0/tty/ttyACM7/dev": f"{os.major(dev)}:{os.minor(dev)}",
        }.items():
            (self.device / name).write_text(value + "\n")
        for index, pair in enumerate(("02 02", "0a 00", "02 0d", "0a 00")):
            path = self.device / f"1-3:1.{index}"
            path.mkdir(exist_ok=True)
            kind, subclass = pair.split()
            (path / "bInterfaceClass").write_text(kind + "\n")
            (path / "bInterfaceSubClass").write_text(subclass + "\n")
        self.syspatch = patch.object(trial_acm, "_SYS", self.sys)
        self.syspatch.start()
        self.addCleanup(self.syspatch.stop)
        node = patch.object(trial_acm, "_node", self.node_for)
        node.start()
        self.addCleanup(node.stop)

    def node_for(self, name: str) -> Path:
        self.assertEqual(name, "ttyACM7")
        return self.node

    def close_master(self) -> None:
        if self.master >= 0:
            os.close(self.master)
            self.master = -1

    def test_reject_before_open(self) -> None:
        with patch.object(os, "open") as opened:
            for name, wrong in (
                ("product", "Frico Phoenix PID1"),
                ("product", "Frico Phoenix root"),
                ("product", "Frico Phoenix bootloader trial "),
                ("product", "Frico Phoenix bootloader trial\r"),
                ("manufacturer", "Other"),
                ("idVendor", "0000"),
                ("idProduct", "0105"),
                ("bConfigurationValue", "2"),
                ("bNumInterfaces", "2"),
                ("1-3:1.0/bInterfaceSubClass", "0d"),
                ("1-3:1.1/bInterfaceClass", "02"),
                ("1-3:1.2/bInterfaceSubClass", "02"),
                ("1-3:1.3/bInterfaceClass", "ff"),
                ("1-3:1.0/tty/ttyACM7/dev", "1:3"),
            ):
                path = self.device / name
                original = path.read_bytes()
                path.write_text(wrong + "\n")
                with (
                    self.subTest(name=name, wrong=wrong),
                    self.assertRaises(ValueError),
                ):
                    trial_acm.observe("1-3", request_return=True)
                path.write_bytes(original)
            for port in ("1-3.2", "/dev/ttyACM7", "1-2"):
                with self.assertRaises((ValueError, FileNotFoundError)):
                    trial_acm.observe(port)
            self.alias.unlink()
            self.alias.symlink_to(self.device / "1-3:1.2")
            with self.assertRaises(ValueError):
                trial_acm.observe("1-3")
            (self.tty.parent / "ttyACM8").mkdir()
            with self.assertRaises(ValueError):
                trial_acm.observe("1-3")
            opened.assert_not_called()

    def test_replaced_node(self) -> None:
        real_open = os.open

        def replace(path: Path, flags: int) -> int:
            fd = real_open(path, flags)
            (self.device / "product").write_text("Frico Phoenix root\n")
            return fd

        with patch.object(os, "open", replace), self.assertRaises(ValueError):
            trial_acm.observe("1-3", request_return=True)
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_failed_control(self) -> None:
        # Linux PTYs have no modem lines. Real ioctl failure must fail closed.
        with (
            redirect_stderr(io.StringIO()),
            patch.object(trial_acm, "_request") as send,
        ):
            self.assertEqual(trial_acm.main(["1-3", "--reboot-bootloader"]), 1)
            send.assert_not_called()
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_missing_control_bit(self) -> None:
        with (
            patch.object(trial_acm.fcntl, "ioctl"),
            self.assertRaisesRegex(OSError, "DTR"),
        ):
            trial_acm._assert_lines(self.slave)

    def exchange(self, mode: str) -> None:
        ready = threading.Event()
        retry_ready = threading.Event()
        reads: list[int] = []
        observe = trial_acm._observe
        original = termios.tcgetattr(self.slave)
        ioctl = trial_acm.fcntl.ioctl
        controls: list[int] = []

        def simulate(fd: int, op: int, arg: array[int] | None = None) -> int:
            if arg is None:
                return ioctl(fd, op)
            if op == termios.TIOCMBIS:
                controls.append(arg[0])
            elif op == termios.TIOCMGET:
                arg[0] = controls[-1]
            elif op == termios.TIOCOUTQ and mode == "stalled":
                arg[0] = 1
            else:
                ioctl(fd, op, arg)
            return 0

        def receive(fd: int, deadline: float) -> None:
            reads.append(fd)
            (ready if len(reads) == 1 else retry_ready).set()
            observe(fd, deadline)

        def peer() -> None:
            self.assertTrue(ready.wait(2))
            self.assertFalse(
                termios.tcgetattr(self.slave)[3] & (termios.ECHO | termios.ICANON)
            )
            with self.assertRaises(OSError):
                os.close(os.open(self.node, os.O_RDWR | os.O_NOCTTY))
            if mode == "disconnect":
                self.close_master()
                return
            os.write(
                self.master,
                b"FRICO_DIAG USB udc=configured ncm=registered_down carrier=unmeasured\n",
            )
            os.write(self.master, b"x" * 600 + BEACON + BEACON[:-1] + b"\r\n")
            os.write(self.master, BEACON.replace(b"pid=1", b"pid=2") + BEACON[:-1])
            self.assertFalse(select.select([self.master], [], [], 0.05)[0])
            if mode != "timeout":
                os.write(self.master, b"\n")
            if mode in (
                "request",
                "dropped",
                "stalled",
                "hangup",
                "retry",
                "changed",
                "twice",
            ):
                self.assertTrue(select.select([self.master], [], [], 1)[0])
                self.assertEqual(os.read(self.master, 512), REQUEST)
                if mode == "hangup":
                    self.close_master()
                    return
                if mode == "request":
                    time.sleep(0.25)
                    self.assertFalse(termios.tcgetattr(self.slave)[3] & termios.ECHO)
                os.write(self.master, BEACON * 2)
                self.assertFalse(select.select([self.master], [], [], 0.05)[0])
                if mode in ("retry", "changed", "twice"):
                    self.assertTrue(retry_ready.wait(1))
                    self.assertEqual(reads, [reads[0]] * 2)
                    if mode == "changed":
                        (self.device / "product").write_text("Frico Phoenix root\n")
                    os.write(self.master, b"wrong\n" + BEACON[:-1])
                    self.assertFalse(select.select([self.master], [], [], 0.05)[0])
                    os.write(self.master, b"\n")
                    if mode == "changed":
                        return
                    self.assertTrue(select.select([self.master], [], [], 1)[0])
                    self.assertEqual(os.read(self.master, 512), REQUEST)
                    os.write(self.master, BEACON * 2)
                if mode in ("request", "retry"):
                    (self.sys / "bus/usb/devices/1-3").unlink()

        with (
            patch.object(trial_acm, "_observe", receive),
            patch.object(trial_acm.fcntl, "ioctl", simulate),
            patch.object(trial_acm, "_DRAIN_SECONDS", 0.12),
            patch.object(trial_acm, "_RETRY_AFTER", 0.4),
            patch.object(trial_acm, "_DETACH_SECONDS", 0.7),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(peer)
            if mode == "timeout":
                with self.assertRaises(TimeoutError):
                    trial_acm.observe("1-3", request_return=True, timeout=0.25)
            else:
                args = ["1-3"] if mode == "observe" else ["1-3", "--reboot-bootloader"]
                self.assertEqual(
                    trial_acm.main(args),
                    int(mode not in ("request", "observe", "retry")),
                )
            future.result()
        self.assertEqual(
            controls,
            [] if mode == "observe" else [termios.TIOCM_DTR | termios.TIOCM_RTS],
        )
        self.assertEqual(
            errors.getvalue().count("retrying return once"),
            int(mode in ("retry", "twice")),
        )
        if mode == "changed":
            self.assertIn("product", errors.getvalue())
        if mode in ("dropped", "hangup", "stalled", "twice"):
            self.assertIn(
                "did not drain" if mode == "stalled" else "still present",
                errors.getvalue(),
            )
            self.assertEqual(output.getvalue(), BEACON.decode())
            if mode == "hangup":
                return
        if mode == "disconnect":
            self.assertIn("disconnected", errors.getvalue())
            self.assertEqual(output.getvalue(), "")
            return
        self.assertEqual(termios.tcgetattr(self.slave), original)
        if mode in ("request", "retry"):
            self.assertIn("trial USB detached", output.getvalue())
            self.assertIn("next boot unconfirmed", output.getvalue())
        elif mode in ("observe", "timeout"):
            self.assertEqual(
                output.getvalue(), "" if mode == "timeout" else BEACON.decode()
            )
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_observation_sends_nothing(self) -> None:
        self.exchange("observe")

    def test_return_only_after_lf(self) -> None:
        self.exchange("request")

    def test_buffered_beacons_do_not_authorize_retry(self) -> None:
        self.exchange("dropped")

    def test_retry_only_after_fresh_lf(self) -> None:
        self.exchange("retry")

    def test_no_retry_after_product_change(self) -> None:
        self.exchange("changed")

    def test_no_third_attempt(self) -> None:
        self.exchange("twice")

    def test_hangup_alone_is_inconclusive(self) -> None:
        self.exchange("hangup")

    def test_stalled_output(self) -> None:
        self.exchange("stalled")

    def test_malformed_and_truncated_timeout(self) -> None:
        self.exchange("timeout")

    def test_disconnect(self) -> None:
        self.exchange("disconnect")


class CliTests(unittest.TestCase):
    def test_isolated_help(self) -> None:
        script = Path(__file__).resolve().with_name("trial_acm.py")
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run(
                [sys.executable, "-IB", script, "--help"],
                cwd=cwd,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
        self.assertIn("--reboot-bootloader", result.stdout)
