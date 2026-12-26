# SPDX-License-Identifier: MIT
import io
import os
from pathlib import Path
import subprocess
import unittest

import seat_serial


class SeatSerialTest(unittest.TestCase):
    def test_console(self) -> None:
        args = [
            "qemu",
            "-serial",
            "stdio",
            "-serial",
            "pty",
            "-append",
            "console=ttyAMA0",
            "-nic",
            "none",
        ]
        reserved = seat_serial.reserve_console(args)
        self.assertIn("systemd.mask=serial-getty@ttyAMA0.service", reserved[6])
        self.assertEqual(args[6], "console=ttyAMA0")
        for invalid in (args[:-2], args + ["-nic", "user"], args + ["-netdev", "user"]):
            with self.assertRaises(ValueError):
                seat_serial.reserve_console(invalid)

    def exchange(self, reboot: bool) -> None:
        events: list[str | float] = []
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        gate = Path(__file__).with_name("seat-login-gate.sh").read_text()
        script = (
            f'echo "char device redirected to {os.ttyname(slave)} (label serial1)"\n'
        )
        script += gate.replace("</dev/ttyAMA0", "").replace("-t 300", "-t 3")
        script += "\necho SEAT_FINISH\nread -t 3 -r command || exit 1\n"
        if reboot:
            script += 'echo "reboot: Restarting system"\n'

        with subprocess.Popen(
            ["bash", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        ) as vm:
            writer = vm.stdin
            assert writer is not None

            def status(fd: int, *, timeout: float) -> str:
                self.assertEqual(os.ttyname(fd), os.ttyname(slave))
                events.append("status")
                return "running"

            def login(fd: int, *, timeout: float) -> dict[str, object]:
                events.append("login")
                return {"graphical_active": True}

            def request_reboot(fd: int, *, timeout: float) -> str:
                events.append("reboot")
                writer.write(b"reboot\n")
                writer.flush()
                return "running"

            client: seat_serial.Client = {
                "status": status,
                "login": login,
                "reboot": request_reboot,
            }
            seat_serial.observe(vm, io.BytesIO(), client, delay=events.append)
        self.assertEqual(events, ["status", "login", 30, "login", "login", "reboot"])

    def test_login_before_acknowledgment(self) -> None:
        self.exchange(True)

    def test_missing_reboot(self) -> None:
        with self.assertRaisesRegex(
            RuntimeError, r"incomplete guest serial sequence: \[\]"
        ):
            self.exchange(False)

    def test_missing_pipe(self) -> None:
        def state(fd: int, *, timeout: float) -> str:
            raise AssertionError("unexpected request")

        def login(fd: int, *, timeout: float) -> dict[str, object]:
            raise AssertionError("unexpected login")

        client: seat_serial.Client = {"status": state, "login": login, "reboot": state}
        for stdin, stdout in [
            (subprocess.PIPE, subprocess.DEVNULL),
            (subprocess.DEVNULL, subprocess.PIPE),
        ]:
            with (
                subprocess.Popen(["true"], stdin=stdin, stdout=stdout) as vm,
                self.assertRaisesRegex(ValueError, "pipes required"),
            ):
                seat_serial.observe(vm, io.BytesIO(), client)
