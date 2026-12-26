# SPDX-License-Identifier: MIT
import io
import os
from pathlib import Path
import subprocess
import unittest

import seat_serial


class SeatSerialTest(unittest.TestCase):
    def test_console(self):
        args = ["qemu", "-serial", "stdio", "-serial", "pty", "-append",
                "console=ttyAMA0", "-nic", "none"]
        reserved = seat_serial.reserve_console(args)
        self.assertIn("systemd.mask=serial-getty@ttyAMA0.service", reserved[6])
        self.assertEqual(args[6], "console=ttyAMA0")
        for invalid in (args[:-2], args + ["-nic", "user"], args + ["-netdev", "user"]):
            with self.assertRaises(ValueError):
                seat_serial.reserve_console(invalid)

    def exchange(self, reboot):
        events = []
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        gate = Path(__file__).with_name("seat-login-gate.sh").read_text()
        script = f'echo "char device redirected to {os.ttyname(slave)} (label serial1)"\n'
        script += gate.replace("</dev/ttyAMA0", "").replace("-t 300", "-t 3")
        script += "\necho SEAT_FINISH\nread -t 3 -r command || exit 1\n"
        if reboot:
            script += 'echo "reboot: Restarting system"\n'

        def request(name):
            def call(fd, timeout):
                events.append(name)
                if name == "reboot":
                    vm.stdin.write(b"reboot\n")
                    vm.stdin.flush()
            return call

        client = {name: request(name) for name in ("status", "login", "reboot")}
        with subprocess.Popen(["bash", "-c", script], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as vm:
            seat_serial.observe(vm, io.BytesIO(), client, delay=events.append)
        self.assertEqual(events, ["status", "login", 30, "login", "login", "reboot"])

    def test_login_before_acknowledgment(self):
        self.exchange(True)

    def test_missing_reboot(self):
        with self.assertRaisesRegex(RuntimeError, "incomplete guest serial"):
            self.exchange(False)
