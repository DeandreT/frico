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
        self.assertNotIn("frico.seat_gate=once", reserved[6])
        once = args + ["-no-reboot"]
        self.assertNotIn("frico.seat_gate=once", seat_serial.reserve_console(once)[6])
        once[6] += " rdinit=/guest-start systemd.wants=seat-journal.service"
        self.assertIn("frico.seat_gate=once", seat_serial.reserve_console(once)[6])
        self.assertNotIn(
            "frico.seat_gate=once",
            seat_serial.reserve_console(once + ["-no-shutdown"])[6],
        )
        for invalid in (args[:-2], args + ["-nic", "user"], args + ["-netdev", "user"]):
            with self.assertRaises(ValueError):
                seat_serial.reserve_console(invalid)

    def exchange(self, reboot: bool, *, reject_ack: bool = False) -> None:
        events: list[str | float] = []
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        gate = Path(__file__).with_name("seat-login-gate.sh").read_text()
        if reject_ack:
            gate = gate.replace("!= SEAT_LOGIN_OK", "!= INVALID")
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
            if reject_ack:
                with self.assertRaisesRegex(RuntimeError, "login gate failed"):
                    seat_serial.observe(vm, io.BytesIO(), client, delay=events.append)
                self.assertEqual(events, ["status", "login", 30, "login"])
                return
            seat_serial.observe(vm, io.BytesIO(), client, delay=events.append)
        self.assertEqual(events, ["status", "login", 30, "login", "login", "reboot"])

    def test_login_before_acknowledgment(self) -> None:
        self.exchange(True)

    def test_gate_rejection_stops_live_worker(self) -> None:
        self.exchange(False, reject_ack=True)

    def test_failed_login_hands_back_inside_guest(self) -> None:
        # Model the guest manager with a subshell. Never execute the unit action.
        unit = Path(__file__).with_name("seat-login-failed.service").read_text()
        self.assertEqual(
            [line for line in unit.splitlines() if line.startswith("ExecStart=")],
            ["ExecStart=/usr/bin/systemctl --no-block reboot"],
        )
        self.assertIn("ConditionKernelCommandLine=frico.seat_gate=once", unit)
        self.assertIn(
            "ExecCondition=/usr/bin/grep -azFxq linux,dummy-virt /sys/firmware/devicetree/base/compatible",
            unit,
        )
        self.assertEqual(
            [line for line in unit.splitlines() if line.startswith("ExecStartPre=")],
            [
                'ExecStartPre=/usr/bin/test "${MONITOR_UNIT}" = seat-journal.service',
                'ExecStartPre=/usr/bin/test "${MONITOR_EXIT_CODE}" = exited',
                'ExecStartPre=/usr/bin/test "${MONITOR_EXIT_STATUS}" = 78',
            ],
        )
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        gate = Path(__file__).with_name("seat-login-gate.sh").read_text()
        script = (
            f'echo "char device redirected to {os.ttyname(slave)} (label serial1)"\n'
        )
        script += "(\n" + gate.replace("</dev/ttyAMA0", "").replace("-t 300", "-t 0.5")
        script += '\n)\n[ "$?" = 78 ] || exit 2\necho "reboot: Restarting system"\n'
        calls: list[str] = []

        def status(fd: int, *, timeout: float) -> str:
            calls.append("status")
            return "degraded"

        def login(fd: int, *, timeout: float) -> dict[str, object]:
            calls.append("login")
            raise TimeoutError

        def reboot(fd: int, *, timeout: float) -> str:
            calls.append("unexpected serial reboot")
            return "running"

        output = io.BytesIO()
        with (
            subprocess.Popen(
                ["bash", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE
            ) as vm,
            self.assertRaisesRegex(RuntimeError, "TimeoutError.*login gate failed"),
        ):
            seat_serial.observe(
                vm, output, {"status": status, "login": login, "reboot": reboot}
            )
        self.assertEqual(vm.returncode, 0)
        self.assertEqual(calls, ["status", "login"])
        self.assertTrue(
            output.getvalue().endswith(
                b"LOGIN_GATE_FAILED\nSEAT_FINISH\nreboot: Restarting system\n"
            )
        )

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
