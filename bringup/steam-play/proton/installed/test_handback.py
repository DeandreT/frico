# SPDX-License-Identifier: MIT
"""Generated serial and guest-manager controls. Never run a unit action."""

from collections.abc import Callable
from contextlib import redirect_stdout
import errno
import io
import os
from pathlib import Path
import select
import subprocess
import tempfile
import termios
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

import assemble
import host


class Handback(unittest.TestCase):
    def test_raw_cleanup_preserves_primary(self) -> None:
        for blocking in (True, False):
            for failed in (True, False):
                primary = TimeoutError("exchange")
                cleanup = (OSError if blocking else termios.error)(
                    errno.EIO, "disconnected"
                )
                with (
                    self.subTest(blocking=blocking, failed=failed),
                    patch.object(host.client, "os") as port,
                    patch.object(host.client.tty, "setraw"),
                    patch.object(termios, "tcgetattr", return_value=[]),
                    patch.object(termios, "tcsetattr", side_effect=cleanup),
                ):
                    port.set_blocking.side_effect = [
                        None,
                        cleanup if blocking else None,
                    ]
                    expected = primary if failed else cleanup
                    with (
                        self.assertRaises(type(expected)) as raised,
                        host.client._raw(7),
                    ):
                        if failed:
                            raise primary
                    self.assertIs(raised.exception, expected)

    def exchange(self, phase: str, case: str) -> None:
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)
        now = 0
        requests = []
        marks = []
        fault = OSError(errno.EIO, "PRIVATE")
        write_bytes = os.write
        read_bytes = os.read

        def receive(fd: int, size: int) -> bytes:
            if fd == slave and case == "read-error":
                raise fault
            return read_bytes(fd, size)

        def send(fd: int, data: bytes) -> int:
            if fd == slave and (
                case == "write-error" or (case == "final-error" and requests)
            ):
                raise fault
            return write_bytes(fd, data)

        ready = select.select
        token = b"0123456789abcdef"
        status = b"\nFRICO_OS_STATUS " + token + b"\n"
        reboot = b"FRICO_OS_REBOOT_NORMAL " + token + b"\n"

        def wait(
            read: list[int], write: list[int], error: list[int], timeout: float
        ) -> tuple[list[int], list[int], list[int]]:
            nonlocal now
            if write:
                if case == "reject-final" and requests:
                    marks.append("gate-failed")
                if case == "blocked" or (case == "final-write" and requests):
                    now += timeout
                    return [], [], []
                return ready(read, write, error, 1)
            self.assertEqual(timeout, 1)
            if case == "noise" and now == 0 and requests:
                # A nonmatching read resumes the same wait without a new send.
                now += timeout
                return [], [], []
            self.assertTrue(ready([master], [], [], 1)[0])
            requests.append(os.read(master, 512))
            if case == "reject-retry":
                marks.append("gate-failed")
                now += timeout
                return [], [], []
            if len(requests) == 1 and case != "silent":
                answer = (
                    b"FRICO_OS_V1 ffffffffffffffff pid1=systemd state=running\nPRIVATE"
                    if case == "noise"
                    else b"FRICO_OS_V1 " + token + b" pid1=systemd state=degraded\n"
                )
                os.write(master, answer)
                return ready(read, write, error, 1)
            now += timeout
            return [], [], []

        query = host.client.status if phase == "status" else host.client.reboot
        with (
            patch.object(host.client, "time", monotonic=lambda: now),
            patch.object(os, "read", receive),
            patch.object(os, "write", send),
            patch.object(host.client, "select", select=wait),
            patch.object(host.client.secrets, "token_hex", return_value=token.decode()),
            redirect_stdout(io.StringIO()) as output,
        ):
            if case == "ok":
                self.assertEqual(host.handshake(slave, phase, query, marks), "degraded")
            elif case.startswith("reject-"):
                with self.assertRaisesRegex(RuntimeError, "gate rejected"):
                    host.handshake(slave, phase, query, marks)
            elif case.endswith("-error"):
                with self.assertRaises(OSError) as raised:
                    host.handshake(slave, phase, query, marks)
                self.assertIs(raised.exception, fault)
                self.assertEqual(raised.exception.errno, errno.EIO)
            else:
                with self.assertRaises(TimeoutError):
                    host.handshake(slave, phase, query, marks)
        self.assertEqual(termios.tcgetattr(slave), original)
        self.assertTrue(os.get_blocking(slave))
        self.assertEqual(
            now,
            {
                "silent": 30,
                "noise": 30,
                "blocked": 30,
                "final-write": 30,
                "reject-retry": 1,
            }.get(case, 0),
        )
        count = {"silent": 30, "noise": 30, "blocked": 0, "write-error": 0}.get(case, 1)
        self.assertEqual(requests, [status] * count)
        if phase == "reboot" and case == "ok":
            self.assertTrue(ready([master], [], [], 1)[0])
            self.assertEqual(os.read(master, 512), reboot)
        self.assertFalse(ready([master], [], [], 0)[0])
        received = {
            "noise": "unmatched",
            "ok": "challenge",
            "final-write": "challenge",
            "reject-final": "challenge",
            "final-error": "challenge",
        }.get(case, "no-data")
        write = "write-timeout" if case in ("blocked", "final-write") else "-"
        if case in ("write-error", "final-error"):
            write = "write-error"
        self.assertEqual(output.getvalue(), f"handshake {phase} {received} {write}\n")

    def test_pty(self) -> None:
        for phase in ("status", "reboot"):
            for case in (
                "ok",
                "silent",
                "noise",
                "blocked",
                "reject-retry",
                "write-error",
                "read-error",
            ):
                with self.subTest(phase=phase, case=case):
                    self.exchange(phase, case)
        self.exchange("reboot", "final-write")
        self.exchange("reboot", "reject-final")
        self.exchange("reboot", "final-error")

    def test_worker(self) -> None:
        for reject in (False, True):
            observed, finish = threading.Event(), threading.Event()
            observed.set()
            vm, marks, calls = Mock(), [], []

            def query(
                fd: int,
                *,
                timeout: float,
                evidence: host.Exchange,
                calls: list[float] = calls,
            ) -> None:
                calls.append(timeout)
                evidence.received = "challenge"

            def ack(
                data: bytes,
                reject: bool = reject,
                marks: list[str] = marks,
                finish: threading.Event = finish,
            ) -> None:
                self.assertEqual(data, b"SEAT_LOGIN_OK\n")
                if reject:
                    marks.append("gate-failed")
                finish.set()

            vm.stdin.write.side_effect = ack
            with (
                patch.object(host.client, "status", query),
                patch.object(
                    host.client,
                    "login",
                    side_effect=lambda fd, timeout, evidence, calls=calls: calls.append(
                        timeout
                    ),
                ),
                patch.object(host.client, "reboot", query),
                patch.object(host, "sleep", side_effect=calls.append),
                redirect_stdout(io.StringIO()),
            ):
                host.serial(
                    vm, os.devnull, observed, finish, host.monotonic() + 5, marks
                )
            self.assertEqual(calls, [30, 40, 30, 40] + ([] if reject else [30, 30]))
            self.assertEqual(
                marks,
                ["gate-failed", "login"]
                if reject
                else ["login", "final-login", "requested"],
            )

    def test_disposable_only(self) -> None:
        base = host.release.command(13)
        for extra in ([], ["-action", "reboot=reset"], ["-no-shutdown"], None):
            args = (
                base + extra
                if extra is not None
                else [a for a in base if a != "-no-reboot"]
            )
            with patch.object(host.release, "command", return_value=args):
                cmd = host.graphical_command(13)
            self.assertEqual(
                cmd[cmd.index("-append") + 1].split().count("frico.seat_gate=once"),
                1 if extra == [] else 0,
            )
        alternate = [arg.replace("rdinit=/guest-start", "rdinit=/init") for arg in base]
        with patch.object(host.release, "command", return_value=alternate):
            cmd = host.graphical_command(13)
        self.assertNotIn("frico.seat_gate=once", cmd[cmd.index("-append") + 1].split())
        with (
            patch.object(host.release, "command", return_value=base + ["-nic", "user"]),
            self.assertRaises(ValueError),
        ):
            host.graphical_command(13)

    def test_console_already_added_gate(self) -> None:
        reserve = host.seat_serial.reserve_console

        def gated(args: list[str]) -> list[str]:
            cmd = reserve(args)
            ix = cmd.index("-append") + 1
            if "frico.seat_gate=once" not in cmd[ix].split():
                cmd[ix] += " frico.seat_gate=once"
            return cmd

        with patch.object(host.seat_serial, "reserve_console", gated):
            cmd = host.graphical_command(13)
        self.assertEqual(
            cmd[cmd.index("-append") + 1].split().count("frico.seat_gate=once"), 1
        )

    def test_failed_gate_survives_clean_teardown(self) -> None:
        with (
            patch.object(host.shutil, "which", return_value=os.devnull),
            patch.object(host.sp, "Popen") as launch,
            patch.object(host.release, "monitor") as monitor,
            redirect_stdout(io.StringIO()),
        ):
            vm = launch.return_value.__enter__.return_value
            vm.stdout = [
                b"SEAT_OBSERVE\n",
                b"LOGIN_GATE_FAILED\n",
                b"SEAT_FINISH\n",
                b"Unmounted /home.\n",
                b"Unmounted /run/frico-home.\n",
                b"All loop devices detached.\n",
                b"Restarting system\n",
            ]
            vm.wait.return_value = 0

            def reset(
                stream: io.BufferedIOBase,
                cpu: set[int],
                events: list[dict[str, object]],
                verify: Callable[[], bool],
            ) -> bool:
                events.append(
                    {
                        "event": "SHUTDOWN",
                        "data": {"guest": True, "reason": "guest-reset"},
                    }
                )
                return True

            monitor.side_effect = reset
            errors, _ = host.boot(UUID(int=1))
        self.assertIn("gate-failed", errors)
        self.assertIn("requested", errors)
        self.assertIn("observer", errors)
        self.assertFalse(
            {
                "finish",
                "home-count",
                "bind-count",
                "detach-count",
                "reboot-count",
                "shutdown-reason",
                "reserve",
            }
            & set(errors)
        )
        vm.kill.assert_not_called()

    def test_guest_gate(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        layer = Path(tmp.name)
        deps = Path(assemble.stage.__file__).parent
        assemble.overlay(layer, deps, deps / "seat_capture.c", "generated")
        units = layer / "etc/systemd/system"
        self.assertIn(
            "OnFailure=seat-login-failed.service\n",
            (units / "seat-journal.service").read_text(),
        )
        unit = (units / "seat-login-failed.service").read_text()
        unit += (units / "seat-login-failed.service.d/installed.conf").read_text()
        self.assertEqual(
            [s for s in unit.splitlines() if s.startswith("Condition")],
            [
                "ConditionKernelCommandLine=frico.seat_gate=once",
                "ConditionKernelCommandLine=rdinit=/guest-start",
                "ConditionKernelCommandLine=systemd.wants=seat-journal.service",
                "ConditionKernelCommandLine=frico.swap=once",
            ],
        )
        self.assertEqual(
            [s for s in unit.splitlines() if s.startswith("Exec")],
            [
                'ExecStartPre=/usr/bin/test "${MONITOR_UNIT}" = seat-journal.service',
                'ExecStartPre=/usr/bin/test "${MONITOR_EXIT_CODE}" = exited',
                'ExecStartPre=/usr/bin/test "${MONITOR_EXIT_STATUS}" = 78',
                "ExecCondition=/usr/bin/grep -azFxq linux,dummy-virt /sys/firmware/devicetree/base/compatible",
                "ExecStart=/usr/bin/systemctl --no-block reboot",
            ],
        )
        lib = layer / "usr/libexec"
        gate = (lib / "seat-login-gate").read_text()
        self.assertIn("-t 300", gate)
        gate = gate.replace("</dev/ttyAMA0", "").replace("-t 300", "-t 0.05")
        (lib / "seat-login-gate").write_text(gate)
        script = (
            (lib / "compare-seat")
            .read_text()
            .replace("source /usr/libexec/seat-login-gate", "source ./seat-login-gate")
            .replace(
                "python3 -Bu /usr/libexec/system_observer.py", 'mock_observer "$1"'
            )
        )
        self.assertNotIn("/usr/libexec", script)
        script = 'mock_observer() { return "$1"; }\n' + script
        for reply, rc, expected in (
            (None, 0, 78),
            (b"bad\n", 0, 78),
            (b"SEAT_LOGIN_OK\n", 0, 0),
            (b"SEAT_LOGIN_OK\n", 78, 1),
        ):
            with subprocess.Popen(
                ["bash", "-c", script, "guest", str(rc)],
                cwd=lib,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as guest:
                assert guest.stdin is not None and guest.stdout is not None
                if reply is not None:
                    guest.stdin.write(reply)
                    guest.stdin.flush()
                self.assertEqual(guest.wait(timeout=2), expected)
                rows = guest.stdout.read().splitlines()
            self.assertEqual(rows[0], b"SEAT_OBSERVE")
            self.assertEqual(rows[-1], b"SEAT_FINISH")
            self.assertEqual(b"LOGIN_GATE_FAILED" in rows, expected == 78)
            self.assertEqual(b"LOGIN_GATE_PASSED" in rows, expected != 78)
