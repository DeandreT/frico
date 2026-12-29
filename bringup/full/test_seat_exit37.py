# SPDX-License-Identifier: MIT
import contextlib
import io
import os
import signal
import socket
import unittest

from seat_exit37 import observe, report

PROGRAMS = ["/wrapper", "/reaper", "/entry"]
TRACE = """wrapper-10 [000] .... 1.000: sched_process_exec: filename=/wrapper pid=10 old_pid=10
reaper-10 [000] .... 1.010: sched_process_exec: filename=/reaper pid=10 old_pid=10
reaper-10 [000] .... 1.020: sched_process_fork: comm=reaper pid=10 child_comm=reaper child_pid=11
entry-11 [002] .... 1.030: sched_process_exec: filename=/entry pid=11 old_pid=11
entry-11 [002] .... 1.040: sched_process_fork: comm=entry pid=11 child_comm=entry child_pid=12
FEX-12 [003] .... 1.050: sched_process_exec: filename=/usr/bin/FEX pid=12 old_pid=12
FEX-12 [003] .... 1.060: sys_enter: NR 94 (25, 0, 0, 0, 0, 0)
FEX-12 [003] .... 1.070: sched_process_exit: comm=FEX pid=12 prio=120"""


@unittest.skipUnless(hasattr(socket, "SO_PASSCRED"), "Linux sender credentials")
class ExitProbe(unittest.TestCase):
    def test_actual_sender_and_wait_status(self) -> None:
        for code in (37, 0, -signal.SIGTERM):
            reader, writer = socket.socketpair()
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            pid = os.fork()
            if not pid:
                writer.sendall(b"marker")
                if code < 0:
                    signal.signal(-code, signal.SIG_DFL)
                    os.kill(os.getpid(), -code)
                os._exit(code)
            writer.close()
            with reader:
                self.assertEqual(observe(pid, reader, 5), (code, {pid: b"marker"}))

    def test_status_and_lineage(self) -> None:
        marker = b"INNER_START token\nPROBE_PASS token\n"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(report(TRACE, 10, PROGRAMS, {12: marker}, "token"))
            for trace, sender, data in (
                (TRACE, 12, b""),
                (TRACE, 11, marker),
                (TRACE, 12, marker.replace(b"token", b"wrong")),
                (TRACE.replace("(25,", "(0,"), 12, marker),
                (TRACE.replace("/entry", "/other"), 12, marker),
                (TRACE.rsplit("\n", 1)[0], 12, marker),
            ):
                self.assertFalse(report(trace, 10, PROGRAMS, {sender: data}, "token"))

    def test_distinct_diagnostic_and_signal(self) -> None:
        trace = TRACE.replace(
            "sys_enter: NR 94 (25, 0, 0, 0, 0, 0)",
            "signal_deliver: sig=11 errno=0 code=1",
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(
                report(
                    trace,
                    10,
                    PROGRAMS,
                    {
                        11: b"Fatal glibc error: sysmalloc",
                        10: b"Child process killed by signal 11",
                    },
                    "token",
                )
            )
        self.assertIn("allocator/assertion diagnostic 11", out.getvalue())
        self.assertIn("signal_deliver 1.060 12 FEX sig=11", out.getvalue())
        self.assertIn("child signal report 10 11", out.getvalue())
