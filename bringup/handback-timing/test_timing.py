# SPDX-License-Identifier: MIT
"""Linux host-only reconstruction of the #1178 supervision structure."""

import io
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from timing import Timeline, serial


def observe(case: str) -> Timeline:
    trace = Timeline()
    release = threading.Event()
    if case != "capacity":
        release.set()
    channel, peer = socket.socketpair()
    command = [
        sys.executable,
        "-IBu",
        str(Path(__file__).with_name("child.py")),
        str(peer.fileno()),
        case,
    ]
    with (
        channel,
        peer,
        subprocess.Popen(
            command,
            pass_fds=(peer.fileno(),),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as child,
    ):
        peer.close()
        channel.settimeout(10)
        assert isinstance(child.stdout, io.BufferedReader) and child.stdin
        # No reads through Popen's outer buffer. Instrument below iteration.
        pipe = child.stdout.raw
        assert isinstance(pipe, io.FileIO)

        def read() -> None:
            release.wait()
            serial(pipe, trace)

        def reap() -> None:
            trace.mark("exit", child.wait())
            timer.cancel()
            trace.mark("cancel-return")

        def checkpoint(kind: str, count: int) -> None:
            def reached() -> bool:
                return sum(row.kind == kind for row in trace.rows) >= count

            with trace.changed:
                if not trace.changed.wait_for(reached, timeout=10):
                    raise TimeoutError(kind)
                if kind == "raw" and any(r.kind == "line" for r in trace.rows):
                    raise AssertionError("premature delivery")
            trace.mark("checkpoint")

        timer = threading.Timer(
            0 if case == "wake" else 60,
            trace.reserve,
            args=(child.stdin, b"REBOOT1068\n"),
        )
        reader = threading.Thread(target=read)
        waiter = threading.Thread(target=reap)
        try:
            reader.start()
            if case != "wake":
                timer.start()
            waiter.start()
            with channel.makefile("rb") as events:
                for message in events:
                    data = json.loads(message)
                    name = data["event"]
                    if name not in {
                        "RESUME",
                        "STOP",
                        "PARTIAL",
                        "SILENT",
                        "FULL",
                        "DRAINED",
                        "WAITING",
                        "AWAKE",
                        "SHUTDOWN",
                    }:
                        raise ValueError("unexpected event")
                    trace.mark(name, int(data["value"]))
                    if name == "PARTIAL":
                        checkpoint("raw", 1)
                    elif name == "SILENT":
                        checkpoint("line", 3)
                    elif name == "FULL":
                        release.set()
                    elif name == "WAITING":
                        timer.start()
                    channel.sendall(b"+")
            trace.mark("events-done")
        except BaseException:
            timer.cancel()
            release.set()
            child.kill()
            child.wait()
            raise
        finally:
            release.set()
            for worker, label in (
                (waiter, "waiter"),
                (reader, "reader"),
                (timer, "timer"),
            ):
                if worker.ident is not None:
                    trace.join(worker, label)
    return trace


class Timing(unittest.TestCase):
    def test_partial_startup(self) -> None:
        for case, position, joined in (
            ("split", 1, []),
            ("capacity", 2, ["reader-joined"]),
            ("capacity", 3, ["reader-joined", "timer-joined"]),
            ("wake", 3, ["waiter-joined", "reader-joined"]),
        ):
            with self.subTest(case=case, position=position):
                self.check_start_failure(case, position, joined)

    def check_start_failure(self, case: str, position: int, joined: list[str]) -> None:
        start = threading.Thread.start
        trace = Timeline()
        workers: list[threading.Thread] = []
        children: list[subprocess.Popen[bytes]] = []

        def fail_start(worker: threading.Thread) -> None:
            workers.append(worker)
            if len(workers) == position:
                raise RuntimeError("injected start failure")
            start(worker)

        def capture(child: subprocess.Popen[bytes]) -> subprocess.Popen[bytes]:
            children.append(child)
            return child

        with (
            patch.object(threading.Thread, "start", fail_start),
            patch.object(subprocess.Popen, "__enter__", capture),
            patch(__name__ + ".Timeline", return_value=trace),
            self.assertRaisesRegex(RuntimeError, "^injected start failure$"),
        ):
            observe(case)
        self.assertEqual([c.returncode for c in children], [-signal.SIGKILL])
        self.assertFalse(any(w.is_alive() for w in workers))
        self.assertFalse(trace.reserve_failed())
        self.assertEqual(
            [r.kind for r in trace.rows if r.kind.endswith("-joined")], joined
        )

    def run_case(self, case: str) -> None:
        trace = observe(case)
        self.rows = sorted(trace.rows, key=lambda row: row.ns)
        self.assertEqual(self.values("exit"), [0])
        self.assertEqual(self.values("RESUME"), [0])
        self.assertEqual(self.values("SHUTDOWN"), [] if case == "early" else [1])
        self.assertEqual(trace.reserve_failed(), case == "wake")
        self.assertFalse(self.values("write-error") or self.values("fragment"))
        self.assertEqual(sum(self.values("raw")), sum(self.values("line")))
        self.ordered("eof", "reader-done", "reader-joined")
        self.ordered("exit", "cancel-return", "waiter-joined")
        self.ordered("RESUME", "events-done")
        self.assertEqual(self.values("timer-joined"), [0])
        print(
            case,
            "ns",
            *(
                f"{r.kind}:{r.ns}"
                for r in self.rows
                if case != "capacity" or r.kind not in {"line", "raw"}
            ),
            "bytes",
            sum(self.values("raw")),
        )
        if case != "wake":
            self.assertFalse(self.values("write-return") or self.values("flush-return"))

    def values(self, kind: str) -> list[int]:
        return [row.value for row in self.rows if row.kind == kind]

    def ordered(self, *kinds: str) -> None:
        positions = []
        for kind in kinds:
            matches = [i for i, row in enumerate(self.rows) if row.kind == kind]
            self.assertEqual(len(matches), 1, kind)
            positions.extend(matches)
        self.assertEqual(positions, sorted(positions))

    def test_split(self) -> None:
        self.run_case("split")
        self.assertEqual(self.values("raw"), [4, 4])
        self.assertEqual(self.values("line"), [8])
        self.ordered("PARTIAL", "checkpoint", "STOP", "line", "eof")

    def test_buffered_silence(self) -> None:
        self.run_case("burst")
        self.assertEqual(self.values("raw"), [9])
        self.assertEqual(self.values("line"), [2, 3, 4])
        self.ordered("raw", "checkpoint", "SHUTDOWN", "eof")

    def test_backpressure(self) -> None:
        self.run_case("capacity")
        self.ordered("FULL", "DRAINED", "SHUTDOWN")
        (filled,) = self.values("FULL")
        self.assertGreater(filled, 0)
        self.assertEqual(self.values("DRAINED"), [filled + 4096])
        self.assertEqual(self.values("line"), [4096] * (filled // 4096 + 1))
        self.assertLess(
            next(r.ns for r in self.rows if r.kind == "FULL"),
            next(r.ns for r in self.rows if r.kind == "raw"),
        )

    def test_input_wake_still_fails(self) -> None:
        self.run_case("wake")
        self.ordered("RESUME", "WAITING", "timer-entry", "write-return", "flush-return")
        self.assertEqual(self.values("write-return"), [11])
        self.ordered("timer-entry", "AWAKE", "raw", "line", "eof")
        self.ordered("AWAKE", "SHUTDOWN", "exit")

    def test_early_exit_cancels(self) -> None:
        self.run_case("early")
        self.assertFalse(self.values("raw"))
        self.ordered("RESUME", "exit", "cancel-return", "timer-joined")
