# SPDX-License-Identifier: MIT
"""Generated local streams only. No emulator, disk or guest."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from itertools import count
import json
import socket
import unittest
from unittest.mock import patch

import installed_release as release
import installed_witness as witness

RESET: dict[str, object] = {
    "event": "SHUTDOWN",
    "data": {"guest": True, "reason": "guest-reset"},
}
MARKS = ["home", "bind", "detach", "reboot"]
STATS = {
    "rd_operations": 12,
    "wr_operations": 34,
    "failed_rd_operations": 1,
    "failed_wr_operations": 0,
}


def wire(*messages: object) -> bytes:
    return b"".join(json.dumps(m).encode() + b"\r\n" for m in messages)


class Progress(unittest.TestCase):
    def run_monitor(
        self, tail: bytes, *, verify: bool = True
    ) -> tuple[bool, list[dict[str, object]], str]:
        left, right = socket.socketpair()
        right.settimeout(3)
        events: list[dict[str, object]] = []
        console = witness.Console(lambda: 42.125, ingress=True)
        rows: list[bytes] = []
        console.read(BytesIO(b"ok\nPRIVATE"), rows.append, release.FAILURES, self.fail)
        self.assertEqual(rows, [b"ok\n"])
        ticks = count(43)
        console.elapsed = lambda: float(next(ticks))
        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            left,
            right,
            left.makefile("rwb") as stream,
            right.makefile("rb") as sent,
            patch("os.sched_getaffinity", return_value={4, 5}),
            patch.object(release, "_DELAYS", (0, 0, 6000)),
            redirect_stdout(StringIO()) as output,
        ):
            result = pool.submit(
                release.monitor,
                stream,
                {4, 5},
                events,
                lambda: verify,
                progress=(console, left),
            )
            try:
                right.sendall(wire({"QMP": {}}))
                setup = [
                    ("qmp_capabilities", {}),
                    ("query-status", {"running": False, "status": "prelaunch"}),
                    ("cont", {}),
                    ("query-status", {"running": True}),
                    (
                        "query-cpus-fast",
                        [{"cpu-index": i, "thread-id": 9} for i in range(4)],
                    ),
                    ("query-memory-size-summary", {"base-memory": 7680 << 20}),
                ]
                for name, value in setup if verify else setup[:2]:
                    self.assertEqual(json.loads(sent.readline())["execute"], name)
                    reply = wire({"id": name, "return": value})
                    if name == "query-memory-size-summary":
                        # This event can already be buffered by the profile reader.
                        reply += wire({"event": "RESUME"})
                    right.sendall(reply)
                if verify:
                    for i in range(2):
                        for name in (
                            "query-status",
                            "query-replay",
                            "query-blockstats",
                        ):
                            self.assertEqual(
                                json.loads(sent.readline()),
                                {"execute": name, "id": f"sample-{i}-{name}"},
                            )
                    # Withhold even the first response until both rounds arrived.
                    right.sendall(tail[:7])
                    right.sendall(tail[7:])
            finally:
                right.shutdown(socket.SHUT_WR)
            ok = result.result(timeout=3)
            left.shutdown(socket.SHUT_WR)
            self.assertEqual(sent.read(), b"")
            self.assertEqual(output.getvalue(), "")
            console.report()
            self.assertNotIn("PRIVATE", output.getvalue())
            self.assertEqual(output.getvalue().splitlines()[2:], list(console.progress))
            return ok, events, "\n".join(console.progress)

    def test_delayed_interleaved(self) -> None:
        ok, events, text = self.run_monitor(
            wire(
                {
                    "id": "sample-0-query-replay",
                    "return": {"mode": "none", "icount": 88},
                },
                {"event": "STOP"},
                {
                    "id": "sample-0-query-status",
                    "return": {"running": False, "status": "paused"},
                },
                {
                    "id": "sample-0-query-blockstats",
                    "return": [
                        {"device": "PRIVATE", "stats": STATS},
                        {"device": "state", "stats": STATS, "parent": {"stats": STATS}},
                    ],
                },
                {
                    "id": "sample-1-query-status",
                    "return": {"running": True, "status": "running"},
                },
                RESET,
                {
                    "id": "sample-1-query-replay",
                    "return": {"mode": "none", "icount": 91},
                },
                {
                    "id": "sample-1-query-blockstats",
                    "return": [
                        {"device": "state", "stats": {**STATS, "rd_operations": 18}}
                    ],
                },
            )
        )
        self.assertTrue(ok)
        self.assertEqual(events, [{"event": "RESUME"}, {"event": "STOP"}, RESET])
        self.assertEqual(
            witness.handback_errors(MARKS, events, 0), ["unexpected-event"]
        )
        self.assertEqual(
            text.splitlines(),
            [
                (
                    "progress 43.000000 bytes/lines (10, 1) query-status=paused@46.000000 "
                    "query-replay=88@45.000000 query-blockstats=12/34/1/0@47.000000"
                ),
                (
                    "progress 44.000000 bytes/lines (10, 1) query-status=running@48.000000 "
                    "query-replay=91@49.000000 query-blockstats=18/34/1/0@50.000000"
                ),
            ],
        )

    def test_unknowns_and_reserve(self) -> None:
        self.assertEqual(
            release._aggregate("query-replay", {"mode": "play", "icount": 12}),
            "unknown",
        )
        state = {"device": "state", "stats": STATS}
        ok, events, text = self.run_monitor(
            wire(
                {"id": "sample-0-query-status", "return": {"status": "PRIVATE"}},
                {"id": "sample-0-query-replay", "error": {"desc": "PRIVATE"}},
                {"id": "sample-0-query-blockstats", "return": [state, state]},
                {
                    "id": "sample-1-query-replay",
                    "return": {"mode": "none", "icount": True},
                },
                {
                    "id": "sample-1-query-status",
                    "return": {"running": True, "status": "running"},
                },
                {"id": "sample-1-query-status", "return": {}},
            )
        )
        self.assertTrue(ok)
        self.assertEqual(text.count("=unknown"), 6)
        self.assertEqual(witness.handback_errors(MARKS, events, 0), ["shutdown-reason"])

    def test_host_termination(self) -> None:
        ok, events, _ = self.run_monitor(
            wire(
                {"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-signal"}}
            )
        )
        self.assertTrue(ok)
        self.assertEqual(
            witness.handback_errors([*MARKS, "reserve"], events, 0),
            ["reserve", "shutdown-reason"],
        )
        self.assertEqual(
            witness.handback_errors([*MARKS, "reserve"], [RESET], 0), ["reserve"]
        )

    def test_eof_and_bad_stream(self) -> None:
        ok, events, text = self.run_monitor(b"", verify=False)
        self.assertEqual((ok, events, text), (False, [], ""))
        ok, events, text = self.run_monitor(wire(RESET))
        self.assertTrue(ok)
        self.assertEqual(text.count("=unknown"), 6)
        self.assertEqual(witness.handback_errors(MARKS, events, 0), [])
        ok, events, _ = self.run_monitor(b"PRIVATE malformed\n" + wire(RESET, RESET))
        self.assertFalse(ok)
        self.assertEqual(witness.handback_errors(MARKS, events, 0), ["shutdown-reason"])

    def test_fragmented_serial(self) -> None:
        console = witness.Console(lambda: 4.0, ingress=True)
        seen: list[tuple[int, int] | None] = []

        class Parts(BytesIO):
            def read1(self, size: int | None = -1, /) -> bytes:
                seen.append(console.ingress)
                return self.read(3)

        data = b"ok\n" + b"x" * 4094 + b"Kernel panic\nPRIVATE"
        rows: list[bytes] = []
        marks: list[str] = []
        console.read(Parts(data), rows.append, release.FAILURES, marks.append)
        self.assertIn((6, 1), seen)
        self.assertEqual(console.ingress, (len(data), 1))
        self.assertEqual((rows, marks, console.end), ([b"ok\n"], ["panic"], "partial"))
        with redirect_stdout(StringIO()) as output:
            console.report()
        self.assertNotIn("PRIVATE", output.getvalue())

    def test_read_failure_after_partial(self) -> None:
        class Interrupted(BytesIO):
            def read1(self, size: int | None = -1, /) -> bytes:
                if self.tell():
                    raise OSError("PRIVATE")
                return self.read()

        console = witness.Console(lambda: 5.0, ingress=True)
        marks: list[str] = []
        console.read(
            Interrupted(b"Kernel panic"), self.fail, release.FAILURES, marks.append
        )
        self.assertEqual(
            (console.ingress, console.end, marks), ((12, 0), "read-error", ["panic"])
        )
