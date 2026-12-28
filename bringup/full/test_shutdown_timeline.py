# SPDX-License-Identifier: MIT
"""Generated tracefs input only. No tracefs, live PIDs or manager required."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import shutdown_timeline as timeline

ROLES = {
    101: "main",
    102: "main_thread",
    201: "helper",
    202: "helper_thread",
    301: "manager",
    401: "gamescope",
    402: "x0",
    403: "x1",
    501: "other",
}
STATS = "entries: 1\noverrun: 0\ncommit overrun: 0\ndropped events: 0\n"


def line(tid: int, us: int, payload: str) -> str:
    return f" worker name-{tid} (  101) [003] d..2. {100 + us // 1000000}.{us % 1000000:06}: {payload}"


def generate(target: int, sig: int = 15) -> str:
    return f"signal:signal_generate: sig={sig} errno=0 code=0 comm=private name pid={target} grp=1 res=0"


def deliver(sig: int = 15) -> str:
    return f"signal_deliver: sig={sig} errno=0 code=0 sa_handler=redacted sa_flags=0"


def exit_task(tid: int) -> str:
    return f"sched:sched_process_exit: comm=private name pid={tid} prio=120"


def fork(pid: int, flags: str = "11") -> str:
    return (
        f"task_newtask: pid={pid} comm=private name clone_flags={flags} oom_score_adj=0"
    )


def parse(*lines: str, dropped: int = 0) -> timeline.Report:
    return timeline.events(lines, ROLES, 301, 201, 100000000, 130000000, dropped)


def observer() -> timeline.Timeline:
    return timeline.Timeline(
        main=(101, 1),
        helper=(201, 2),
        manager=(301, 3),
        displays=((401, 4), (402, 5), (403, 6)),
        group="/fixture/steam.service",
    )


class Shutdown(unittest.TestCase):
    def test_parent_wait_and_worker_delivery(self) -> None:
        report = parse(
            line(301, 3, generate(101)).replace(" (  101)", ""),
            line(102, 7, deliver()),
            line(202, 8, deliver()),
            line(202, 9, exit_task(202)),
            line(201, 13, exit_task(201)),
            line(102, 15, "sys_wait4 -> 0xc9"),
            line(101, 18, exit_task(101)),
        )
        self.assertEqual(
            report,
            {
                "coverage": "selected",
                "main_gen15_manager": 3,
                "main_thread_delivery15": 7,
                "helper_thread_delivery15": 8,
                "helper_exit": 13,
                "parent_wait4": 15,
                "main_exit": 18,
            },
        )
        self.assertNotIn("private", json.dumps(report))

    def test_missing_wait_and_thread_exit(self) -> None:
        self.assertEqual(parse(line(202, 4, exit_task(202))), {"coverage": "selected"})
        self.assertNotIn("parent_wait4", parse(line(201, 6, exit_task(201))))
        self.assertNotIn("helper_exit", parse(line(102, 8, "sys_wait4 -> 0xc9")))
        self.assertNotIn("main_delivery15", parse(line(301, 5, generate(101))))
        self.assertEqual(
            parse(line(102, 8, "sys_wait4 -> 0xca")), {"coverage": "scope"}
        )
        self.assertEqual(
            parse(line(201, 8, "sys_wait4 -> 0xc9")), {"coverage": "scope"}
        )

    def test_timeout_is_not_inferred(self) -> None:
        report = parse(
            line(301, 30, generate(101)),
            line(101, 50, deliver()),
            line(201, 65000, exit_task(201)),
            line(301, 20000030, generate(101, 9)),
            line(102, 20000038, deliver(9)),
            line(101, 20000039, exit_task(101)),
        )
        self.assertEqual(report["main_gen9_manager"], 20000030)
        self.assertEqual(report["main_thread_delivery9"], 20000038)
        self.assertNotIn("timeout", report)
        self.assertNotIn("main_gen9_manager", parse(line(102, 12, deliver(9))))

    def test_late_tasks_and_equal_times(self) -> None:
        report = parse(
            line(102, 7, fork(601)),
            line(202, 8, fork(602, "10000")),
            line(501, 8, fork(603, "8000")),
            line(201, 8, fork(604)),
        )
        self.assertEqual(
            report,
            {
                "coverage": "selected",
                "main_child": 7,
                "new_thread": 8,
                "sibling": 8,
                "helper_child": 8,
            },
        )

    def test_ambiguous_and_lost(self) -> None:
        for reason, rows in [
            ("clock", [line(101, 8, deliver()), line(102, 7, deliver())]),
            ("boundary", [line(101, 0, deliver())]),
            ("reuse", [line(201, 4, exit_task(201)), line(800, 7, fork(201))]),
            ("identity", [line(102, 4, exit_task(102)), line(102, 6, deliver())]),
            ("format", [line(101, 4, deliver()), "CPU:0 [LOST 1 EVENTS]"]),
            ("scope", [line(999, 6, deliver())]),
        ]:
            with self.subTest(reason):
                self.assertEqual(parse(*rows), {"coverage": reason})
        for counter in ("overrun", "commit overrun", "dropped events"):
            count = timeline.losses(
                [STATS, STATS.replace(counter + ": 0", counter + ": 2")]
            )
            self.assertEqual(
                parse(line(101, 10, deliver()), dropped=count), {"coverage": "loss"}
            )
        with self.assertRaises(ValueError):
            timeline.losses(["overrun: 0"])

    def test_filters(self) -> None:
        filters = timeline.filters(ROLES, 201)
        self.assertIn("common_pid == 202", filters["signal/signal_deliver"])
        self.assertIn("pid == 201", filters["signal/signal_generate"])
        self.assertIn("pid == 402", filters["task/task_newtask"])
        self.assertIn("ret == 201", filters["syscalls/sys_exit_wait4"])
        self.assertNotIn("common_pid == 202", filters["syscalls/sys_exit_wait4"])

    def test_bounded_aggregate_and_sender(self) -> None:
        rows = []
        for target in (101, 201, 501):
            for sig in (9, 15):
                for actor in (301, 900):
                    rows.append(line(actor, 23000000, generate(target, sig)))
            rows.append(line(target, 23000000, fork(900)))
        for tid in (101, 102, 201, 202, 501):
            for sig in (9, 15):
                rows.append(line(tid, 23000000, deliver(sig)))
        rows.extend(
            [
                line(102, 23000000, "sys_wait4 -> 0xc9"),
                line(102, 23000000, fork(900, "10000")),
                line(102, 23000000, fork(900, "8000")),
                line(301, 23000000, generate(101).replace("res=0", "res=2")),
            ]
        )
        rows.extend(line(tid, 23000000, exit_task(tid)) for tid in ROLES)
        result = parse(*rows)
        self.assertEqual(result["main_gen9_other"], 23000000)
        self.assertEqual(result["nonzero_generation"], 23000000)
        self.assertEqual(result["x1_exit"], 23000000)
        self.assertLess(
            len(json.dumps(result)), 1450
        )  # reserve room for samples and envelope

    def test_pidfd_bounds_are_not_wait_status(self) -> None:
        t = observer()
        t.fds = {"main": 42}
        t.origin = 100
        with (
            patch.object(timeline.select, "poll") as poll,
            patch.object(timeline, "now", return_value=150),
            patch.object(
                timeline,
                "identity",
                side_effect=[(4, 0, "S"), (5, 0, "S"), (6, 0, "S")],
            ),
        ):
            poll.return_value.poll.return_value = [(42, timeline.select.POLLIN)]
            t.sample()
        self.assertEqual(t.data["main_gone_by"], 50)
        self.assertNotIn("main_exit", t.data)
        self.assertNotIn("parent_wait4", t.data)

    def test_display_after_failed_stop(self) -> None:
        t = observer()
        with (
            patch.object(timeline, "now", side_effect=[10, 15, 22, 27]),
            patch.object(
                timeline,
                "identity",
                side_effect=[
                    (4, 0, "S"),
                    (5, 0, "S"),
                    (6, 0, "S"),
                    (4, 0, "S"),
                    (999, 0, "S"),
                    FileNotFoundError(),
                ],
            ),
        ):
            t.request()
            t.command()
            self.assertNotIn("display_changed_by", t.data)
            t.sample()
            self.assertEqual(t.data["display_changed_by"], 12)
        with patch.object(timeline, "identity", side_effect=PermissionError):
            t.sample()
            self.assertIn("display_gap", t.data)

    def test_private_snapshot(self) -> None:
        # Only ordinary generated files are read. Never open the trace mount.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpu = root / "per_cpu/cpu0"
            cpu.mkdir(parents=True)
            (cpu / "stats").write_text(STATS)
            (root / "trace").write_text(
                "# entries-in-buffer/entries-written: 1/1   #P:1\n"
                + line(401, 12, exit_task(401))
                + "\n"
            )
            t = observer()
            t.path = root
            t.owned = True
            t.roles = ROLES
            t.origin = 100000000
            t.data = {"coverage": "armed"}
            with (
                patch.object(t, "sample"),
                patch.object(timeline, "now", return_value=100000020),
                patch.object(Path, "rmdir"),
            ):
                report = t.finish()
            self.assertEqual(
                report, {"coverage": "selected", "end": 20, "gamescope_exit": 12}
            )
            self.assertEqual((root / "tracing_on").read_text(), "0")
            self.assertFalse(t.owned)
            self.assertLess(len(json.dumps(report)), 1800)

    def test_unsupported(self) -> None:
        t = observer()
        with (
            patch.object(t, "_pin", side_effect=ValueError),
            patch.object(timeline, "identity", side_effect=PermissionError),
            patch.object(timeline, "now", return_value=100),
        ):
            t.arm()
            t.request()
            report = t.finish()
        self.assertEqual(report["coverage"], "setup")
        self.assertEqual(report["display_gap"], 0)
        self.assertNotIn("display_changed_by", report)

    def test_missing_event_and_failed_stop(self) -> None:
        t = observer()
        t.roles = ROLES
        t.fds = {"main": 41, "helper": 42}
        failure = RuntimeError("native stop failed")
        report: timeline.Report = {}
        with TemporaryDirectory() as tmp:
            t.path = Path(tmp) / "instance"
            # No events directory: the first event filter cannot be installed.
            with (
                patch.object(t, "_pin"),
                patch.object(Path, "read_text", return_value="[mono]"),
                patch.object(Path, "rmdir") as remove,
                patch.object(timeline.os, "close") as close,
                patch.object(timeline, "now", side_effect=[100, 120, 135]),
                patch.object(
                    timeline,
                    "identity",
                    side_effect=[
                        (4, 0, "S"),
                        (5, 0, "S"),
                        (6, 0, "S"),
                        (4, 0, "S"),
                        (999, 0, "S"),
                        (6, 0, "S"),
                    ],
                ),
                self.assertRaises(RuntimeError) as raised,
            ):
                t.arm()
                t.request()
                try:
                    t.command()
                    self.assertNotIn("display_changed_by", t.data)
                    raise failure
                finally:
                    report = t.finish()
            self.assertIs(raised.exception, failure)
            self.assertEqual(report["coverage"], "setup")
            self.assertEqual(report["unavailable"], "signal_generate")
            self.assertEqual(report["pidfds"], "unavailable")
            self.assertEqual(report["display_samples"], 2)
            self.assertEqual(report["display_changed_by"], 35)
            self.assertEqual(report["command"], 20)
            self.assertEqual([c.args for c in close.call_args_list], [(41,), (42,)])
            self.assertFalse(t.fds)
            self.assertFalse(t.owned)
            remove.assert_called_once_with()
            self.assertEqual((t.path / "tracing_on").read_text(), "0")
            self.assertNotIn("cleanup", report)

    def test_generated_instance(self) -> None:
        with TemporaryDirectory() as tmp:
            t = observer()
            t.path = Path(tmp) / "test"
            t.roles = ROLES
            # Build the synthetic files first, then emulate instance creation.
            for name in timeline.filters(ROLES, 201):
                (t.path / "events" / name).mkdir(parents=True)
            read = Path.read_text

            def clock(path: Path) -> str:
                return "[mono]" if path.name == "trace_clock" else read(path)

            with (
                patch.object(t, "_pin"),
                patch.object(Path, "mkdir"),
                patch.object(Path, "read_text", clock),
            ):
                t.arm()
            self.assertEqual(t.data["coverage"], "armed")
            for event, expr in timeline.filters(ROLES, 201).items():
                directory = t.path / "events" / event
                self.assertEqual((directory / "filter").read_text(), expr)
                self.assertEqual((directory / "enable").read_text(), "1")
            t.request()
            with patch.object(t, "sample"), patch.object(Path, "rmdir"):
                self.assertEqual(t.finish()["coverage"], "read")
            self.assertEqual((t.path / "tracing_on").read_text(), "0")
