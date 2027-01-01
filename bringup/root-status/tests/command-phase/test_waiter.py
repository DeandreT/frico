# SPDX-License-Identifier: MIT
"""Generated Frame records only; no manager, runtime or device access."""

from contextlib import nullcontext
import ctypes as c
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observe_waiter as observer
from test_selector import PATH, STATUS, parse
from waiter import Row, Sample, Trial

S = 1_000_000
EPOCH = 1_750_000_000 * S
EMPTY = Row(*([0] * 7))


def row(pid: int, start: int, end: int = 0, status: int = 0) -> Row:
    return Row(
        EPOCH + start,
        start,
        EPOCH + end if end else 0,
        end,
        pid,
        int(bool(end)),
        status,
    )


PRE = row(31, S, 18 * S)
MAIN = row(44, 18 * S + 1000)
PAIR = {"vrserver": (32, 210), "vrcompositor": (33, 530)}
ALL = {**PAIR, "vrcmd": (44, 1801)}
LIVE = Sample(
    "ab" * 16, 19 * S, 19 * S + 20000, PRE, MAIN, EMPTY, "running", "success", 44, ALL
)
EARLY = replace(
    LIVE,
    begin=10 * S,
    end=10 * S + 1000,
    pre=row(31, S),
    main=EMPTY,
    state="start-pre",
    pid=0,
    live=PAIR,
)


def admitted() -> Trial:
    trial = Trial()
    trial.add(EARLY)
    trial.add(LIVE)
    return trial


class WaiterTests(unittest.TestCase):
    def test_terminal_output_revokes_current_sample(self) -> None:
        with patch("builtins.print") as output:
            observer.emit(eligible=True)
            observer.emit(unknown="OSError")
            observer.emit(observer_deadline=40 * S)
        self.assertEqual(
            [json.loads(call.args[0])["eligible"] for call in output.call_args_list],
            [True, False, False],
        )

    def test_unset_id_is_idle_only(self) -> None:
        bus = c.c_void_p()
        reader = observer.guest
        with (
            patch.object(reader, "property_reply", return_value=nullcontext(bus)),
            patch.object(reader, "enter", return_value=1),
            patch.object(reader, "leave"),
            patch.object(reader, "lib") as lib,
            patch.object(reader, "basic", side_effect=ValueError) as basic,
        ):
            lib.sd_bus_message_at_end.return_value = 1
            self.assertEqual(observer.generation(bus, idle=True), "")
            basic.assert_not_called()
            with self.assertRaises(ValueError):
                observer.generation(bus)
            with self.assertRaises(ValueError):
                reader.get(bus, "generation", observer.UNIT, observer.selector.decode)
            lib.sd_bus_message_at_end.return_value = -5
            with self.assertRaises(OSError):
                observer.generation(bus, idle=True)
        for raw in ([], [0] * 16, [1] * 15, [1] * 17):
            with (
                patch.object(reader, "get", return_value=raw),
                self.assertRaises(ValueError),
            ):
                observer.generation(bus)

    def test_missed_first_launch(self) -> None:
        # The first ID we see is already the retry. No command or process
        # from it may be attributed to the armed launch.
        with (
            patch.object(
                observer,
                "generation",
                side_effect=["", "", LIVE.generation, LIVE.generation],
            ),
            patch.object(observer, "scalar", side_effect=[0, "dead", 0, 1]),
            patch.object(observer.guest, "get") as get,
            patch.object(observer, "now", side_effect=[1, S, 2 * S, 3 * S]),
            patch.object(Path, "exists", return_value=False),
            patch.object(Path, "read_text", return_value="generated"),
            patch("builtins.print") as output,
        ):
            observer.observe(c.c_void_p(), "requested", observer.Processes())
            get.assert_not_called()
            gap = json.loads(output.call_args.args[0])
            self.assertEqual(gap["first_invocation"], "unknown")
            self.assertFalse(gap["eligible"])
            self.assertNotIn("trial", gap)

    def test_baseline_must_be_stable(self) -> None:
        for counters, ids in (
            ([1], [""]),
            ([0, "dead", 1], [""]),
            ([0, "dead", 0], ["", LIVE.generation]),
        ):
            with (
                patch.object(observer, "generation", side_effect=ids),
                patch.object(observer, "scalar", side_effect=counters),
                patch.object(Path, "exists", return_value=False),
                patch.object(observer, "emit") as emit,
                self.assertRaises(observer.ChangedInvocation),
            ):
                observer.observe(c.c_void_p(), "natural", observer.Processes())
            emit.assert_not_called()

    def test_proc_join_and_loss(self) -> None:
        processes = observer.Processes()
        group = "/user.slice/steamvr.service"
        files = {
            "stat": b"44 (vrcmd) S " + b"0 " * 18 + b"1801 0",
            "environ": b"INVOCATION_ID=" + LIVE.generation.encode() + b"\0",
            "cmdline": b"vrcmd\0--background\0--waitforquit\0",
        }
        with (
            patch.object(
                Path,
                "read_text",
                autospec=True,
                side_effect=lambda p: (
                    "44" if p.name == "cgroup.procs" else "0::" + group
                ),
            ),
            patch.object(
                Path, "read_bytes", autospec=True, side_effect=lambda p: files[p.name]
            ),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000)),
            patch.object(Path, "readlink", return_value=observer.BIN / "vrcmd"),
            patch.object(observer.os, "pidfd_open", return_value=101),
            patch.object(observer.os, "close"),
            patch.object(observer.select, "poll") as poll,
        ):
            poll.return_value.poll.return_value = []
            self.assertEqual(
                processes.scan(group, LIVE.generation), ({"vrcmd": (44, 1801)}, set())
            )
            with self.assertRaises(ValueError):
                processes.scan(group, "01" * 16)
            files["cmdline"] = b"vrcmd\0"
            with self.assertRaises(ValueError):
                processes.scan(group, LIVE.generation)
            poll.return_value.poll.return_value = [(101, 1)]
            self.assertEqual(processes.scan("", LIVE.generation), ({}, {"vrcmd"}))
            processes.close()

    def test_natural_loop(self) -> None:
        with (
            patch.object(observer, "scalar", side_effect=[0, "dead", 0, 0, 0]),
            patch.object(
                observer, "generation", side_effect=["", "", "", "", LIVE.generation]
            ),
            patch.object(observer, "now", side_effect=[1, 2, 3, S, 18 * S, 35 * S]),
            patch.object(
                observer,
                "capture",
                side_effect=[EARLY, LIVE, replace(LIVE, begin=35 * S, end=36 * S)],
            ),
            patch.object(observer, "emit") as emit,
            patch.object(observer.time, "sleep"),
            patch.object(Path, "exists", return_value=False),
            patch.object(Path, "read_text", return_value="generated"),
        ):
            observer.observe(c.c_void_p(), "natural", observer.Processes())
            self.assertTrue(emit.call_args.kwargs["trial"]["window"])
            self.assertEqual(emit.call_args.kwargs["main_exit"], "unknown")

    def test_incomplete_setup_scan(self) -> None:
        # A process access denial during an earlier setup command must not
        # score the sample, lose the invocation or renew the deadline.
        bus = c.c_void_p()
        for changed in (False, True):
            ids = ["", "", LIVE.generation, LIVE.generation, LIVE.generation]
            ids.append("cd" * 16 if changed else LIVE.generation)
            if not changed:
                ids.append(LIVE.generation)
            with (
                patch.object(observer, "generation", side_effect=ids),
                patch.object(
                    observer,
                    "scalar",
                    side_effect=lambda _, key: {
                        "NRestarts": 0,
                        "TimeoutStartUSec": 90 * S,
                        "TimeoutStopUSec": 20 * S,
                        "SubState": "start-pre" if emit.called else "dead",
                        "MainPID": 0,
                        "ControlGroup": "/user.slice/steamvr.service",
                        "Result": "success",
                    }[key],
                ),
                patch.object(observer.guest, "get", return_value=list(EMPTY)),
                patch.object(
                    observer.Processes,
                    "scan",
                    side_effect=[PermissionError(), ({}, set())],
                ) as scan,
                patch.object(observer, "emit") as emit,
                patch.object(observer.time, "sleep"),
                patch.object(
                    observer, "now", side_effect=[1, 2, 3, 4, 5, 6, 7, 141 * S, 141 * S]
                ),
                patch.object(Path, "exists", return_value=False),
                patch.object(Path, "read_text", return_value="generated"),
            ):
                observer.observe(bus, "natural", observer.Processes())
                events = [call.kwargs for call in emit.call_args_list]
                self.assertIn("incomplete", events[1])
                self.assertNotIn("trial", events[1])
                self.assertEqual(scan.call_count, 1 if changed else 2)
                if changed:
                    self.assertIn("invocation_gap", events[-1])
                else:
                    self.assertFalse(events[2]["trial"]["admission"])
                    self.assertIn("observer_deadline", events[-1])

    def test_denial_after_launcher_is_terminal(self) -> None:
        with (
            patch.object(observer, "generation", return_value=LIVE.generation),
            patch.object(
                observer,
                "scalar",
                side_effect=[0, 90 * S, 20 * S, "start-pre", 0, "/group"],
            ),
            patch.object(observer.guest, "get", side_effect=[EARLY.pre, EMPTY, EMPTY]),
            patch.object(observer.Processes, "scan", side_effect=PermissionError),
            self.assertRaises(PermissionError) as caught,
        ):
            observer.capture(c.c_void_p(), observer.Processes())
        self.assertNotIsInstance(caught.exception, observer.IncompleteSetup)

    def test_manager_capture(self) -> None:
        records = {
            "generation": [171] * 16,
            "pre": list(PRE),
            "main": list(MAIN),
            "stop": list(EMPTY),
        }
        props = {
            "NRestarts": 0,
            "TimeoutStartUSec": 90 * S,
            "TimeoutStopUSec": 20 * S,
            "MainPID": 44,
            "SubState": "running",
            "ControlGroup": "/user.slice/steamvr.service",
            "Result": "success",
        }
        with (
            patch.object(
                observer.guest,
                "get",
                side_effect=lambda bus, role, path, decoder, **kwargs: records[role],
            ) as get,
            patch.object(observer, "scalar", side_effect=lambda bus, key: props[key]),
            patch.object(
                observer,
                "now",
                side_effect=[LIVE.begin, LIVE.end, LIVE.begin, LIVE.begin, LIVE.begin],
            ),
            patch.object(observer.Processes, "scan", return_value=(ALL, set())),
        ):
            self.assertEqual(observer.capture(c.c_void_p(), observer.Processes()), LIVE)
            self.assertEqual(
                [call.args[1] for call in get.call_args_list],
                ["generation", "pre", "main", "stop", "generation"],
            )
            props["TimeoutStopUSec"] = 40 * S
            with self.assertRaises(ValueError):
                observer.capture(c.c_void_p(), observer.Processes())
            props["TimeoutStopUSec"] = 20 * S
            with (
                patch.object(
                    observer,
                    "check_restarts",
                    side_effect=[None, observer.ChangedInvocation],
                ),
                self.assertRaises(observer.ChangedInvocation),
            ):
                observer.capture(c.c_void_p(), observer.Processes())
            get.side_effect = [
                records["generation"],
                list(PRE),
                list(MAIN),
                list(EMPTY),
                [1] * 16,
            ]
            with self.assertRaises(ValueError):
                observer.capture(c.c_void_p(), observer.Processes())

    def test_selector_main(self) -> None:
        args = (PATH, b"bin/linuxarm64/vrcmd", b"--background", b"--waitforquit")
        self.assertEqual(parse("main", [(PATH, args, 0)]), STATUS)
        for bad in (args[:-1], (*args, b"-extra"), (*args[:2], *args[:1:-1])):
            with self.assertRaises(ValueError):
                parse("main", [(PATH, bad, 0)])

    def test_window(self) -> None:
        late = Trial()
        late.add(LIVE)
        self.assertFalse(late.admission)
        t = admitted()
        self.assertEqual(t.admission, LIVE.end)
        t.add(replace(LIVE, begin=LIVE.end + 15 * S - 1, end=35 * S))
        self.assertFalse(t.window)
        t.add(replace(LIVE, begin=36 * S, end=36 * S + 1))
        self.assertTrue(t.window)

    def test_autonomous_then_manager(self) -> None:
        t = admitted()
        t.add(
            replace(
                LIVE,
                begin=24 * S,
                end=25 * S,
                live={"vrcmd": ALL["vrcmd"], "vrserver": PAIR["vrserver"]},
                dead={"vrcompositor"},
            )
        )
        self.assertEqual(t.loss, {"vrcompositor": 25 * S})
        t.add(
            replace(
                LIVE,
                begin=32 * S,
                end=33 * S,
                state="failed",
                result="exit-code",
                main=row(44, MAIN.start, 30 * S),
                pid=0,
                live={},
                dead=set(ALL),
                stop=row(55, 31 * S, 32 * S, 255),
            )
        )
        self.assertTrue(t.autonomous)
        self.assertEqual(t.outcome()["compositor_exit"], "unknown")
        self.assertEqual(t.outcome()["server_exit"], "unknown")
        self.assertEqual(t.stop.status, 255)
        self.assertEqual(t.main.status, 0)
        self.assertFalse(t.window)

    def test_requested(self) -> None:
        expired = admitted()
        expired.add(replace(LIVE, begin=35 * S, end=36 * S), 35 * S - 1)
        self.assertEqual(expired.request_state, "late-or-unknown")
        for when, expected in (
            (18 * S, "before-admission"),
            (20 * S, "withdrawn"),
            (22 * S, "late-or-unknown"),
        ):
            t = admitted()
            t.add(
                replace(LIVE, begin=21 * S, end=21 * S + 1),
                when if when <= 21 * S else 0,
            )
            t.add(
                replace(
                    LIVE, begin=23 * S, end=24 * S, state="stop", stop=row(55, 22 * S)
                ),
                when,
            )
            self.assertEqual(t.request_state, expected)
            self.assertEqual(
                t.outcome()["stop_after_eligible_request"], expected == "withdrawn"
            )
            self.assertEqual(t.outcome()["stop_exit"], "unknown")
            self.assertFalse(t.autonomous)
            self.assertEqual(t.stop.pid, 55)
            self.assertFalse(t.stop.end)

    def test_withdraw_live_eligibility(self) -> None:
        for changed in (
            replace(
                LIVE,
                dead={"vrcompositor"},
                live={k: v for k, v in ALL.items() if k != "vrcompositor"},
            ),
            replace(LIVE, live={**ALL, "vrserver": (51, 2200)}),
            replace(LIVE, state="transition"),
            replace(LIVE, pre=EMPTY),
            replace(LIVE, state="stop", stop=row(55, 22 * S)),
            replace(LIVE, live={}),
            replace(LIVE, generation="cd" * 16),
            replace(LIVE, result="unknown"),
        ):
            t = admitted()
            t.add(replace(LIVE, begin=21 * S, end=21 * S + 1), 20 * S)
            self.assertEqual(t.request_state, "eligible")
            t.add(replace(changed, begin=23 * S, end=24 * S), 20 * S)
            self.assertEqual(t.request_state, "withdrawn")
            self.assertEqual(t.eligible_at, 21 * S + 1)

    def test_failure_and_eviction(self) -> None:
        t = Trial()
        t.add(
            replace(
                EARLY,
                pre=row(31, S, 9 * S, 255),
                state="failed",
                result="exit-code",
                live={},
            )
        )
        self.assertEqual(t.pre.status, 255)
        self.assertTrue(t.outcome()["pre_failed"])
        self.assertFalse(t.admission)
        self.assertEqual(t.stop, EMPTY)
        for change in (replace(LIVE, pre=EMPTY), replace(LIVE, generation="cd" * 16)):
            t = admitted()
            t.add(replace(change, begin=21 * S, end=22 * S))
            self.assertIn(t.reason, ("evicted", "restart"))
            self.assertEqual(t.pre, PRE)

    def test_bad_identity_or_clock(self) -> None:
        for sample in (
            replace(LIVE, pid=45),
            replace(LIVE, live={**ALL, "vrserver": (32, 300)}),
            replace(LIVE, live=PAIR),
            replace(LIVE, end=17 * S),
            replace(LIVE, pre=PRE._replace(end=20 * S)),
            replace(LIVE, main=row(44, 17 * S)),
            replace(LIVE, state="stop"),
            replace(LIVE, dead={"vrcompositor"}, live={}),
        ):
            t = Trial()
            t.add(EARLY)
            t.add(sample)
            self.assertFalse(t.admission)

    def test_timeout_and_loss_before_request(self) -> None:
        t = admitted()
        t.add(
            replace(LIVE, begin=21 * S, end=22 * S, live=PAIR, dead={"vrcmd"}), 20 * S
        )
        self.assertNotEqual(t.request_state, "eligible")
        t.add(
            replace(
                LIVE,
                begin=43 * S,
                end=44 * S,
                state="failed",
                result="timeout",
                pid=0,
                live={},
                dead=set(ALL),
                stop=row(55, 22 * S, 43 * S, 15)._replace(code=2),
            ),
            20 * S,
        )
        self.assertEqual(t.result, "timeout")
        self.assertFalse(t.autonomous)
