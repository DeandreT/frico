# SPDX-License-Identifier: MIT
"""Generated manager rows and process files only."""

import ctypes as c
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

import observe_waiter as observer
from test_waiter import EARLY, EMPTY, LIVE, S, row
from waiter import Sample

GROUP = "/user.slice/steamvr.service"
ENTRY = replace(EARLY, live={})
WINDOW = replace(LIVE, begin=35 * S, end=36 * S)


class LauncherGapTests(unittest.TestCase):
    def observe(
        self,
        samples: list[Sample],
        members: list[str],
        *,
        arm: str = "natural",
        request: bool = False,
        restart: bool = False,
        deny_recheck: bool = False,
    ) -> list[dict[str, Any]]:
        # PID 99 denies only the initial link. All other members pass through
        # the real identity checks with generated procfs and pidfd responses.
        index = 0
        current = samples[0]
        roles = {pid: (name, ticks) for name, (pid, ticks) in LIVE.live.items()}
        processes = observer.Processes()

        def advance(delay: float) -> None:
            nonlocal index, current
            self.assertEqual(delay, 0.05)
            index += 1
            if index < len(samples):
                current = samples[index]

        def link(path: Path) -> Path:
            pid = int(path.parent.name)
            if pid == 99 or (deny_recheck and opened.called):
                raise PermissionError
            return observer.BIN / roles[pid][0]

        def data(path: Path) -> bytes:
            if path.name == "stat":
                ticks = roles[int(path.parent.name)][1]
                return b"1 (role) S " + b"0 " * 18 + str(ticks).encode()
            if path.name == "cmdline":
                return b"vrcmd\0--background\0--waitforquit\0"
            return b"INVOCATION_ID=" + current.generation.encode() + b"\0"

        def scalar(bus: object, key: str) -> object:
            return {
                "SubState": current.state if output.called else "dead",
                "NRestarts": int(restart and index > 0),
                "TimeoutStartUSec": 90 * S,
                "TimeoutStopUSec": 20 * S,
                "MainPID": current.pid,
                "ControlGroup": GROUP,
                "Result": current.result,
            }[key]

        def text(path: Path) -> str:
            if path.name == "cgroup.procs":
                return members[index]
            return "0::" + GROUP if path.name == "cgroup" else "boot"

        with (
            patch.object(Path, "read_text", autospec=True, side_effect=text),
            patch.object(Path, "readlink", autospec=True, side_effect=link),
            patch.object(Path, "read_bytes", autospec=True, side_effect=data),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000)),
            patch.object(Path, "exists", side_effect=lambda: request and output.called),
            patch.object(
                observer.os, "pidfd_open", side_effect=lambda pid: pid + 100
            ) as opened,
            patch.object(observer.os, "close") as close,
            patch.object(observer.select, "poll") as poll,
            patch.object(observer, "scalar", side_effect=scalar),
            patch.object(
                observer,
                "generation",
                side_effect=lambda *a, **kw: (
                    current.generation if output.called else ""
                ),
            ),
            patch.object(
                observer.guest,
                "get",
                side_effect=lambda bus, role, *a: getattr(current, role),
            ),
            patch.object(
                observer,
                "now",
                side_effect=lambda: (
                    1
                    if not output.called
                    else current.begin
                    if index < len(samples)
                    else 141 * S
                ),
            ),
            patch.object(observer.time, "sleep", side_effect=advance),
            patch("builtins.print") as output,
        ):
            poll.return_value.poll.return_value = []
            try:
                observer.observe(c.c_void_p(), arm, processes)
            finally:
                processes.close()
                self.assertCountEqual(
                    [call.args[0] for call in close.call_args_list],
                    [call.args[0] + 100 for call in opened.call_args_list],
                )
        return [json.loads(call.args[0]) for call in output.call_args_list]

    def test_fresh_pair_required(self) -> None:
        events = self.observe(
            [ENTRY, replace(EARLY, begin=11 * S), LIVE, WINDOW],
            ["99", "32 33", "32 33 44", "32 33 44"],
        )
        gap = events[1]
        self.assertEqual(gap["incomplete"], "launcher-exe-access")
        self.assertFalse(gap["eligible"])
        self.assertNotIn("sample", gap)
        self.assertNotIn("trial", gap)
        self.assertTrue(events[2]["trial"]["witnessed_pair"])
        self.assertEqual(events[3]["trial"]["admission"], LIVE.begin)
        self.assertTrue(events[4]["trial"]["window"])
        late = self.observe([ENTRY, LIVE], ["99", "32 33 44"])
        self.assertFalse(late[2]["trial"]["admission"])

    def test_cutoff_restart_and_failure(self) -> None:
        events = self.observe([ENTRY, ENTRY], ["99", "99"])
        self.assertEqual(
            [e.get("incomplete") for e in events[1:3]], ["launcher-exe-access"] * 2
        )
        self.assertIn("observer_deadline", events[-1])
        self.assertFalse(any("trial" in e or e["eligible"] for e in events))
        for restart in (True, False):
            next_entry = ENTRY if restart else replace(ENTRY, generation="cd" * 16)
            events = self.observe([ENTRY, next_entry], ["99", ""], restart=restart)
            self.assertIn("invocation_gap", events[-1])
        failure = replace(
            ENTRY,
            begin=12 * S,
            state="failed",
            result="exit-code",
            pre=row(31, S, 11 * S, 23),
        )
        last = self.observe([ENTRY, failure], ["99", ""])[-1]
        self.assertTrue(last["pre_failed"])
        self.assertEqual(last["pre_exit"]["status"], 23)
        self.assertEqual(last["stop_exit"], "unknown")
        self.assertFalse(last["trial"]["admission"])

    def test_terminal_denials(self) -> None:
        with self.assertRaises(PermissionError):
            self.observe([ENTRY], ["32"], deny_recheck=True)
        for members in ("99 32", "32 99"):
            with self.assertRaises(PermissionError):
                self.observe([ENTRY], [members])
        with self.assertRaises(PermissionError):
            self.observe([EARLY, ENTRY], ["32 33", "99"])
        with self.assertRaises(PermissionError):
            self.observe([ENTRY], ["99"], arm="requested")
        with self.assertRaises(PermissionError):
            self.observe([ENTRY], ["99"], request=True)
        for sample in (
            LIVE,
            replace(ENTRY, stop=row(55, 9 * S)),
            replace(ENTRY, pre=row(31, S, 9 * S)),
        ):
            with self.assertRaises(PermissionError):
                self.observe([sample], ["99"])

    def test_launcher_cannot_disappear_or_change(self) -> None:
        for pre in (EMPTY, row(32, S), row(31, 2 * S)):
            with self.assertRaises(ValueError):
                self.observe([ENTRY, replace(ENTRY, pre=pre)], ["99", ""])

    def test_full_entry_then_gap_and_cleanup(self) -> None:
        cleanup = replace(
            ENTRY,
            begin=14 * S,
            state="failed",
            result="signal",
            pre=row(31, S, 13 * S, 15)._replace(code=2),
        )
        events = self.observe(
            [ENTRY, replace(ENTRY, begin=11 * S), cleanup], ["", "99", ""]
        )
        self.assertEqual(events[2]["incomplete"], "launcher-exe-access")
        self.assertTrue(events[-1]["pre_failed"])
        self.assertFalse(events[-1]["stop_after_eligible_request"])
        self.assertEqual(events[-1]["manager_stop"], "unknown")
        with self.assertRaises(ValueError):
            self.observe([ENTRY, replace(ENTRY, begin=9 * S)], ["99", ""])

    def test_no_continuity_across_denial(self) -> None:
        with self.assertRaises(PermissionError):
            self.observe([EARLY, LIVE, WINDOW], ["32 33", "32 33 44", "99"])
        with self.assertRaises(PermissionError):
            self.observe([replace(ENTRY, pre=EMPTY), ENTRY, LIVE], ["99", "99", "99"])
