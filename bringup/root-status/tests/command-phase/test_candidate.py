# SPDX-License-Identifier: MIT
"""Generated procfs snapshots; no service or session access."""

from dataclasses import replace
import json
from pathlib import Path
import select
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observe_waiter as observer
from test_role_conflict import GENERATION, GROUP
from test_waiter import EARLY, LIVE, S, admitted, row
from waiter import Trial

ENTRY = b"INVOCATION_ID=" + GENERATION.encode() + b"\0"
OTHER = b"INVOCATION_ID=other\0"
ARGV = b"vrcmd\0--background\0--waitforquit\0"


class CandidateTests(unittest.TestCase):
    def test_final_disappearance(self) -> None:
        for pin in ("same", "different", "untracked"):
            for candidate in ("alive", "dead"):
                for original in ("alive", "unknown", "dead"):
                    ps = observer.Processes()
                    if pin != "untracked":
                        ps.handles["vrserver"] = (
                            (32, 210 if pin == "same" else 209),
                            71,
                        )
                    prior = ps.handles.copy()
                    target = observer.BIN / "vrserver"
                    with (
                        patch.object(
                            Path, "read_text", side_effect=["32", "0::" + GROUP]
                        ),
                        patch.object(
                            Path,
                            "readlink",
                            side_effect=[target, target, FileNotFoundError],
                        ),
                        patch.object(
                            Path, "stat", return_value=SimpleNamespace(st_uid=1000)
                        ),
                        patch.object(Path, "read_bytes", return_value=ENTRY),
                        patch.object(observer, "birth", return_value=210),
                        patch.object(observer.os, "pidfd_open", return_value=132),
                        patch.object(observer.os, "close") as close,
                        patch.object(
                            observer,
                            "original_state",
                            side_effect={71: original, 132: candidate}.__getitem__,
                        ),
                        patch.object(observer.select, "poll") as poll,
                    ):
                        if pin == "same" and candidate == original == "dead":
                            poll.return_value.poll.return_value = [(71, select.POLLIN)]
                            self.assertEqual(
                                ps.scan(GROUP, GENERATION), ({}, {"vrserver"})
                            )
                            poll.return_value.register.assert_called_once_with(
                                71, select.POLLIN
                            )
                        else:
                            with self.assertRaises(observer.CandidateFailure) as caught:
                                ps.scan(GROUP, GENERATION)
                            self.assertEqual(
                                caught.exception.conditions,
                                [
                                    {
                                        "role": "vrserver",
                                        "condition": "identity-vanished",
                                        "candidate": candidate,
                                        "pin": pin,
                                    }
                                ],
                            )
                        self.assertEqual(ps.handles, prior)
                        close.assert_called_once_with(132)

    def test_loss_and_stop_collection(self) -> None:
        ps = observer.Processes()
        ps.handles["vrserver"] = (LIVE.live["vrserver"], 71)
        target = observer.BIN / "vrserver"
        with (
            patch.object(
                Path, "read_text", side_effect=["32", "0::" + GROUP, "32", ""]
            ),
            patch.object(
                Path,
                "readlink",
                side_effect=[target, target, target, ProcessLookupError],
            ),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000)),
            patch.object(Path, "read_bytes", return_value=ENTRY),
            patch.object(observer, "birth", side_effect=[210, 210, ProcessLookupError]),
            patch.object(observer.os, "pidfd_open", return_value=132),
            patch.object(observer.os, "close"),
            patch.object(observer.select, "poll") as poll,
        ):
            poll.return_value.poll.side_effect = lambda timeout: [
                (poll.return_value.register.call_args.args[0], select.POLLIN)
            ]
            _, dead = ps.scan(GROUP, GENERATION)
            self.assertEqual(dead, {"vrserver"})
            # Ordinary disappearance and later absence still consult the pin.
            for _ in range(2):
                self.assertEqual(ps.scan(GROUP, GENERATION), ({}, dead))
        remaining = {k: v for k, v in LIVE.live.items() if k != "vrserver"}
        lost = replace(LIVE, live=remaining, dead=dead)
        trial = Trial()
        trial.add(EARLY)
        trial.add(lost)
        self.assertFalse(trial.admission)
        self.assertEqual(trial.loss, {"vrserver": lost.end})
        trial = admitted()
        trial.add(replace(lost, begin=21 * S, end=22 * S), 20 * S)
        self.assertFalse(trial.eligible_at)
        trial.add(
            replace(
                lost,
                begin=25 * S,
                end=26 * S,
                state="stop",
                stop=row(55, 23 * S, 24 * S),
            ),
            20 * S,
        )
        self.assertFalse(trial.reason)
        self.assertEqual(trial.loss, {"vrserver": 22 * S})
        self.assertEqual(trial.outcome()["stop_exit"], {"code": 1, "status": 0})
        self.assertFalse(trial.outcome()["stop_after_eligible_request"])

    def check_scan(
        self,
        members: str,
        expected: str,
        *,
        env: bytes = ENTRY,
        argv: bytes = ARGV,
        change_argv: bool = False,
        change_exe: int = 0,
        dead: bool = False,
        different: bool = False,
    ) -> None:
        ps = observer.Processes()
        ps.handles.update(
            vrserver=((31, 103), 71),
            vrcompositor=((32, 103), 72),
            vrcmd=((34 if different else 33, 103), 73),
        )
        prior = ps.handles.copy()
        links = reads = 0

        def link(path: Path) -> Path:
            nonlocal links
            name = {"31": "vrserver", "32": "vrcompositor", "33": "vrcmd"}[
                path.parent.name
            ]
            if name == "vrcmd":
                links += 1
                if links == change_exe:
                    return Path("/other")
            return observer.BIN / name

        def data(path: Path) -> bytes:
            nonlocal reads
            if path.name == "stat":
                return b"1 (role) S " + b"0 " * 18 + b"103 0"
            if path.name == "cmdline":
                reads += 1
                return b"" if change_argv and reads == 2 else argv
            return env if path.parent.name == "33" else ENTRY

        with (
            patch.object(
                Path,
                "read_text",
                autospec=True,
                side_effect=lambda p: (
                    members if p.name == "cgroup.procs" else "0::" + GROUP
                ),
            ),
            patch.object(Path, "readlink", autospec=True, side_effect=link),
            patch.object(Path, "read_bytes", autospec=True, side_effect=data),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000)),
            patch.object(observer.os, "pidfd_open", side_effect=lambda pid: pid + 100),
            patch.object(observer.os, "close") as close,
            patch.object(observer.select, "poll") as poll,
        ):
            poll.return_value.poll.return_value = [(133, select.POLLIN)] if dead else []
            if expected:
                with self.assertRaises(observer.CandidateFailure) as caught:
                    ps.scan(GROUP, GENERATION)
                poll.return_value.register.assert_called_once_with(133, select.POLLIN)
                with (
                    patch.object(observer, "run", side_effect=caught.exception),
                    patch("builtins.print") as out,
                    self.assertRaises(SystemExit) as end,
                ):
                    observer.main()
                self.assertEqual(end.exception.code, 1)
                out.assert_called_once()
                self.assertEqual(
                    json.loads(out.call_args.args[0]),
                    {
                        "eligible": False,
                        "unknown": "CandidateFailure",
                        "conditions": [
                            {
                                "role": "vrcmd",
                                "condition": expected,
                                "candidate": "dead" if dead else "alive",
                                "pin": "different" if different else "same",
                            }
                        ],
                    },
                )
            else:
                self.assertEqual(
                    ps.scan(GROUP, GENERATION),
                    ({k: v[0] for k, v in prior.items()}, set()),
                )
                self.assertEqual(reads, 2)
            self.assertEqual(ps.handles, prior)
            self.assertCountEqual(
                [c.args[0] for c in close.call_args_list], [131, 132, 133]
            )
            ps.close()

    def test_invocation(self) -> None:
        for order in ("31 32 33", "33 32 31"):
            for env, condition in (
                (b"OTHER=x\0" + ENTRY, ""),
                (b"", "environment-empty"),
                (b"OTHER=x\0", "invocation-missing"),
                (OTHER, "invocation-mismatch"),
                (ENTRY + ENTRY, "invocation-duplicate"),
                (OTHER + ENTRY, "invocation-duplicate"),
                (ENTRY + OTHER, "invocation-duplicate"),
                (ENTRY[:-1], "environment-truncated"),
            ):
                self.check_scan(order, condition, env=env)
            self.check_scan(
                order, "environment-empty", env=b"", dead=True, different=True
            )

    def test_exec_and_arguments(self) -> None:
        for order in ("31 32 33", "33 32 31"):
            self.check_scan(order, "argv-empty", argv=b"")
            self.check_scan(order, "argv-mismatch", argv=ARGV + b"extra\0")
            self.check_scan(order, "argv-changed", change_argv=True)
            for lookup in (2, 3):
                self.check_scan(order, "identity-changed", change_exe=lookup)
