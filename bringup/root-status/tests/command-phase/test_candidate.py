# SPDX-License-Identifier: MIT
"""Generated procfs snapshots; no service or session access."""

import json
from pathlib import Path
import select
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observe_waiter as observer
from test_role_conflict import GENERATION, GROUP

ENTRY = b"INVOCATION_ID=" + GENERATION.encode() + b"\0"
OTHER = b"INVOCATION_ID=other\0"
ARGV = b"vrcmd\0--background\0--waitforquit\0"


class CandidateTests(unittest.TestCase):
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
