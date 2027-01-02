# SPDX-License-Identifier: MIT
"""Generated service members and pidfd events only."""

import json
from pathlib import Path
import select
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observe_waiter as observer

GROUP = "/user.slice/steamvr.service"
GENERATION = "ab" * 16


class RoleConflictTests(unittest.TestCase):
    def conflict(
        self,
        members: str,
        *,
        pinned: bool = True,
        flags: int = 0,
        role: str = "vrserver",
    ) -> dict[str, str]:
        processes = observer.Processes()
        if pinned:
            processes.handles[role] = ((31, 103), 71)
        files = {
            "stat": b"1 (role) S " + b"0 " * 18 + b"103 0",
            "environ": b"INVOCATION_ID=" + GENERATION.encode() + b"\0",
            "cmdline": b"vrcmd\0--background\0--waitforquit\0",
        }
        with (
            patch.object(
                Path,
                "read_text",
                autospec=True,
                side_effect=lambda p: (
                    members if p.name == "cgroup.procs" else "0::" + GROUP
                ),
            ),
            patch.object(Path, "readlink", return_value=observer.BIN / role),
            patch.object(
                Path, "read_bytes", autospec=True, side_effect=lambda p: files[p.name]
            ),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000)),
            patch.object(observer.os, "pidfd_open", side_effect=lambda pid: pid + 100),
            patch.object(observer.os, "close") as close,
            patch.object(observer.select, "poll") as poll,
        ):
            poll.return_value.poll.return_value = [(71, flags)] if flags else []
            try:
                with self.assertRaises(observer.RoleConflict) as caught:
                    processes.scan(GROUP, GENERATION)
                if pinned:
                    self.assertEqual(processes.handles[role], ((31, 103), 71))
                    poll.return_value.register.assert_called_once_with(
                        71, select.POLLIN
                    )
                    poll.return_value.poll.assert_called_once_with(0)
                else:
                    poll.assert_not_called()
            finally:
                processes.close()
            self.assertCountEqual(
                [call.args[0] for call in close.call_args_list],
                [int(pid) + 100 for pid in set(members.split())]
                + ([71] if pinned else []),
            )
        (conflict,) = caught.exception.conflicts
        return conflict

    def test_duplicate_is_order_independent(self) -> None:
        for members in ("31 32", "32 31", "32 31 32"):
            for pinned in (False, True):
                self.assertEqual(
                    self.conflict(members, pinned=pinned),
                    {
                        "role": "vrserver",
                        "condition": "duplicate",
                        "original": "alive" if pinned else "unknown",
                    },
                )

    def test_different_identity_and_pidfd_state(self) -> None:
        for role in sorted(observer.ROLES):
            for flags, state in (
                (0, "alive"),
                (select.POLLIN, "dead"),
                (select.POLLIN | select.POLLHUP, "dead"),
                (select.POLLNVAL, "unknown"),
                (select.POLLERR, "unknown"),
            ):
                self.assertEqual(
                    self.conflict("32", flags=flags, role=role),
                    {"role": role, "condition": "different-pin", "original": state},
                )
        with patch.object(observer.select, "poll", side_effect=OSError):
            self.assertEqual(observer.original_state(71), "unknown")

    def test_output_is_terminal_and_unscored(self) -> None:
        conflict = self.conflict("32 31", role="vrcompositor")
        with (
            patch.object(
                observer, "run", side_effect=observer.RoleConflict([conflict])
            ),
            patch("builtins.print") as output,
            self.assertRaises(SystemExit) as caught,
        ):
            observer.main()
        self.assertEqual(caught.exception.code, 1)
        output.assert_called_once()
        self.assertEqual(
            json.loads(output.call_args.args[0]),
            {"eligible": False, "unknown": "RoleConflict", "conflicts": [conflict]},
        )
