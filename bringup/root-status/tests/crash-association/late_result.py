# SPDX-License-Identifier: MIT
"""Classify one ordinary-level Frame user-manager failure, never success."""

from typing import NamedTuple

import association as c

FAILURE = "d9b373ed55a64feb8242e02dbe79a49c"
PHASES = {
    "ExecStartPre": "pre",
    "ExecStart": "main",
    "ExecStop": "stop",
    "ExecStopPost": "post",
}


class Window(NamedTuple):
    boot: str
    manager: int
    unit: str
    invocation: str
    lower: int
    upper: int


def classify(data: bytes, w: Window) -> tuple[str, int] | None:
    """Require a complete bounded query and a separately witnessed invocation.

    Times are guest monotonic journal receipt times, not execution times.
    A pair identifies a nonzero command and a failed unit, not causation.
    """
    try:
        c.identity(w.boot)
        c.identity(w.invocation)
        c.check(
            w.manager > 1
            and isinstance(w.unit, str)
            and w.unit.endswith(".service")
            and 0 < w.lower < w.upper
        )
        pair = []
        for row, t in c.rows(data, w.boot):
            c.check(row["_UID"] == "1000" and row["_PID"] == str(w.manager))
            c.check(row["_COMM"] == "systemd" and row["_TRANSPORT"] == "journal")
            c.check(row["MESSAGE_ID"] in (c.EXIT, FAILURE))
            c.check(isinstance(row["USER_UNIT"], str))
            if row["USER_UNIT"] != w.unit:
                continue
            if c.identity(row["USER_INVOCATION_ID"]) != w.invocation:
                c.check(t < w.lower)
                continue
            c.check(w.lower < t <= w.upper)
            pair.append((row, t))
        (command, first), (terminal, last) = pair
        c.check(first < last and command["MESSAGE_ID"] == c.EXIT)
        c.check(
            terminal["MESSAGE_ID"] == FAILURE and terminal["UNIT_RESULT"] == "exit-code"
        )
        c.check(
            "UNIT_RESULT" not in command
            and not {"COMMAND", "EXIT_CODE", "EXIT_STATUS"}.intersection(terminal)
        )
        c.check(command["EXIT_CODE"] == "exited")
        status = c.number(command["EXIT_STATUS"])
        c.check(status <= 255)
        return PHASES[command["COMMAND"]], status
    except (KeyError, TypeError, ValueError, RecursionError):
        return None
