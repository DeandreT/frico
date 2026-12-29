# SPDX-License-Identifier: MIT
"""Generated manager records only; no journal access."""

import json
import unittest

import association as c
from late import pre_start
from late_result import FAILURE, Window, classify

W = Window("a" * 32, 42, "late@stop.service", "b" * 32, 100, 200)
BASE = {
    "_BOOT_ID": W.boot,
    "_UID": "1000",
    "_PID": "42",
    "_COMM": "systemd",
    "_TRANSPORT": "journal",
    "USER_UNIT": W.unit,
    "USER_INVOCATION_ID": W.invocation,
}
EXIT = dict(
    BASE,
    MESSAGE_ID=c.EXIT,
    __MONOTONIC_TIMESTAMP="110",
    COMMAND="ExecStop",
    EXIT_CODE="exited",
    EXIT_STATUS="255",
)
END = dict(
    BASE, MESSAGE_ID=FAILURE, __MONOTONIC_TIMESTAMP="120", UNIT_RESULT="exit-code"
)


def encode(*rows: dict[str, str]) -> bytes:
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class Late(unittest.TestCase):
    def test_pre_start_straddling_shutdown(self) -> None:
        window = W._replace(unit="late@pre.service")
        command = dict(
            EXIT,
            USER_UNIT=window.unit,
            COMMAND="ExecStartPre",
            EXIT_STATUS="23",
            __MONOTONIC_TIMESTAMP="90",
        )
        terminal = dict(END, USER_UNIT=window.unit)
        split = encode(command, terminal)
        self.assertEqual(classify(split, window._replace(lower=80)), ("pre", 23))
        self.assertIsNone(classify(split, window))
        self.assertIsNone(pre_start(split, window, 80))
        at_boundary = encode(command, dict(terminal, __MONOTONIC_TIMESTAMP="100"))
        self.assertEqual(pre_start(at_boundary, window, 80), ("pre", 23))
        self.assertIsNone(pre_start(at_boundary, window, 90))

    def test_phases(self) -> None:
        for phase, key, status in (
            ("pre", "ExecStartPre", 23),
            ("main", "ExecStart", 37),
            ("stop", "ExecStop", 255),
            ("post", "ExecStopPost", 21),
        ):
            row = dict(EXIT, COMMAND=key, EXIT_STATUS=str(status))
            self.assertEqual(classify(encode(row, END), W), (phase, status))

    def test_stale(self) -> None:
        stale = encode(
            dict(EXIT, USER_INVOCATION_ID="c" * 32, __MONOTONIC_TIMESTAMP="80"),
            dict(END, USER_INVOCATION_ID="c" * 32, __MONOTONIC_TIMESTAMP="90"),
        )
        self.assertIsNone(classify(stale, W))
        self.assertEqual(classify(stale + encode(EXIT, END), W), ("stop", 255))
        for key, value in (
            ("_BOOT_ID", "d" * 32),
            ("_UID", "0"),
            ("_PID", "43"),
            ("_COMM", "other"),
            ("_TRANSPORT", "stdout"),
            ("USER_UNIT", "other.service"),
            ("USER_INVOCATION_ID", "d" * 32),
        ):
            for rows in (
                (dict(EXIT, **{key: value}), END),
                (EXIT, dict(END, **{key: value})),
            ):
                self.assertIsNone(classify(encode(*rows), W))

    def test_ambiguous(self) -> None:
        for rows in (
            (),
            (EXIT,),
            (END,),
            (END, EXIT),
            (EXIT, EXIT, END),
            (EXIT, END, END),
            (EXIT, dict(EXIT, COMMAND="ExecStart"), END),
            (EXIT, dict(END, USER_INVOCATION_ID="f" * 32), END),
            (dict(EXIT, __MONOTONIC_TIMESTAMP="100"), END),
            (EXIT, dict(END, __MONOTONIC_TIMESTAMP="201")),
            (EXIT, dict(END, __MONOTONIC_TIMESTAMP="110")),
            (EXIT, dict(END, UNIT_RESULT="success")),
            (EXIT, dict(END, UNIT_RESULT="timeout")),
            (dict(EXIT, EXIT_STATUS="0"), END),
            (dict(EXIT, EXIT_CODE="killed"), END),
            (dict(EXIT, COMMAND="ExecReload"), END),
            (dict(EXIT, EXIT_STATUS="256"), END),
            (EXIT, dict(END, COMMAND="ExecStop")),
        ):
            self.assertIsNone(classify(encode(*rows), W))

    def test_incomplete(self) -> None:
        pair = encode(EXIT, END)
        for bad in (
            pair[:-1],
            b"{}\n" + pair,
            b" " * c.LIMIT + pair,
            encode(dict(EXIT, USER_UNIT="other.service")) * 510 + pair,
            pair.replace(b'"255"', b'["255"]'),
            pair.replace(b'"255"', b'"255","EXIT_STATUS":"255"'),
        ):
            self.assertIsNone(classify(bad, W))
