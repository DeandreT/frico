# SPDX-License-Identifier: MIT
import unittest

from client_order import Phase, Reason, Response, order

PREFIX = b"Mon Dec 28 2026 01:02:03.123456 - "
HEAD = PREFIX + b"vrstartup 1.2 startup with PID=42, generated\n"
INVALID = PREFIX + b"Invalid response to connect message. Connect failed\n"
OK = PREFIX + b"Received success response from vrcompositor connect\n"
FIRST = HEAD + INVALID + b"\n" + OK
SECOND = HEAD.replace(b"42,", b"43,") + OK
COMMANDS = ((42, Phase.PRE), (43, Phase.STOP))


class OrderTests(unittest.TestCase):
    def test_segments(self) -> None:
        r = order(FIRST + SECOND, COMMANDS, fresh_stable=True, events_lost=False)
        self.assertEqual(r.reasons, {Reason.BLANK: 1})
        self.assertEqual(
            r.segments,
            (
                (Phase.PRE, (Response.INVALID, Response.SUCCESS)),
                (Phase.STOP, (Response.SUCCESS,)),
            ),
        )

    def test_damage(self) -> None:
        for line, reason in (
            (b"\xff", Reason.ENCODING),
            (b"x", Reason.SHAPE),
            (PREFIX.replace(b"Mon", b"Tue") + b"x", Reason.CALENDAR),
            (PREFIX + b"startup with PID=?", Reason.HEADER),
            (b"x" * 4097, Reason.SIZE),
        ):
            r = order(
                FIRST + line + b"\n" + SECOND,
                COMMANDS,
                fresh_stable=True,
                events_lost=False,
            )
            self.assertIn(reason, r.reasons)
            self.assertEqual(r.segments, ((Phase.STOP, (Response.SUCCESS,)),))

    def test_coverage(self) -> None:
        for data, witnesses, stable, lost in (
            (FIRST, COMMANDS, False, False),
            (FIRST, COMMANDS, True, True),
            (FIRST[:-1], COMMANDS, True, False),
            (FIRST + FIRST, COMMANDS, True, False),
            (FIRST, COMMANDS * 2, True, False),
            (FIRST, (), True, False),
        ):
            r = order(data, witnesses, fresh_stable=stable, events_lost=lost)
            self.assertFalse(r.segments)
            self.assertTrue(r.reasons)
            self.assertNotIn("generated", repr(r))
