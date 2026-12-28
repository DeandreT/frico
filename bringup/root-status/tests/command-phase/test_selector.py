# SPDX-License-Identifier: MIT
"""Host-only checks. No socket, service, guest or log access."""

from collections.abc import Sequence
import ctypes as c
from itertools import chain
import unittest
from unittest.mock import Mock, patch

import guest
import selector

UNIT = b"/org/freedesktop/systemd1/unit/steamvr_2eservice"
PATH = b"/usr/share/deckard/select_steamvr.sh"
ARGS = (PATH, b"bin/linuxarm64/vrstartup")
STATUS = [10, 1, 20, 11, 42, 1, 0]


class SnapshotTests(unittest.TestCase):
    def test_property_requests(self) -> None:
        for capture, path, roles, decoder in (
            (selector.capture, UNIT, ("pre", "stop"), selector),
            (
                guest.fixture,
                b"/org/freedesktop/systemd1/unit/phase_2eservice",
                ("pre", "main", "stop", "post"),
                guest,
            ),
        ):
            lib = Mock()
            lib.sd_bus_message_new_method_call.return_value = 1
            lib.sd_bus_message_set_auto_start.return_value = 1
            lib.sd_bus_message_append.return_value = 1
            lib.sd_bus_call.return_value = 1
            name = "commands" if decoder is guest else "decode"
            with (
                patch.object(guest, "lib", lib),
                patch.object(guest, "enter", return_value=1),
                patch.object(guest, "leave"),
                patch.object(guest, "basic", return_value=1),
                patch.object(decoder, name, return_value=STATUS) as decode,
            ):
                _, rows = capture(c.c_void_p())
            self.assertEqual(tuple(rows), roles)
            self.assertEqual(
                tuple(call.args[1] for call in decode.call_args_list), roles
            )
            props = [b"InvocationID", b"ExecStartPre"]
            if decoder is guest:
                props.append(b"ExecStart")
            props.append(b"ExecStop")
            if decoder is guest:
                props.append(b"ExecStopPost")
            props.append(b"InvocationID")
            self.assertEqual(
                [
                    call.args[3]
                    for call in lib.sd_bus_message_new_method_call.call_args_list
                ],
                [path] * len(props),
            )
            self.assertEqual(
                [call.args[3] for call in lib.sd_bus_message_append.call_args_list],
                props,
            )
            self.assertEqual(
                [
                    call.args[1]
                    for call in lib.sd_bus_message_set_auto_start.call_args_list
                ],
                [0] * len(props),
            )

    def test_brackets(self) -> None:
        for first, last in ((1, 2), (0, 0)):
            with (
                patch.object(
                    guest,
                    "get",
                    side_effect=[[first] * 16, STATUS, STATUS, [last] * 16],
                ),
                self.assertRaises(ValueError),
            ):
                selector.capture(c.c_void_p())


Slot = tuple[bytes, tuple[bytes, ...], int]


def parse(role: str, slots: Sequence[Slot]) -> list[int]:
    values = chain.from_iterable(
        [path, *args, ignore, *STATUS] for path, args, ignore in slots
    )
    ends = chain.from_iterable([0] * len(args) + [1] for _, args, _ in slots)
    with (
        patch.object(guest, "enter", side_effect=[1] + [1, 1] * len(slots) + [0]),
        patch.object(guest, "leave"),
        patch.object(guest, "basic", side_effect=values),
        patch.object(guest, "lib") as lib,
    ):
        lib.sd_bus_message_at_end.side_effect = ends
        return selector.decode(c.c_void_p(), role)


class SelectorTests(unittest.TestCase):
    def test_exact_slots(self) -> None:
        other = (b"/usr/bin/sh", (b"/usr/bin/sh",), 1)
        pre = (PATH, ARGS, 0)
        stop = (PATH, (*ARGS, b"-shutdown"), 0)
        self.assertEqual(parse("pre", [other] * 5 + [pre]), STATUS)
        self.assertEqual(parse("stop", [stop]), STATUS)
        for slots in (
            [other],
            [pre, pre],
            [stop],
            [(PATH, ARGS, 1)],
            [(b"/other", ARGS, 0)],
            [(PATH, (b"/other", ARGS[1]), 0)],
            [other] * 16 + [pre],
            [(PATH, ARGS * 9, 0)],
        ):
            with self.assertRaises(ValueError):
                parse("pre", slots)
        with self.assertRaises(ValueError):
            parse("stop", [pre])
