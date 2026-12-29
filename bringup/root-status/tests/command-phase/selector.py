# SPDX-License-Identifier: MIT
"""Read the two selector slots with the command-phase fixture's private bus."""

import ctypes as c

from client_phase import LAUNCH, SELECTOR, Command, Phase
import guest as reader


def capture(bus: c.c_void_p) -> tuple[str, dict[str, list[int]]]:
    return reader.snapshot(
        bus,
        b"/org/freedesktop/systemd1/unit/steamvr_2eservice",
        ("pre", "stop"),
        decode,
    )


def decode(message: c.c_void_p, role: str) -> list[int]:
    if role == "main":
        return slot(
            message, (SELECTOR, "bin/linuxarm64/vrcmd", "--background", "--waitforquit")
        )
    return list(selector(message, Phase(reader.PROPS[role]))[4:])


def selector(message: c.c_void_p, phase: Phase) -> Command:
    """Reject changed launch forms, duplicate selectors and ignored failures."""
    argv = LAUNCH if phase == Phase.PRE else (*LAUNCH, "-shutdown")
    a, b, d, e, pid, code, status = slot(message, argv)
    return Command(phase, SELECTOR, argv, False, a, b, d, e, pid, code, status)


def slot(message: c.c_void_p, argv: tuple[str, ...]) -> list[int]:
    shape = reader.COMMAND
    expected = tuple(arg.encode() for arg in argv)
    if not reader.enter(message, b"a", b"(" + shape + b")"):
        raise ValueError
    found = None
    count = 0
    while reader.enter(message, b"r", shape):
        count += 1
        if count > 16:
            raise ValueError
        path = reader.basic(message, "s")
        if not reader.enter(message, b"a", b"s"):
            raise ValueError
        args = []
        while not reader.check(reader.lib.sd_bus_message_at_end(message, 0)):
            value = reader.basic(message, "s")
            if len(args) >= 16:
                raise ValueError
            args.append(value)
        reader.leave(message)
        ignore, a, b, d, e, pid, code, status = (
            int(reader.basic(message, k)) for k in "bttttuii"
        )
        reader.leave(message)
        if path == expected[0] or args[:1] == [expected[0]]:
            if found or path != expected[0] or tuple(args) != expected or ignore:
                raise ValueError
            found = [a, b, d, e, pid, code, status]
    reader.leave(message)
    if found is None:
        raise ValueError
    return found
