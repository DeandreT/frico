# SPDX-License-Identifier: MIT
"""Closed synthetic journal selections. Return labels only."""

from collections.abc import Iterator, Sequence
import json
import re
from typing import NamedTuple

UNIT = "association.service"
EXIT = "98e322203f7a4ed290d09fe03c09fe15"
CORE = "fc2e22bc6ee647b6b90729ab34a250b1"
EXE = "/usr/bin/python3.12"
MISMATCH = "SteamVR runtime version mismatch!"
X11 = "X11 I/O error! This is fatal. Aborting..."
LOSS = "Xwayland exited"
CONTROL = "fixture control"
FORWARDED = "Shared IPC Compositor Invalid Connect Response (307)"
LIMIT = 1024 * 1024


class Anchor(NamedTuple):
    boot: str
    before: str
    after: str
    main: int
    exec_main: int
    start: int
    witnessed: int
    end: int
    wall_start: int
    wall_end: int


def check(ok: object) -> None:
    if not ok:
        raise ValueError


def identity(value: str) -> str:
    check(re.fullmatch("[0-9a-f]{32}", value) and int(value, 16))
    return value


def number(value: str) -> int:
    check(re.fullmatch("[1-9][0-9]{0,18}", value))
    return int(value)


def unique(pairs: list[tuple[str, str]]) -> dict[str, str]:
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def rows(data: bytes, boot: str) -> Iterator[tuple[dict[str, str], int]]:
    check(0 < len(data) <= LIMIT and data.endswith(b"\n"))
    lines = data.splitlines()
    # At the journalctl limit we cannot distinguish a complete selection.
    check(len(lines) < 512)
    for line in lines:
        row = json.loads(line, object_pairs_hook=unique)
        check(isinstance(row, dict) and row["_BOOT_ID"] == boot)
        yield row, number(row["__MONOTONIC_TIMESTAMP"])


def classify(
    output: bytes, metadata: bytes, anchors: Sequence[Anchor], target: int, manager: int
) -> str:
    """Inputs are successful current-boot selections, never prefixes."""
    try:
        return associate(output, metadata, anchors, target, manager)
    except (KeyError, TypeError, ValueError, IndexError, RecursionError):
        return "unknown"


def associate(
    output: bytes, metadata: bytes, anchors: Sequence[Anchor], target: int, manager: int
) -> str:
    check(0 <= target < len(anchors))
    a = anchors[target]
    boot = identity(a.boot)
    check(1 < manager <= 4194304)
    for w in anchors:
        check(w.boot == boot and identity(w.before) == w.after)
        check(1 < w.main == w.exec_main <= 4194304 and w.main != manager)
        check(0 < w.start <= w.witnessed < w.end and 0 < w.wall_start <= w.wall_end)
    check(len({w.before for w in anchors}) == len(anchors))
    check(sum(w.main == a.main for w in anchors) == 1)
    fatal, streams, children = [], [], []
    for r, t in rows(output, boot):
        check(r["_UID"] == "1000")
        if r["_SYSTEMD_USER_UNIT"] == "steamvr-logs.service":
            # Its invocation belongs to the forwarder alone.
            check(
                r["_TRANSPORT"] == "journal" and r["SYSLOG_IDENTIFIER"] == "vrstartup"
            )
            check(r["MESSAGE"] == FORWARDED)
            continue
        check(r["_SYSTEMD_USER_UNIT"] == UNIT and r["_TRANSPORT"] == "stdout")
        check("_LINE_BREAK" not in r and r["_EXE"] == EXE)
        pid = number(r["_PID"])
        check(1 < pid <= 4194304 and pid != manager)
        if identity(r["_SYSTEMD_INVOCATION_ID"]) != a.before:
            continue
        message = r["MESSAGE"]
        stream = identity(r["_STREAM_ID"])
        if message == CONTROL:
            check(pid != a.main)
            continue
        check(a.start <= t <= a.end)
        if message in (MISMATCH, X11) and pid == a.main:
            fatal.append(message)
            streams.append(stream)
        elif message == LOSS and pid != a.main:
            children.append(stream)
        else:
            return "unknown"
    check(fatal == [MISMATCH] and streams == children)
    exits, reports = [], []
    for r, t in rows(metadata, boot):
        check(r["_TRANSPORT"] == "journal")
        if r["MESSAGE_ID"] == EXIT:
            check(r["USER_UNIT"] == UNIT and r["_UID"] == "1000")
            check(r["_COMM"] == "systemd" and number(r["_PID"]) == manager)
            if identity(r["USER_INVOCATION_ID"]) != a.before:
                continue
            if r["COMMAND"] == "ExecStart":
                check(r["EXIT_CODE"] == "dumped" and r["EXIT_STATUS"] == "6")
                check(t >= a.witnessed)
                exits.append(t)
            else:
                check(r["COMMAND"] == "ExecStopPost")
        else:
            check(r["MESSAGE_ID"] == CORE and r["COREDUMP_USER_UNIT"] == UNIT)
            check(r["COREDUMP_UID"] == "1000" and r["COREDUMP_EXE"] == EXE)
            # The reporter's _PID and _SYSTEMD_INVOCATION_ID are irrelevant.
            if number(r["COREDUMP_PID"]) != a.main:
                continue
            if "COREDUMP_INVOCATION_ID" in r:
                check(identity(r["COREDUMP_INVOCATION_ID"]) == a.before)
            check(r["COREDUMP_SIGNAL"] == "6" and t >= a.witnessed)
            wall = number(r["COREDUMP_TIMESTAMP"])
            check(wall % 1000000 == 0 and wall <= a.wall_end < 2**63)
            check(wall + 1000000 > a.wall_start)
            reports.append(t)
    check(len(exits) == len(reports) == 1)
    return "compatible-late" if reports[0] > exits[0] else "compatible"
