# SPDX-License-Identifier: MIT
"""File order only. The caller must independently witness each native command."""

from collections import Counter
from datetime import datetime
from enum import Enum
import re
from typing import NamedTuple

from client_phase import Phase, Response
from xr.driver.tests.frame_bootstrap import HEADER, LIMIT, RULES, STAMP


class Reason(Enum):
    BLANK = "blank"
    ENCODING = "encoding"
    SHAPE = "shape"
    CALENDAR = "calendar"
    HEADER = "possible-header"
    IDENTITY = "identity"
    PARTIAL = "incomplete"
    SIZE = "oversize"
    LOST = "lost"
    UNSTABLE = "unstable"


class Segment(NamedTuple):
    phase: Phase
    events: tuple[Response, ...]


class Report(NamedTuple):
    reasons: dict[Reason, int]
    widths: tuple[int, ...]
    headers: int
    file_events: dict[Response, int]
    segments: tuple[Segment, ...]


def order(
    data: bytes,
    witnessed: tuple[tuple[int, Phase], ...],
    *,
    fresh_stable: bool,
    events_lost: bool,
) -> Report:
    """One fixed file, one boot. No timestamp conversion or inference across gaps."""
    reasons: Counter[Reason] = Counter()
    widths: Counter[int] = Counter()
    totals: Counter[Response] = Counter()
    headers: Counter[int] = Counter()
    matches = Counter(pid for pid, _ in witnessed)
    phases = dict(witnessed)
    candidates: list[tuple[int, tuple[Response, ...]]] = []
    active = None
    events: list[Response] = []
    if not fresh_stable:
        reasons[Reason.UNSTABLE] += 1
    if events_lost:
        reasons[Reason.LOST] += 1
    if len(data) > LIMIT:
        reasons[Reason.SIZE] += 1
        data = b""
    if not data or not data.endswith(b"\n"):
        reasons[Reason.PARTIAL] += 1
    for raw in data.split(b"\n")[:-1]:
        # Empty separators cannot hide a header. Count them even between records.
        if raw in (b"", b"\r"):
            reasons[Reason.BLANK] += 1
            continue
        reason = None
        body = ""
        if len(raw) > 4096:
            reason = Reason.SIZE
        elif not raw.isascii() or b"\0" in raw:
            reason = Reason.ENCODING
        else:
            line = raw.removesuffix(b"\r").decode("ascii")
            match = STAMP.fullmatch(line)
            if not match or not line.isprintable():
                reason = Reason.SHAPE
            else:
                date, fraction, body = match.groups()
                widths[len(fraction)] += 1
                try:
                    day = datetime.strptime(date, "%a %b %d %Y %H:%M:%S")
                    if day.strftime("%a") != date[:3]:
                        raise ValueError
                except ValueError:
                    reason = Reason.CALENDAR
        if reason:
            reasons[reason] += 1
            if b"startup with PID" in raw:
                reasons[Reason.HEADER] += 1
            active = None
            continue
        header = HEADER.fullmatch(body)
        if header:
            if active is not None:
                if events:
                    candidates.append((active, tuple(events)))
                else:
                    reasons[Reason.PARTIAL] += 1
            active = None
            events = []
            if (
                header[1] != "vrstartup"
                or not re.fullmatch(r"\d+(?:\.\d+)*", body.split()[1])
                or not re.fullmatch(r"[1-9]\d{0,9}", header[2])
            ):
                reasons[Reason.HEADER] += 1
                continue
            pid = int(header[2])
            headers[pid] += 1
            if matches[pid] == 1 and headers[pid] == 1:
                active = pid
            else:
                reasons[Reason.IDENTITY] += 1
            continue
        if "startup with" in body.lower() or "pid=" in body.lower():
            reasons[Reason.HEADER] += 1
            active = None
            continue
        for event in Response:
            if re.fullmatch(RULES["vrclient_vrstartup"][event.value], body):
                totals[event] += 1
                if active is None:
                    reasons[Reason.IDENTITY] += 1
                elif len(events) < 96:
                    events.append(event)
                else:
                    reasons[Reason.SIZE] += 1
                    active = None
    if active is not None:
        if events:
            candidates.append((active, tuple(events)))
        else:
            reasons[Reason.PARTIAL] += 1
    segments = ()
    if fresh_stable and not events_lost and data.endswith(b"\n") and len(headers) <= 2:
        segments = tuple(
            Segment(phases[pid], seq) for pid, seq in candidates if headers[pid] == 1
        )
    return Report(
        {r: min(n, 255) for r, n in reasons.items()},
        tuple(min(widths[i], 255) for i in range(3, 7)),
        min(headers.total(), 255),
        {e: min(n, 255) for e, n in totals.items()},
        segments,
    )
