# SPDX-License-Identifier: MIT
"""One boot, one SteamVR invocation. Times are guest monotonic microseconds."""

from dataclasses import dataclass, field
from typing import NamedTuple


class Row(NamedTuple):
    wall_start: int
    start: int
    wall_end: int
    end: int
    pid: int
    code: int
    status: int

    def follows(self, old: "Row") -> bool:
        return not old.start or (
            self[:2] == old[:2] and self.pid == old.pid and (not old.end or self == old)
        )

    def valid(self, now: int) -> bool:
        if not any(self):
            return True
        if not (self.pid > 1 and self.wall_start > 0 and 0 < self.start <= now):
            return False
        if not self.end:
            return not (self.wall_end or self.code or self.status)
        return (
            self.wall_end > 0
            and self.start <= self.end <= now
            and self.code in (1, 2, 3)
            and 0 <= self.status <= 255
        )


EMPTY = Row(0, 0, 0, 0, 0, 0, 0)
CHILDREN = {"vrserver", "vrcompositor"}
ROLES = CHILDREN | {"vrcmd"}
Identity = tuple[int, int]  # PID and /proc start ticks, held under a pidfd


@dataclass
class Sample:
    generation: str
    begin: int
    end: int
    pre: Row
    main: Row
    stop: Row
    state: str
    result: str
    pid: int
    live: dict[str, Identity]
    dead: set[str] = field(default_factory=set)


@dataclass
class Trial:
    generation: str = ""
    last: int = 0
    pre: Row = EMPTY
    main: Row = EMPTY
    stop: Row = EMPTY
    originals: dict[str, Identity] = field(default_factory=dict)
    witnessed_pair: bool = False
    loss: dict[str, int] = field(default_factory=dict)
    admission: int = 0
    live_since: int = 0
    window: bool = False
    request: int = 0
    request_state: str = "none"
    eligible_at: int = 0
    result: str = "unknown"
    reason: str = ""
    autonomous: bool = False

    def outcome(self) -> dict[str, object]:
        def exit_of(row: Row) -> object:
            return {"code": row.code, "status": row.status} if row.end else "unknown"

        return {
            "pre_exit": exit_of(self.pre),
            "main_exit": exit_of(self.main),
            "manager_stop": self.stop.start or "unknown",
            "stop_exit": exit_of(self.stop),
            "server_exit": "unknown",
            "compositor_exit": "unknown",
            "pre_failed": bool(
                self.pre.end and (self.pre.code != 1 or self.pre.status)
            ),
            "stop_after_eligible_request": bool(
                self.eligible_at and self.stop.start > self.eligible_at
            ),
        }

    def add(self, s: Sample, request: int = 0) -> None:
        # Eligibility belongs only to a complete live sample. Keep the first
        # witness for ordering even when this read fails or observes shutdown.
        if self.request_state == "eligible":
            self.request_state = "withdrawn"
        if self.reason:
            return
        if self.generation and self.generation != s.generation:
            self.reason = "restart"
            return
        self.generation = s.generation
        if (
            len(s.generation) != 32
            or not int(s.generation, 16)
            or not self.last <= s.begin <= s.end
            or request < 0
            or request > s.end
            or (self.request and self.request != request)
        ):
            self.reason = "invalid-clock-or-generation"
            return
        self.last = s.end
        for old, new in zip((self.pre, self.main, self.stop), (s.pre, s.main, s.stop)):
            if not new.follows(old):
                self.reason = "evicted"
                return
            if not new.valid(s.end):
                self.reason = "invalid-command"
                return
        self.pre, self.main, self.stop = s.pre, s.main, s.stop
        self.result = s.result
        if request and not self.request:
            self.request = request
            self.request_state = (
                "before-admission"
                if not self.admission or request <= self.admission
                else "late-or-unknown"
            )
        for name, identity in s.live.items():
            if (
                self.originals.setdefault(name, identity) != identity
                or name in self.loss
            ):
                self.reason = "replacement"
                return
        for name in s.dead:
            self.loss.setdefault(name, s.end)
        if (
            s.state == "start-pre"
            and self.pre.start
            and not self.pre.end
            and CHILDREN <= s.live.keys()
            and not self.loss
        ):
            self.witnessed_pair = True
        if (
            self.admission
            and not request
            and not self.stop.start
            and s.state == "running"
            and s.dead & CHILDREN
        ):
            self.autonomous = True
        if (
            self.stop.start
            or not self.witnessed_pair
            or self.loss
            or s.state != "running"
            or s.result != "success"
            or not self.pre.end
            or self.pre.code != 1
            or self.pre.status
            or not self.pre.end <= self.main.start <= s.begin
            or self.main.end
            or s.live.keys() != ROLES
            or s.live["vrcmd"][0] != self.main.pid
            or s.pid != self.main.pid
        ):
            return
        if not request:
            self.admission = self.admission or s.end
            self.live_since = self.live_since or s.end
            self.window |= s.begin >= self.live_since + 15_000_000
        elif (
            self.admission
            and self.admission < request < s.begin
            and s.end <= self.admission + 15_000_000
        ):
            self.request_state = "eligible"
            self.eligible_at = self.eligible_at or s.end
