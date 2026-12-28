# SPDX-License-Identifier: MIT
"""Opt-in guest observer for the same Steam window after configuration."""

import ctypes as c
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import tempfile

import seat_welcome as visual
from seat_welcome import Attributes, Sequence, Surfaces, clock, log, score
from welcome_observer import Trial, check, run

MARKER = "frico.settled=once"
MISMATCH = "frico.mismatch=once"
Frame = tuple[bytes | None, ...]
LIMIT = 6_000_000
END = b"\0\0\0\0IEND\xaeB`\x82"


def transfer(fd: int, cmd: sp.Popen[bytes], start: float) -> bytes:
    """One deadline for reading the FIFO and obtaining successful command exit."""
    buf = bytearray()
    first = terminal = None
    reason = "io"
    deadline = start + 22
    try:
        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                reason = "timeout"
                break
            if cmd.poll() not in (None, 0):
                reason = "command"
                break
            if not select.select([fd], [], [], min(remaining, 0.2))[0]:
                continue
            block = os.read(fd, min(65536, LIMIT - len(buf)))
            now = clock()
            if not block:
                reason = "eof"
                break
            if first is None:
                first = round(now - start, 3)
            buf.extend(block)
            if buf.endswith(END):
                terminal = round(now - start, 3)
                if now >= deadline:
                    reason = "timeout"
                    break
                try:
                    status = cmd.wait(timeout=min(3.0, deadline - now))
                except sp.TimeoutExpired:
                    reason = "exit-timeout"
                    break
                if status or clock() > deadline:
                    reason = "command" if status else "timeout"
                    break
                reason = "complete"
                return bytes(buf)
            if len(buf) >= LIMIT:
                reason = "byte-limit"
                break
        raise RuntimeError("composition-" + reason)
    finally:
        elapsed = round(clock() - start, 3)
        killed = cmd.poll() is None
        if killed:
            cmd.kill()
        log(
            "composition",
            reason,
            "bytes",
            len(buf),
            "first",
            first,
            "terminal",
            terminal,
            "elapsed",
            elapsed,
            "exit",
            cmd.wait(),
            "cleanup-kill",
            killed,
        )


def composition() -> tuple[bytes, ...]:
    with tempfile.TemporaryDirectory(dir="/run/user/1000") as folder:
        fifo = Path(folder) / "frame.png"
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            start = clock()
            try:
                cmd = sp.Popen(
                    ["gamescopectl", "screenshot", str(fifo), "3"],
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                )
            except OSError:
                log(
                    "composition",
                    "spawn",
                    "bytes",
                    0,
                    "first",
                    None,
                    "terminal",
                    None,
                    "elapsed",
                    round(clock() - start, 3),
                    "exit",
                    None,
                )
                raise
            with cmd:
                return visual.png(transfer(fd, cmd, start))
        finally:
            os.close(fd)


class Comparison:
    """Whole paired appearances in this generation; request budget across the boot."""

    def __init__(self, cutoff: float) -> None:
        self.cutoff = cutoff
        self.generation = 0
        self.history: set[Frame] = set()
        self.requested: set[Frame] = set()
        self.next_request = 0.0

    def eligible(
        self, generation: int, frame: Frame, statuses: list[str], now: float
    ) -> bool:
        if generation != self.generation:
            self.history.clear()
            self.generation = generation
        if any(s not in ("match", "different") for s in statuses):
            return False
        self.history.add(frame)
        if (
            statuses != ["match", "different"] * 2
            or len(self.requested) >= 2
            or frame in self.requested
            or now < self.next_request
            # Allow a bracket, a first strict sample and a full interval.
            or now + 30 + 30 + 90 > self.cutoff
        ):
            return False
        self.requested.add(frame)
        return True

    def classify(
        self,
        frames: list[Frame],
        after: list[Frame],
        composed: tuple[bytes, ...] | None,
        start: float,
        end: float,
    ) -> str:
        if composed is None or end - start > 30 or end > self.cutoff:
            return "incomplete"
        if any(v is None or v == b"" for frame in after for v in frame):
            return "incomplete"
        if after != frames:
            return "changed"
        if composed == frames[0]:
            return "current"
        return "prior" if composed in self.history else "different"


class Settled(Surfaces):
    settled = True
    comparison: Comparison | None = None

    def __init__(self) -> None:
        super().__init__()
        self.translate = visual.function(
            c.CDLL("libX11.so.6"),
            "XTranslateCoordinates",
            visual.I,
            visual.P,
            visual.U,
            visual.U,
            visual.I,
            visual.I,
            c.POINTER(visual.I),
            c.POINTER(visual.I),
            c.POINTER(visual.U),
        )

    def geometry(self, conn: int, win: int) -> bool:
        a = Attributes()
        x, y, child = visual.I(), visual.I(), visual.U()
        root = self.roots[conn]
        ok = self.attributes(conn, win, c.byref(a))
        translated = self.translate(
            conn, win, root, 0, 0, c.byref(x), c.byref(y), c.byref(child)
        )
        verified = self.steam_class(conn, win)
        log("geometry", win, a.x, a.y, a.width, a.height, a.border, x.value, y.value)
        return bool(
            ok
            and translated
            and verified
            and (
                a.root,
                a.map_state,
                a.x,
                a.y,
                a.width,
                a.height,
                a.border,
                x.value,
                y.value,
            )
            == (root, 2, 0, 0, 1280, 800, 0, 0, 0)
        )

    def capture(self, seq: Sequence) -> float:
        changed = self.barrier("before")
        found = self.candidates()
        changed |= self.barrier("inventory")
        if not found and self.watched is None:
            log("missing-viewable-steam")
            return 0
        check(len(found) == 1, "ambiguous" if found else "window-lost")
        display, win = found[0]
        conn = self.connections[display]
        if self.watched is None:
            self.watched = found[0]
            self.watch(conn, win, 1 << 17)
        check(self.watched == found[0], "replacement")
        valid = self.geometry(conn, win)
        changed |= self.barrier("geometry")
        check(valid, "geometry-drift")
        if changed:
            seq.reset("configure")
            return 0
        seq.bind(found[0])
        start = clock() if self.comparison else 0
        frames = self.drawables(conn, win)
        if self.barrier("images"):
            seq.reset("configure-during-read")
            return 0
        statuses = [
            score(value, target)[0]
            for frame in frames
            for value, target in zip(frame, seq.targets, strict=True)
        ]
        window, pixmap = frames
        # A clean pair can disprove freshness even if configuration interrupts
        # the request or post-read. Recording it must not advance either clock.
        for i, value in enumerate(window):
            if (
                value is not None
                and value == pixmap[i]
                and statuses[i] in ("match", "different")
            ):
                seq.previous[i].add(value)
        matches = [status == "match" for status in statuses]
        probe = self.comparison
        diagnostic = (
            probe is not None
            and window == pixmap
            and probe.eligible(seq.generation, window, statuses, clock())
        )
        if diagnostic:
            assert probe is not None
            # A mismatch breaks strict continuity even if the transfer fails.
            seq.sample(frames, clock())
            log("mismatch-request", seq.generation)
            try:
                composed = composition()
            except (RuntimeError, OSError):
                composed = None
            probe.next_request = clock() + 30
        elif window != pixmap or not all(matches):
            log("composition-skipped", *matches, "paired", window == pixmap)
            return seq.sample(frames, clock())
        else:
            log("composition-request", seq.generation)
            composed = composition()
        same = self.candidates() == [self.watched]
        valid = self.geometry(conn, win)
        changed = self.barrier("composition")
        check(same, "post-identity")
        check(valid, "post-geometry")
        if changed:
            seq.reset("configure-during-composition")
            return 0
        after = self.drawables(conn, win)
        changed = self.barrier("post-read")
        if diagnostic:
            assert probe is not None
            if changed:
                seq.reset("configure-during-post-read")
                return 0
            # A clean post-read can also disprove freshness on the next strict read.
            paired = True
            for i, value in enumerate(after[0]):
                if value == after[1][i] and score(value, seq.targets[i])[0] in (
                    "match",
                    "different",
                ):
                    seq.previous[i].add(value)
                else:
                    paired = False
            label = probe.classify(frames, after, composed, start, clock())
            if paired:
                probe.history.add(after[0])
            print("MISMATCH", label, flush=True)
            return 0
        check(frames == after, "post-region-drift")
        if changed:
            seq.reset("configure-during-post-read")
            return 0
        return seq.sample([*frames, composed], clock())


class Passive(Trial):
    settled = True


def main() -> int:
    markers = Path("/proc/cmdline").read_text().split()
    check(
        MARKER in markers
        and "frico.welcome=once" in markers
        and not {"frico.neutral=once", "frico.selection=once"}.intersection(markers),
        "mode",
    )
    if os.getuid() == 0:
        trial = Passive()
        if MISMATCH in markers:
            trial.roles = set()
        result = run(trial, MARKER)
        if trial.roles is not None:
            log("prelogin-labels", *sorted(trial.roles or {"none-observed"}))
        return result
    if MISMATCH in markers:
        Settled.comparison = Comparison(float(os.environ["SEAT_MISMATCH_UNTIL"]))
    return visual.main(Settled)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - never disclose paths or process output
        log(
            "settled-failure",
            type(exc).__name__,
            str(exc) if type(exc) is RuntimeError else "",
        )
        sys.exit(1)
