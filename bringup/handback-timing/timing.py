# SPDX-License-Identifier: MIT
"""Host monotonic observations only. Never put payloads or paths in a trace."""

from collections.abc import Buffer
import io
import threading
import time
from typing import BinaryIO, NamedTuple


class Stamp(NamedTuple):
    ns: int
    kind: str
    value: int


class Timeline:
    def __init__(self) -> None:
        self.origin = time.monotonic_ns()
        self.rows: list[Stamp] = []
        self.changed = threading.Condition()

    def mark(self, kind: str, value: int = 0) -> None:
        stamp = Stamp(time.monotonic_ns() - self.origin, kind, value)
        with self.changed:
            self.rows.append(stamp)
            self.changed.notify_all()

    def reserve(self, stream: BinaryIO, payload: bytes) -> None:
        self.mark("timer-entry")
        try:
            n = stream.write(payload)
            self.mark("write-return", n)
            if n != len(payload):
                raise OSError("short write")
            stream.flush()
            self.mark("flush-return")
        except OSError:
            self.mark("write-error")

    def reserve_failed(self) -> bool:
        # Call after joining the timer. A reset cannot erase intervention.
        return any(row.kind == "timer-entry" for row in self.rows)

    def join(self, worker: threading.Thread, name: str) -> None:
        worker.join()
        self.mark(name + "-joined")


class TimedPipe(io.RawIOBase):
    """Borrow an unbuffered blocking pipe beneath a single BufferedReader."""

    def __init__(self, pipe: io.FileIO, trace: Timeline) -> None:
        self.pipe = pipe
        self.trace = trace

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int:
        size: int | None = self.pipe.readinto(buffer)
        if size is None:
            raise BlockingIOError
        self.trace.mark("raw" if size else "eof", size)
        return size


def serial(pipe: io.FileIO, trace: Timeline) -> None:
    with io.BufferedReader(TimedPipe(pipe, trace)) as reader:
        for line in reader:
            trace.mark("line" if line.endswith(b"\n") else "fragment", len(line))
    trace.mark("reader-done")
