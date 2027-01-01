# SPDX-License-Identifier: MIT
"""Prepare one reviewed Frame file delivery. The caller owns the connection."""

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import stat
from threading import Lock
from typing import Protocol

from continuity import _regular
from final_boot import stamp
import frame_plan
import installer


@dataclass(frozen=True)
class AckWritten:
    """Authenticated readback and local ACK write; peer consumption is unknown."""

    plan_sha256: bytes


class AckUnconfirmed(OSError):
    """Readback verified, but the host withheld or could not confirm the ACK."""


class Sender(Protocol):
    def __call__(
        self, fd: int, key: bytes, *, before_write: Callable[[], None]
    ) -> AckWritten: ...


def prepare(
    path: Path,
    candidate: frame_plan.Candidate,
    *,
    reviewed: bytes,
    images: Path,
    media: Path,
    frame: Path,
    pins: frame_plan.Predecessor,
) -> Sender:
    """Check the exact reviewed bytes offline, then return a single-use sender."""
    inputs = frame_plan._inputs(path, images, media, frame)
    raw = frame_plan.prepare(
        path, candidate, images=images, media=media, frame=frame, pins=pins
    )
    if not isinstance(reviewed, bytes) or raw != reviewed:
        raise ValueError("reviewed Frame plan mismatch")
    length = candidate.expected.size
    identity = installer.sha(raw)
    claimed = Lock()  # Never released, including on failure or callback reentry.

    def unchanged() -> None:
        if any(stamp(p) != saved for p, saved in inputs.items()):
            raise ValueError("changed Frame delivery inputs")

    unchanged()

    def send(fd: int, key: bytes, *, before_write: Callable[[], None]) -> AckWritten:
        if not claimed.acquire(blocking=False):
            raise ValueError("Frame sender already consumed")
        if (
            not isinstance(key, bytes)
            or len(key) != 32
            or not callable(before_write)
            or os.get_blocking(fd)
            or not (stat.S_ISSOCK(os.fstat(fd).st_mode) or os.isatty(fd))
        ):
            raise ValueError("expected a key, callback and nonblocking connection")
        unchanged()
        with _regular(path, length) as source:

            def check() -> None:
                unchanged()
                info = os.fstat(source.fileno())
                opened = info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns
                if opened != inputs[path]:
                    raise ValueError("Frame selection replaced")

            def authorize() -> None:
                check()
                before_write()
                check()

            check()
            _, receipt = installer.authenticate(fd, key, raw, authorize)
            installer.send_chunks(fd, source, raw, length)
            check()  # Includes omitted zero spans and already-sent chunks.

        installer.verify_receipt(fd, receipt)
        try:
            unchanged()
            installer.send(fd, b".")
        except (OSError, ValueError) as error:
            raise AckUnconfirmed("Frame readback verified; ACK unconfirmed") from error
        return AckWritten(identity)

    return send
