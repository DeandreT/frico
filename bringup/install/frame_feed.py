# SPDX-License-Identifier: MIT
"""Deferred file-only delivery. Keep the package and its private parent in custody."""

from collections.abc import Callable
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import sys
import termios
import tty

import frame_assembly
import frame_plan
import frame_sender
import preserve
from receive import _private


class DeliveryUnconfirmed(OSError):
    """Delivery was claimed but no authenticated readback was established."""


class CleanupFailed(OSError):
    """The host wrote the ACK before terminal cleanup failed."""

    def __init__(self, outcome: frame_sender.AckWritten) -> None:
        super().__init__(
            "Frame readback verified and ACK written; terminal cleanup failed"
        )
        self.outcome = outcome


def prompt() -> Path:
    print("Ready for Frame file delivery: enter the new ACM path", flush=True)
    line = sys.stdin.readline(4097)
    if not line.endswith("\n"):
        raise ValueError("expected a newline-terminated ACM path")
    name = line.removesuffix("\n").removesuffix("\r")
    if not name.startswith("/") or any(c in name for c in "\r\n\0"):
        raise ValueError("expected one absolute ACM path")
    return Path(name)


def _terminal(path: Path, cleanup: ExitStack) -> int:
    before = path.lstat()
    if not path.is_absolute() or not stat.S_ISCHR(before.st_mode):
        raise ValueError("expected an ACM character device")
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW)
    cleanup.callback(os.close, fd)
    if not os.path.samestat(before, os.fstat(fd)) or not os.isatty(fd):
        raise ValueError("changed or invalid Frame terminal")
    old = termios.tcgetattr(fd)
    cleanup.callback(termios.tcsetattr, fd, termios.TCSANOW, old)
    tty.setraw(fd)
    return fd


def feed(
    path: Path,
    candidate: frame_plan.Candidate,
    *,
    reviewed: bytes,
    images: Path,
    media: Path,
    frame: Path,
    pins: frame_plan.Predecessor,
    package: Path,
    approved: frame_assembly.Identity,
    init: Path,
    board: Path,
    endpoint: Callable[[], Path] = prompt,
) -> frame_sender.AckWritten:
    """Request the operator's new endpoint only after independent offline checks.

    Hold exclusive custody of the original package parent across invocations.
    Never move a package to fresh custody or remove an attempt to allow retry.
    """
    package = package.absolute()
    _private(package.parent)
    verified = frame_assembly.verify(
        package,
        approved=approved,
        reviewed=reviewed,
        init=init,
        board=board,
        geometry=images / "geometry.txt",
    )
    marker = package.parent / f"frame-delivery-{approved.archive_sha256}.claimed"

    def available() -> None:
        verified.unchanged()
        try:
            marker.lstat()
        except FileNotFoundError:
            return
        raise FileExistsError("Frame delivery already claimed")

    available()
    send = frame_sender.prepare(
        path,
        candidate,
        reviewed=reviewed,
        images=images,
        media=media,
        frame=frame,
        pins=pins,
    )
    available()
    acm = endpoint()
    available()
    claimed = False

    def claim() -> None:
        nonlocal claimed
        _private(package.parent)
        verified.unchanged()
        # Exclusive creation arbitrates senders that both passed preflight.
        with marker.open("xb") as attempt:
            claimed = True
            os.fsync(attempt.fileno())
        preserve._sync(marker.parent)
        verified.unchanged()

    cleanup = ExitStack()
    try:
        fd = _terminal(acm, cleanup)
        try:
            outcome = send(fd, verified.key, before_write=claim)
        except frame_sender.AckUnconfirmed:
            raise
        except Exception as error:
            if claimed:
                raise DeliveryUnconfirmed(
                    "Frame delivery claimed; no verified readback; do not retry"
                ) from error
            raise
    except BaseException as primary:
        try:
            cleanup.close()
        except (OSError, termios.error) as error:
            primary.add_note(f"Frame terminal cleanup also failed: {error}")
        raise
    try:
        cleanup.close()
    except (OSError, termios.error) as error:
        raise CleanupFailed(outcome) from error
    return outcome
