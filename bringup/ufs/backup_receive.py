# SPDX-License-Identifier: MIT
"""One dedicated raw descriptor; no discovery, firmware or device commands."""

from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass
import errno
from hashlib import sha256
import os
from pathlib import Path
import struct
import time

from continuity import _layout
from preservation_transport import send
import preserve
import receive

START = b"FRICO_CAPTURE_V1\n"
TOTAL = 16 * 3600
IDLE = 300
GREETING = 60
RECEIPT = 15
REFERENCE = struct.Struct("<Q32s")
HEADER = struct.Struct("<4s16s32s6B")


@dataclass(frozen=True)
class Result:
    manifest_pin: str
    receipt_queued: bool
    observation: bytes


def validate(geometry: bytes, plan: bytes) -> None:
    lengths, disks = _layout(geometry)
    if (
        len(disks) != 6
        or lengths["userdata"] != preserve.CAPACITY
        or len(plan) != 176
        or not any(plan[:16])
    ):
        raise ValueError("invalid backup layout or plan")
    for role, (size, _) in zip(
        receive.LIMITS, REFERENCE.iter_unpack(plan[16:]), strict=True
    ):
        if size != lengths[role]:
            raise ValueError("reference length mismatch")


def _check(data: bytes, geometry: bytes, plan: bytes) -> None:
    if len(data) != 226:
        raise ValueError("missing capture observation")
    magic, tag, digest, *luns = HEADER.unpack_from(data)
    if (
        magic != b"CAP1"
        or tag != plan[:16]
        or digest != sha256(geometry).digest()
        or sorted(luns) != list(range(6))
        or data[HEADER.size : -8] != plan[16:]
        or int.from_bytes(data[-8:], "little") != preserve.CAPACITY
    ):
        raise ValueError("capture observation mismatch")


def capture(
    root: Path,
    geometry: bytes,
    plan: bytes,
    acquire: Callable[[], AbstractContextManager[int]],
    *,
    output: Path | None = None,
) -> Result:
    """Return after verified local publication. The terminal dot covers delivery only."""
    receive._private(root)
    validate(geometry, plan)
    destination = root
    if output is not None:
        receive._private(output)
        if (
            not output.is_absolute()
            or not output.is_dir()
            or output.stat().st_mode & 0o700 != 0o700
            or not os.access(output, os.W_OK | os.X_OK)
        ):
            raise ValueError("expected an absolute private writable output directory")
        for path in (root.resolve(), Path(__file__).resolve().parents[2]):
            if output.is_relative_to(path) or path.is_relative_to(output):
                raise ValueError("output overlaps kit or checkout")
        if any(
            os.path.lexists(output / name)
            for name in ("preserved", "observation", "attempted", "owner.pem")
        ):
            raise FileExistsError("backup output collision")
        destination = output
    if os.path.lexists(root / "preserved"):
        raise FileExistsError("preserved")
    space = os.statvfs(destination)
    if space.f_bavail * space.f_frsize < preserve.CAPACITY + preserve.MARGIN:
        raise OSError(errno.ENOSPC, "insufficient backup space")
    key = receive.load_recipient(root)
    # Claim this recipient once, even if discovery or transfer fails.
    with (root / "attempted").open("xb") as marker:
        os.fsync(marker.fileno())
    preserve._sync(root)
    with ExitStack() as stack:
        fd = stack.enter_context(acquire())
        os.set_blocking(fd, False)
        start = time.monotonic()
        end = start + TOTAL
        send(fd, START, start + GREETING)
        read = receive._records(fd, key, end, paced=True, idle=IDLE)
        # Adapt only the extra record immediately after the userdata digest.
        # preserve() still checks geometry, role, every chunk, digest and completion.
        before = 3 + (preserve.CAPACITY + receive.CHUNK - 1) // receive.CHUNK
        observation = b""
        queued = False

        def record() -> bytes:
            nonlocal before, observation
            if before == 0:
                observation = read()
                _check(observation, geometry, plan)
            before -= 1
            return read()

        def release() -> None:
            nonlocal queued
            now = time.monotonic()
            if now >= end:
                raise TimeoutError("late capture completion")
            try:
                send(fd, b".", min(end, now + RECEIPT))
                queued = True
            except OSError:
                pass
            try:
                stack.close()
            except OSError:
                # A disconnect after completion cannot invalidate local bytes.
                pass

        pin = preserve.preserve(destination, geometry, record, release=release)
        return Result(pin, queued, observation)
