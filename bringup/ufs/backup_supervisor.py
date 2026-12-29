# SPDX-License-Identifier: MIT
"""One dedicated receive attempt. The caller owns authorization and launch."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time
from typing import Literal

import preserve
import receive
import verify_backup

READY = b"Waiting for dedicated backup transition\n"
PIN = rb"Verified local backup; retain manifest SHA-256 privately: ([0-9a-f]{64})\n"
Launch = Literal["accepted", "refused", "uncertain"]


@dataclass(frozen=True)
class Plan:
    root: Path
    images: Path
    init: Path
    init_sha256: str
    installed_sha256: str
    geometry_sha256: str
    boot_sha256: str
    port: str
    mount: Path
    device: int  # Independently selected output filesystem st_dev.
    output: Path
    evidence: Path

    def check(self) -> None:
        for path in (self.root, self.images, self.output.parent, self.evidence):
            receive._private(path)
            if not path.is_absolute() or not path.is_dir():
                raise ValueError("expected absolute private directories")
        paths = (
            self.root,
            self.images,
            self.output,
            self.evidence,
            Path(__file__).resolve().parents[2],
        )
        for i, path in enumerate(paths):
            if any(path.is_relative_to(p) or p.is_relative_to(path) for p in paths[:i]):
                raise ValueError("overlapping directories")
        if not re.fullmatch(r"[1-9]\d*-[1-9]\d*", self.port, re.ASCII):
            raise ValueError("expected direct port")
        if not self.init.is_absolute() or self.init.resolve(strict=True) != self.init:
            raise ValueError("expected physical init")
        if os.path.lexists(self.root / "attempted") or os.path.lexists(self.output):
            raise FileExistsError("attempt or output already exists")
        self.check_volume()

    def check_volume(self) -> None:
        if (
            self.mount.resolve(strict=True) != self.mount
            or not self.mount.is_mount()
            or not self.output.parent.is_relative_to(self.mount)
            or self.mount.stat().st_dev != self.device
            or self.output.parent.stat().st_dev != self.device
        ):
            raise ValueError("wrong output filesystem")
        space = os.statvfs(self.output.parent)
        if space.f_bavail * space.f_frsize < preserve.CAPACITY + preserve.MARGIN:
            raise OSError("insufficient space")

    def command(self) -> list[str]:
        return [
            sys.executable,
            "-B",
            "-u",
            str(Path(__file__).with_name("backup.py")),
            "receive",
            "--root",
            str(self.root),
            "--images",
            str(self.images),
            "--init",
            str(self.init),
            "--init-sha256",
            self.init_sha256,
            "--installed-sha256",
            self.installed_sha256,
            "--geometry-sha256",
            self.geometry_sha256,
            "--boot-sha256",
            self.boot_sha256,
            "--port",
            self.port,
            "--output",
            str(self.output),
            "--publish-observation",
        ]


@dataclass(frozen=True)
class Outcome:
    launch: Launch
    receiver_exit: int
    receipt_queued: bool | None
    observation_published: bool
    five_verified: bool
    event_error: bool = False
    pin_error: bool = False


class NotDispatched(RuntimeError):
    """Only raise before crossing the dispatch boundary."""


def _ready(process: subprocess.Popen[bytes], deadline: float) -> None:
    assert process.stdout is not None
    fd = process.stdout.fileno()
    data = bytearray()
    while len(data) < len(READY):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise TimeoutError("receiver preflight expired")
        part = os.read(fd, len(READY) - len(data))
        data.extend(part)
        if not part or not READY.startswith(data):
            raise RuntimeError("dedicated receiver did not arm")
    if time.monotonic() >= deadline or process.poll() is not None:
        raise RuntimeError("late or dead receiver")


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def _receiver(plan: Plan) -> Generator[subprocess.Popen[bytes], None, None]:
    # Run on the operator's main thread. Defer a signal during creation
    # until we own the child, and during cleanup until it has been reaped.
    pending = False
    active = False

    def cancel(signum: int, frame: object) -> None:
        nonlocal pending
        pending = True
        if active:
            raise KeyboardInterrupt

    previous = {
        s: signal.signal(s, cancel)
        for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    }
    try:
        with subprocess.Popen(
            plan.command(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            try:
                active = True
                if pending:
                    raise KeyboardInterrupt
                yield process
            finally:
                active = False
                _stop(process)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if pending:
        raise KeyboardInterrupt


def _retain(path: Path, pin: str) -> bool:
    """Defer ordinary cancellation only during the private pin commit."""
    previous = signal.pthread_sigmask(
        signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    )
    try:
        with path.open("xb") as f:
            os.fchmod(f.fileno(), 0o400)
            if f.write(pin.encode("ascii") + b"\n") != 65:
                raise OSError("short pin write")
            f.flush()
            os.fsync(f.fileno())
        preserve._sync(path.parent)
        return True
    except OSError:
        # Leave partial evidence untouched. Its presence proves nothing.
        return False
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def supervise(
    plan: Plan,
    *,
    unchanged: Callable[[], bool],
    launch: Callable[[subprocess.Popen[bytes]], Launch],
    ready_by: float,
) -> Outcome:
    """The monotonic deadline applies only before launch. Never retry a claim."""
    plan.check()
    if not unchanged() or time.monotonic() >= ready_by:
        raise RuntimeError("handoff expired")
    plan.output.mkdir(mode=0o700)
    output = plan.output.stat()
    pin_file = plan.evidence / "manifest.sha256"
    if os.path.lexists(pin_file):
        raise FileExistsError("use fresh evidence")
    event_error = False
    with (plan.evidence / "events").open("xb", buffering=0) as events:

        def record(event: str) -> None:
            nonlocal event_error
            try:
                events.write(
                    f"{time.time_ns()} {time.monotonic_ns()} {event}\n".encode()
                )
                os.fsync(events.fileno())
            except OSError:
                event_error = True

        record("preflight")
        if event_error:
            raise OSError("cannot record preflight")
        with _receiver(plan) as process:
            _ready(process, ready_by)
            record("ready")
            plan.check_volume()
            if (
                event_error
                or not (plan.root / "attempted").is_file()
                or not os.path.samestat(output, plan.output.stat())
                or not unchanged()
                or time.monotonic() >= ready_by
                or process.poll() is not None
            ):
                raise RuntimeError("changed handoff")
            try:
                status = launch(process)
            except NotDispatched:
                record("not dispatched")
                raise
            except Exception as exc:  # noqa: BLE001 - any callback failure can follow dispatch
                # A lost launch receipt cannot rule out a running sender.
                record(f"launch exception {type(exc).__name__}")
                status = "uncertain"
            record("launch " + status)
            if status == "refused":
                _stop(process)
            # No transfer or publication deadline here. Retain the pin before
            # waiting for optional observation publication or receiver exit.
            assert process.stdout is not None
            match = re.fullmatch(PIN, process.stdout.readline())
            pin = match[1].decode("ascii") if match else None
            pin_error = pin is not None and not _retain(pin_file, pin)
            if pin_error:
                record("pin retention unconfirmed")
            lines = process.stdout.readlines()
            code = process.wait()
        record(f"receiver {code}")
        if code not in (0, 2) or not pin:
            return Outcome(status, code, None, False, False, event_error, pin_error)
        queued = {
            b"Receipt: queued only\n": True,
            b"Receipt: send failed\n": False,
        }.get(lines[0] if lines else b"")
        published = lines[1:] == [
            b"Source observation published; continuity unverified\n"
        ]
        record(f"receipt_queued={queued} observation_published={published}")
        try:
            verify_backup.verify(
                plan.images,
                plan.output / "preserved",
                installed_sha256=plan.installed_sha256,
                geometry_sha256=plan.geometry_sha256,
                manifest_sha256=pin,
            )
        except (ValueError, RuntimeError, OSError):
            record("five unverified")
            return Outcome(
                status, code, queued, published, False, event_error, pin_error
            )
        record("five verified")
        return Outcome(status, code, queued, published, True, event_error, pin_error)
