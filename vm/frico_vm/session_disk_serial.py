# SPDX-License-Identifier: MIT
"""Send one fresh challenge to the pinned Linux session over the serial pipe."""

from collections.abc import Sequence
from dataclasses import dataclass
import os
import re
import secrets
import select
import subprocess
from time import monotonic
from typing import Final

from .guest_compose import MAX_OUTPUT, _terminate_process_group
from .session_disk_manifest import (
    FDT_HIGH,
    INITRD_LOAD,
    KERNEL_LOAD,
    RAM_START,
    SessionDiskError,
    SessionManifest,
)

BOOT_TIMEOUT: Final = 360
_READY: Final = b"FRICO_SESSION_DISK_READY"
_LAYOUT: Final = b"FRICO_SESSION_DISK_LAYOUT"
_CHALLENGE: Final = b"FRICO_SESSION_DISK_CHALLENGE "
_EVIDENCE: Final = (b"FRICO_COMPOSE_BOOT ", b"FRICO_USER_")
_EARLY_FAIL = re.compile(rb"FRICO_COMPOSE_BOOT 0{32} fail ([a-z0-9_-]{1,48})")
_RELOCATED_FDT = re.compile(
    rb"Loading Device Tree to (?:0x)?([0-9a-fA-F]{8,16}), "
    rb"end (?:0x)?([0-9a-fA-F]{8,16}) \.\.\. OK"
)


@dataclass(slots=True)
class SessionHandshake:
    manifest: SessionManifest
    nonce: str
    fdt: tuple[int, int] | None = None
    linux_started: bool = False
    layout_seen: bool = False
    sent: bool = False

    def _record_fdt(self, start: int, end: int) -> None:
        kernel_end = KERNEL_LOAD + self.manifest.kernel_resident_bytes
        initrd_end = INITRD_LOAD + self.manifest.image.initramfs.size_bytes
        if (
            self.fdt is not None
            or self.linux_started
            or not RAM_START < start < end < FDT_HIGH
            # U-Boot prints the last byte of the FDT, not a one-past-end address.
            or not (end < KERNEL_LOAD or start >= kernel_end)
            or not (end < INITRD_LOAD or start >= initrd_end)
        ):
            raise SessionDiskError("session_firmware_fdt")
        self.fdt = (start, end)

    def accept(self, line: bytes) -> bytes | None:
        line = line.removesuffix(b"\r")
        firmware = line.strip()
        if match := _RELOCATED_FDT.fullmatch(firmware):
            self._record_fdt(int(match[1], 16), int(match[2], 16))
        elif firmware.startswith((b"Loading Ramdisk to ", b"Moving Image from ")):
            raise SessionDiskError("session_firmware_relocation")
        elif firmware == b"Starting kernel ...":
            if self.fdt is None or self.linux_started:
                raise SessionDiskError("session_firmware_fdt")
            self.linux_started = True
        elif line.startswith(_LAYOUT):
            if (
                not self.linux_started
                or self.layout_seen
                or line != self.manifest.layout_record
            ):
                raise SessionDiskError("session_guest_layout")
            self.layout_seen = True
        elif line.startswith(_READY):
            if not self.layout_seen or self.sent or line != self.manifest.ready_record:
                raise SessionDiskError("session_serial_ready")
            self.sent = True
            return _CHALLENGE + self.nonce.encode("ascii") + b"\n"
        if line.startswith(_EVIDENCE) and not self.sent:
            if match := _EARLY_FAIL.fullmatch(line):
                raise SessionDiskError(
                    f"session_guest_before_challenge:{match[1].decode('ascii')}"
                )
            raise SessionDiskError("session_serial_order")
        if line.startswith(b"FRICO_COMPOSE_BOOT "):
            fields = line.split(b" ", 3)
            if len(fields) != 4 or fields[1] != self.nonce.encode("ascii"):
                raise SessionDiskError("session_serial_nonce")
        return None


@dataclass(frozen=True, slots=True)
class SessionSerialRun:
    nonce: str
    console: bytes
    exit_code: int
    elapsed_seconds: float
    fdt_range: tuple[int, int]


def run_session_serial(
    command: Sequence[str], *, pass_fds: tuple[int, ...], manifest: SessionManifest
) -> SessionSerialRun:
    """Reject timeout, truncation, early evidence, or a second readiness record."""
    handshake = SessionHandshake(manifest, secrets.token_hex(16))
    output = bytearray()
    cursor = 0
    start = monotonic()
    deadline = start + BOOT_TIMEOUT
    with subprocess.Popen(
        command,
        cwd="/",
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        pass_fds=pass_fds,
        start_new_session=True,
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
    ) as proc:
        assert proc.stdout is not None and proc.stdin is not None
        pipe = proc.stdout.fileno()
        try:
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0 or not select.select([pipe], [], [], remaining)[0]:
                    raise SessionDiskError("session_boot_timeout")
                chunk = os.read(pipe, min(8192, MAX_OUTPUT + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > MAX_OUTPUT:
                    raise SessionDiskError("session_serial_limit")
                while (end := output.find(b"\n", cursor)) >= 0:
                    reply = handshake.accept(bytes(output[cursor:end]))
                    cursor = end + 1
                    if reply is not None:
                        proc.stdin.write(reply)
                        proc.stdin.flush()
            # A complete readiness/evidence record must end with a newline.
            if output[cursor:].startswith((_READY, _LAYOUT, *_EVIDENCE)):
                raise SessionDiskError("session_serial_truncated")
            code = proc.wait(timeout=max(0, deadline - monotonic()))
            if not handshake.sent or handshake.fdt is None:
                raise SessionDiskError("session_serial_missing_challenge")
            return SessionSerialRun(
                handshake.nonce, bytes(output), code, monotonic() - start, handshake.fdt
            )
        except subprocess.TimeoutExpired as exc:
            raise SessionDiskError("session_boot_timeout") from exc
        except OSError as exc:
            raise SessionDiskError("session_serial_io") from exc
        finally:
            if proc.poll() is None:
                _terminate_process_group(proc)
