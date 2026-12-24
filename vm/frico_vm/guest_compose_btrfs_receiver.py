# SPDX-License-Identifier: MIT
"""Internal version-1 selector receiver. No socket path or FD CLI is exposed."""

from __future__ import annotations

from array import array
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import time
from typing import NoReturn

from .guest_compose import SHA256, ComposeError
from .guest_compose_btrfs import (
    MAX_VOLUME_BYTES,
    MIB,
    Bootstrap,
    BtrfsReport,
    TargetSnapshot,
    VerifiedVolume,
    compose_verified_volume,
    valid_subvolid,
)

MAX_DISK_BYTES = 8 * 1024 * MIB
MAX_REPORT_BYTES = 4096
_RIGHTS_BYTES = array("i").itemsize
_REPORT_KEYS = frozenset(
    (
        "schema_version",
        "source_sha256",
        "source_bytes",
        "disk_bytes",
        "partition_offset_bytes",
        "volume_bytes",
        "volume_sha256",
        "filesystem",
        "geometry",
    )
)


@dataclass(frozen=True)
class SelectionPins:
    """Trusted local selection, independent of the received report."""

    source_sha256: str
    partition_offset_bytes: int
    volume_bytes: int
    volume_sha256: str
    subvolid: int


def _no_constant(_name: str) -> NoReturn:
    raise ComposeError("handoff_schema")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ComposeError("handoff_schema")
        result[key] = value
    return result


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _bounded_int(value: object, maximum: int) -> bool:
    return type(value) is int and 0 < value <= maximum


def _validate_report(raw: bytes, pins: SelectionPins) -> None:
    try:
        report: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_no_constant,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ComposeError("handoff_schema") from exc
    if (
        not isinstance(report, dict)
        or report.keys() != _REPORT_KEYS
        or type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or report["filesystem"] != "btrfs"
        or not isinstance(report["geometry"], dict)
        or not report["geometry"]
        or not _bounded_int(report["source_bytes"], MAX_DISK_BYTES)
        or not _bounded_int(report["disk_bytes"], MAX_DISK_BYTES)
        or not _bounded_int(report["partition_offset_bytes"], MAX_DISK_BYTES)
        or not _bounded_int(report["volume_bytes"], MAX_VOLUME_BYTES)
        or report["partition_offset_bytes"] + report["volume_bytes"]
        > report["disk_bytes"]
        or not _is_digest(report["source_sha256"])
        or not _is_digest(report["volume_sha256"])
    ):
        raise ComposeError("handoff_schema")
    if (
        report["source_sha256"] != pins.source_sha256
        or report["volume_sha256"] != pins.volume_sha256
        or report["partition_offset_bytes"] != pins.partition_offset_bytes
        or report["volume_bytes"] != pins.volume_bytes
    ):
        raise ComposeError("handoff_pin")


@contextmanager
def _packet(
    peer: socket.socket, limit: int, deadline: float
) -> Generator[tuple[bytes, list[int]], None, None]:
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ComposeError("handoff_timeout")
        peer.settimeout(remaining)
        raw, control, flags, _ = peer.recvmsg(
            limit, socket.CMSG_SPACE(_RIGHTS_BYTES), socket.MSG_CMSG_CLOEXEC
        )
    except TimeoutError as exc:
        raise ComposeError("handoff_timeout") from exc
    except OSError as exc:
        raise ComposeError("handoff_receive") from exc
    rights = array("i")
    malformed = False
    try:
        for level, kind, data in control:
            if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                malformed = True
                continue
            width = len(data) - len(data) % _RIGHTS_BYTES
            rights.frombytes(data[:width])
            malformed |= width != len(data)
        if flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC) or malformed:
            raise ComposeError("handoff_packet")
        yield raw, rights.tolist()
    finally:
        for fd in rights:
            os.close(fd)


@contextmanager
def _receive(
    peer: socket.socket,
    pins: SelectionPins,
    *,
    timeout: int,
    deadline: float | None = None,
) -> Generator[VerifiedVolume, None, None]:
    if type(timeout) is not int or not 1 <= timeout <= 180:
        raise ComposeError("handoff_timeout")
    if not (
        _bounded_int(pins.partition_offset_bytes, MAX_DISK_BYTES)
        and _bounded_int(pins.volume_bytes, MAX_VOLUME_BYTES)
        and _is_digest(pins.source_sha256)
        and _is_digest(pins.volume_sha256)
        and valid_subvolid(pins.subvolid)
    ):
        raise ComposeError("handoff_pin")
    try:
        if (
            peer.family != socket.AF_UNIX
            or peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            != socket.SOCK_SEQPACKET
            or peer.getsockname() != ""
            or peer.getpeername() != ""
        ):
            raise ComposeError("handoff_socket")
    except OSError as exc:
        raise ComposeError("handoff_socket") from exc
    receive_limit = time.monotonic() + timeout
    deadline = receive_limit if deadline is None else min(deadline, receive_limit)
    with _packet(peer, MAX_REPORT_BYTES, deadline) as (raw, rights):
        if not raw and not rights:
            raise ComposeError("handoff_missing")
        if len(rights) != 1 or os.get_inheritable(rights[0]):
            raise ComposeError("handoff_descriptor")
        _validate_report(raw, pins)
        with _packet(peer, 1, deadline) as (extra, extra_rights):
            if extra or extra_rights:
                raise ComposeError("handoff_packet")
        yield VerifiedVolume(
            rights[0], pins.volume_bytes, pins.volume_sha256, pins.subvolid
        )


def compose_from_inherited_selector(
    pins: SelectionPins,
    bootstrap: Bootstrap,
    target: TargetSnapshot,
    work_dir: Path,
    *,
    handoff_timeout: int = 120,
    guest_timeout: int = 35,
    metadata_fixture: bool = False,
) -> BtrfsReport:
    """Own receiver FD 3 from the private launcher and close the volume after proof."""
    try:
        peer = socket.socket(fileno=3)
    except OSError as exc:
        raise ComposeError("handoff_socket") from exc
    with peer:
        peer.set_inheritable(False)
        with _receive(peer, pins, timeout=handoff_timeout) as volume:
            return compose_verified_volume(
                volume,
                bootstrap,
                target,
                work_dir,
                timeout=guest_timeout,
                metadata_fixture=metadata_fixture,
            )
