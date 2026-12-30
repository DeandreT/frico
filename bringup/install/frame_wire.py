# SPDX-License-Identifier: MIT
"""Frame file encoding and generated socket fixtures."""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from pathlib import Path
import socket
import struct
import tempfile
from typing import BinaryIO

import installer
from installer import BLOCK, sha
from state_spec import StateSpec

SMALL = 3 * BLOCK + 4096
LARGE = 10 << 30
MAGIC = b"FRICOF01"
ROLE = 0x46
# Deliberately public test material; never used by an installer.
TEST_KEY = sha(b"Frame wire fixture only")


@dataclass(frozen=True)
class Expected:
    size: int
    sha256: bytes
    measurement: bytes


def context() -> tuple[bytes, bytes, bytes]:
    """Synthetic installed pair. All pins are independent of the incoming file."""
    identity = bytes(range(16))
    spec = StateSpec(identity.hex(), sha(b"old verity").hex(), 106 << 30).encode()
    pins = b"".join(
        sha(label)
        for label in (
            b"signed source",
            b"old root",
            b"installed receipt",
            b"full boot",
            b"recovery",
            b"dtbo",
            b"vbmeta",
        )
    )
    # Capacity, six LUNs in geometry disk order, ordinary prefix receipt mode.
    layout = struct.pack("<Q6BB", 113_885_650_944, 0, 1, 2, 3, 4, 5, 0)
    return sha(b"fixture geometry"), identity, pins + layout + spec


def plan(expected: Expected, chunks: list[bytes]) -> bytes:
    return encode(expected, chunks, *context())


def encode(
    expected: Expected,
    chunks: list[bytes],
    geometry: bytes,
    identity: bytes,
    binding: bytes,
) -> bytes:
    size = expected.size
    if (
        not 4096 <= size <= LARGE
        or size % 4096
        or len(chunks) != (size + BLOCK - 1) // BLOCK
        or expected.sha256 == expected.measurement
        or len(geometry) != 32
        or len(identity) != 16
        or any(
            len(pin) != 32 for pin in (expected.sha256, expected.measurement, *chunks)
        )
    ):
        raise ValueError("invalid Frame plan")
    return (
        installer.HEADER.pack(MAGIC, ROLE, size, geometry, identity)
        + b"".join(chunks)
        + expected.sha256
        + expected.measurement
        + binding
    )


@contextmanager
def generated(
    size: int, *, dense: bool = False, directory: Path | None = None
) -> Generator[tuple[BinaryIO, bytes], None, None]:
    """Construct a generated source and Linux SHA-256/4K verity descriptor."""
    if size not in (SMALL, LARGE):
        raise ValueError("unknown fixture")
    with tempfile.TemporaryFile(dir=directory) as source:
        yield source, _fill(source, size, dense)


def _fill(source: BinaryIO, size: int, dense: bool) -> bytes:
    whole = hashlib.sha256()
    chunks: list[bytes] = []
    level = bytearray()
    # Each generated chunk consists of repetitions of one 4K page.
    for offset in range(0, size, BLOCK):
        n = min(BLOCK, size - offset)
        if dense:
            # Every byte is nonzero, and every chunk identifies its position.
            data = f"{offset // BLOCK:04x}".encode("ascii") * (n // 4)
        else:
            byte = {0: b"A", 2 * BLOCK: b"B", (4 << 30) + BLOCK: b"C"}.get(
                offset, b"\0"
            )
            if offset + n == size:
                byte = b"D"
            data = byte * n
        whole.update(data)
        level.extend(sha(data[:4096]) * (n // 4096))
        if data[0] == 0:
            chunks.append(bytes(32))
        else:
            source.seek(offset)
            source.write(data)
            chunks.append(sha(data))
    source.truncate(size)
    source.flush()
    return plan(Expected(size, whole.digest(), verity(size, level)), chunks)


def verity(size: int, level: bytearray) -> bytes:
    """Fold 4 KiB page hashes into the Linux SHA-256 v1 descriptor digest."""
    if not 0 < size <= LARGE or size % 4096 or len(level) != size // 4096 * 32:
        raise ValueError("invalid Frame page table")
    while len(level) > 32:
        level.extend(bytes(-len(level) % 4096))
        level = bytearray(
            b"".join(
                sha(bytes(level[i : i + 4096])) for i in range(0, len(level), 4096)
            )
        )
    return sha(struct.pack("<BBB5xQ32s208x", 1, 1, 12, size, level))


def exchange(peer: socket.socket, source: BinaryIO, raw: bytes) -> None:
    if peer.family != socket.AF_UNIX or peer.getsockname() or peer.getpeername():
        raise ValueError("expected unnamed fixture socket pair")
    magic, role, size, _, _ = installer.HEADER.unpack_from(raw)
    if magic != MAGIC or role != ROLE or size not in (SMALL, LARGE):
        raise ValueError("expected generated Frame operation")
    peer.setblocking(False)
    fd = peer.fileno()

    def check() -> None:
        if source.seek(0, 2) != size:
            raise ValueError("changed fixture extent")

    _, receipt = installer.authenticate(fd, TEST_KEY, raw, check)
    installer.send_chunks(fd, source, raw, size)
    installer.finish(fd, receipt)
