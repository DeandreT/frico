# SPDX-License-Identifier: MIT
"""Fixed-role host staging for verified records. No port or device interface."""

from collections.abc import Callable
import ctypes
import hashlib
import json
import os
from pathlib import Path
import tempfile

from receive import CHUNK, _geometry, _private

CAPACITY = 113_885_650_944


def extent(geometry: bytes) -> int:
    _geometry(geometry)
    rows = [line.split() for line in geometry.splitlines()]
    (target,) = [row for row in rows if row[-1] == b"userdata"]
    disk, index, start, sectors, _ = target
    lo, size = int(start), int(sectors)
    if not (int(index) and lo and 0 < size * 512 <= CAPACITY and size % 8 == 0):
        raise ValueError("invalid userdata extent")
    for row in rows:
        if row is target or row[0] != disk:
            continue
        other = int(row[2])
        if int(row[1]) == int(index) or (
            other < lo + size and lo < other + int(row[3])
        ):
            raise ValueError("ambiguous userdata")
    return size * 512


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(stage: Path, dest: Path) -> None:
    # Linux renameat2(AT_FDCWD, ..., RENAME_NOREPLACE) also protects an
    # existing empty directory. Never fall back to a check followed by rename.
    _sync(stage)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(dest), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    _sync(dest.parent)


def preserve(directory: Path, expected: bytes, record: Callable[[], bytes]) -> str:
    """Consume one fresh stream. The caller supplies the approved geometry."""
    _private(directory)
    length = extent(expected)
    if record() != expected or record() != b"userdata":
        raise ValueError("unexpected geometry or role")
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        stage = Path(temp)
        path = stage / "userdata.img"
        with path.open("xb") as out:
            remaining = length
            while remaining:
                data = record()
                if len(data) != min(CHUNK, remaining):
                    raise ValueError("wrong userdata record length")
                out.write(data)
                remaining -= len(data)
            digest = record()
            if len(digest) != 32 or record() != b"complete":
                raise ValueError("incomplete userdata stream")
            # Finish all wire acknowledgments before host sync and readback.
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
        with path.open("rb") as source:
            if (
                os.fstat(source.fileno()).st_size != length
                or hashlib.file_digest(source, "sha256").digest() != digest
            ):
                raise ValueError("userdata readback mismatch")
        manifest = json.dumps(
            {
                "role": "userdata",
                "bytes": length,
                "sha256": digest.hex(),
                "geometry_sha256": hashlib.sha256(expected).hexdigest(),
            },
            sort_keys=True,
        ).encode()
        for name, data in (("geometry.txt", expected), ("manifest.json", manifest)):
            with (stage / name).open("xb") as out:
                out.write(data)
                out.flush()
                os.fchmod(out.fileno(), 0o400)
                os.fsync(out.fileno())
        _publish(stage, directory / "preserved")
        return hashlib.sha256(manifest).hexdigest()
