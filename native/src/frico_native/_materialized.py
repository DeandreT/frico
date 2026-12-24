# SPDX-License-Identifier: MIT
"""Bind native parsers to the bytes admitted by the Rust file verifier."""

from collections.abc import Generator
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from ._bundle_files import BundleVerifyError


def read_admitted_bytes(
    path: Path, identity: tuple[str, int], *, max_bytes: int, label: str
) -> bytes:
    """Read the parser input once and authenticate it against the prior Rust result."""
    digest, size = identity
    data = read_materialized_bytes(
        path, max_bytes=max_bytes, label=label, admitted_size=size
    )
    if hashlib.sha256(data).hexdigest() != digest:
        raise BundleVerifyError(f"{label} changed after verification")
    return data


def read_materialized_bytes(
    path: Path, *, max_bytes: int, label: str, admitted_size: int | None = None
) -> bytes:
    """Read bounded bytes from a no-follow regular file for digest comparison."""
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as source:
        info = os.fstat(source.fileno())
        size = info.st_size
        if not stat.S_ISREG(info.st_mode) or (
            admitted_size is not None and size != admitted_size
        ):
            raise BundleVerifyError(f"{label} changed after verification")
        if not 0 <= size <= max_bytes:
            raise BundleVerifyError(f"{label} exceeds its size limit")
        data = source.read(size + 1)
    if len(data) != size:
        raise BundleVerifyError(f"{label} changed after verification")
    return data


def write_snapshot(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Materialize authenticated bytes under a caller-owned private directory."""
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
    ) as output:
        output.write(data)
        os.fchmod(output.fileno(), mode)


@contextmanager
def parser_snapshot(
    name: str, data: bytes, *, mode: int = 0o600
) -> Generator[Path, None, None]:
    with TemporaryDirectory(prefix="frico-native-snapshot-") as work:
        path = Path(work) / name
        write_snapshot(path, data, mode=mode)
        yield path
