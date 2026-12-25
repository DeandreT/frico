# SPDX-License-Identifier: MIT
"""Bounded package codecs and private read-only TAR spools."""

from __future__ import annotations

import bz2
from collections.abc import Callable, Generator
from contextlib import contextmanager
import gzip
from importlib import import_module
import lzma
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryFile
from time import monotonic
from typing import BinaryIO, Protocol, cast
import zlib

from . import _arch_index
from ._arch_index import ArchiveError


class ReadableStream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...
    def close(self) -> None: ...


class _Decoder(Protocol):
    @property
    def needs_input(self) -> bool: ...
    @property
    def eof(self) -> bool: ...
    @property
    def unused_data(self) -> bytes: ...
    def decompress(self, data: bytes, max_length: int, /) -> bytes: ...


class _ZstdParameters(Protocol):
    window_log_max: int


class ZstdReader(Protocol):
    DecompressionParameter: _ZstdParameters
    ZstdError: type[Exception]

    def ZstdDecompressor(self, *, options: dict[int, int]) -> _Decoder: ...


class _FrameReader:
    """Decode bounded chunks and require every compressed frame to finish."""

    def __init__(
        self,
        source: BinaryIO,
        decoder: Callable[[], _Decoder],
        error: type[Exception],
        *,
        xz_padding: bool = False,
    ) -> None:
        self.source = source
        self.decoder = decoder
        self.error = error
        self.xz_padding = xz_padding
        self.frame = decoder()
        self.deadline = monotonic() + _arch_index._TIMEOUT

    def _next_frame(self) -> bytes:
        data = self.frame.unused_data or self.source.read(_arch_index.CHUNK)
        if self.xz_padding:
            padding = 0
            while data:
                _arch_index.time_left(self.deadline)
                unpadded = data.lstrip(b"\0")
                padding += len(data) - len(unpadded)
                if unpadded:
                    data = unpadded
                    break
                data = self.source.read(_arch_index.CHUNK)
            if padding % 4:
                raise ArchiveError("Invalid XZ stream padding")
        if data:
            self.frame = self.decoder()
        return data

    def read(self, size: int = -1, /) -> bytes:
        if size == 0:
            return b""
        size = _arch_index.CHUNK if size < 0 else size
        while True:
            _arch_index.time_left(self.deadline)
            if self.frame.eof:
                data = self._next_frame()
                if not data:
                    return b""
            elif self.frame.needs_input:
                data = self.source.read(_arch_index.CHUNK)
                if not data:
                    raise ArchiveError("Truncated compressed frame")
            else:
                data = b""
            try:
                chunk = self.frame.decompress(data, size)
            except self.error as exc:
                raise ArchiveError("Invalid compressed frame") from exc
            if chunk:
                return chunk

    def close(self) -> None:
        self.source.close()


ArchiveStream = tuple[
    ReadableStream, subprocess.Popen[bytes] | None, ReadableStream | None
]


def load_stdlib_zstd() -> ZstdReader | None:
    try:
        return cast("ZstdReader", import_module("compression.zstd"))
    except ImportError:
        return None


def find_system_binary(name: str) -> Path | None:
    for prefix in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        cand = Path(prefix) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def open_archive_stream(
    pkg_path: Path,
    *,
    stdlib_zstd: ZstdReader | None,
    find_binary: Callable[[str], Path | None],
    snapshot: BinaryIO,
) -> ArchiveStream:
    """Choose a codec by basename, consuming only the supplied snapshot."""
    name = pkg_path.name.lower()
    if name.endswith((".zst", ".zstd")) and stdlib_zstd is None:
        zstd_bin = find_binary("zstd")
        if zstd_bin is None:
            raise ArchiveError(
                "Cannot decompress .zst archive: Python lacks compression.zstd and zstd binary not found"
            )
        proc = subprocess.Popen(
            [str(zstd_bin), "-dc", "--no-progress", "-M256MB"],
            stdin=snapshot,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
        )
        assert proc.stdout is not None
        return proc.stdout, proc, None
    if name.endswith((".gz", ".tgz")):
        gf = gzip.open(snapshot, mode="rb")  # noqa: SIM115
        return gf, None, gf
    if name.endswith((".zst", ".zstd")):
        assert stdlib_zstd is not None
        return (
            _FrameReader(
                snapshot,
                lambda: stdlib_zstd.ZstdDecompressor(
                    options={stdlib_zstd.DecompressionParameter.window_log_max: 28},
                ),
                stdlib_zstd.ZstdError,
            ),
            None,
            None,
        )
    if name.endswith(".xz"):
        return (
            _FrameReader(
                snapshot,
                lambda: lzma.LZMADecompressor(
                    format=lzma.FORMAT_XZ, memlimit=256 * 1024**2
                ),
                lzma.LZMAError,
                xz_padding=True,
            ),
            None,
            None,
        )
    if name.endswith(".bz2"):
        return _FrameReader(snapshot, bz2.BZ2Decompressor, OSError), None, None
    if name.endswith(".tar"):
        return snapshot, None, None
    raise ArchiveError(f"Unsupported archive compression/format: {pkg_path.name}")


def _decode_into(
    writable: BinaryIO,
    open_stream: Callable[[], ArchiveStream],
    *,
    label: str,
    available: int,
    limit_error: str,
) -> int:
    stream, process, owner = open_stream()
    try:
        if process is not None:
            with process:
                status, count = _arch_index.copy_process_output(
                    process, writable, available, limit_error
                )
            if status != 0:
                raise ArchiveError(
                    f"zstd decompression failed for {label} (rc={status})"
                )
            return count
        count = 0
        deadline = monotonic() + _arch_index._TIMEOUT
        while True:
            _arch_index.time_left(deadline)
            data = stream.read(min(_arch_index.CHUNK, available - count + 1))
            if not data:
                return count
            count += len(data)
            if count > available:
                raise ArchiveError(limit_error)
            writable.write(data)
    finally:
        if owner is not None:
            owner.close()


@contextmanager
def decoded_spool(
    directory: Path,
    label: str,
    open_stream: Callable[[], ArchiveStream],
    *,
    max_bytes: int,
    limit_error: str,
) -> Generator[tuple[BinaryIO, int], None, None]:
    """Close the writer before yielding an anonymous read-only TAR view."""
    available = min(max_bytes, _arch_index.STREAM_LIMIT)
    if available < 0:
        raise ArchiveError(limit_error)
    with TemporaryFile(dir=directory) as writable:
        try:
            count = _decode_into(
                writable,
                open_stream,
                label=label,
                available=available,
                limit_error=limit_error,
            )
            writable.flush()
            spool = open(f"/proc/self/fd/{writable.fileno()}", "rb", buffering=0)  # noqa: SIM115
        except (
            OSError,
            EOFError,
            lzma.LZMAError,
            zlib.error,
            subprocess.TimeoutExpired,
        ) as exc:
            raise ArchiveError(str(exc)) from exc
        with spool:
            writable.close()
            yield spool, count
