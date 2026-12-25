# SPDX-License-Identifier: MIT
"""Bounded selective access to the contents of one verified Arch package."""

from __future__ import annotations

from collections.abc import Generator, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import stat
from typing import BinaryIO

from . import _arch_index, _archive_codec
from ._arch_index import ArchiveError, ArchiveMember, MemberKind, PackageMetadata

__all__ = [
    "ArchiveError",
    "ArchiveLimits",
    "ArchiveMember",
    "MemberKind",
    "PackageMetadata",
    "SelectiveArchive",
    "open_selective_archive",
]


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    """Caller-owned limits in bytes; the content limit is per regular member."""

    compressed_bytes: int
    decoded_bytes: int
    member_bytes: int

    def __post_init__(self) -> None:
        if min(self.compressed_bytes, self.decoded_bytes, self.member_bytes) < 0:
            raise ArchiveError("Archive limits must be nonnegative")


class SelectiveArchive:
    """Ordered members with verbatim effective names, valid within the open scope."""

    def __init__(
        self,
        spool: BinaryIO,
        index: _arch_index._Index,
        decoded_bytes: int,
        member_limit: int,
    ) -> None:
        self._spool = spool
        self._index = index
        self._decoded_bytes = decoded_bytes
        self._member_limit = member_limit

    @property
    def members(self) -> tuple[ArchiveMember, ...]:
        return self._index.members

    @property
    def pkginfo(self) -> PackageMetadata | None:
        return self._index.pkginfo

    @property
    def install_scripts(self) -> int:
        return self._index.install_scripts

    @property
    def decoded_bytes(self) -> int:
        return self._decoded_bytes

    def iter_content(self, member: ArchiveMember) -> Iterator[bytes]:
        """Read one indexed regular range in chunks of at most 64 KiB.

        Hardlinks, symlinks, directories and special members have no byte
        stream. A caller may resolve a hardlink to one indexed regular member
        using its own name and duplicate policy, then read that target.
        """
        if self._spool.closed:
            raise ArchiveError("The archive spool is closed")
        if (
            not 0 <= member.ordinal < len(self.members)
            or self.members[member.ordinal] is not member
        ):
            raise ArchiveError("Member does not belong to this archive")
        if member.kind != "file":
            raise ArchiveError("Only regular members have content")
        if member.size > self._member_limit:
            raise ArchiveError(
                f"Member exceeds content limit ({self._member_limit} bytes)"
            )
        offset = member.offset
        remaining = member.size
        while remaining:
            try:
                data = os.pread(
                    self._spool.fileno(), min(remaining, _arch_index.CHUNK), offset
                )
            except (OSError, ValueError) as exc:
                raise ArchiveError("Cannot read the archive spool") from exc
            if not data:
                raise ArchiveError("Indexed member ended before its declared size")
            remaining -= len(data)
            offset += len(data)
            yield data


@contextmanager
def open_selective_archive(
    snapshot: BinaryIO,
    *,
    archive_name: str,
    directory: Path,
    limits: ArchiveLimits,
    expected_size: int | None = None,
) -> Generator[SelectiveArchive, None, None]:
    """Index a caller-owned, anonymous read-only snapshot verified upstream.

    Use ``verified_package_snapshot`` to bind the bytes to the archive pin.
    Only the basename selects the codec. The snapshot is rewound and read
    once, but stays open for its owner. The returned spool is closed at exit.
    """
    if (
        not archive_name
        or archive_name in (".", "..")
        or any(char in archive_name for char in ("/", "\0", "\r", "\n"))
    ):
        raise ArchiveError("Archive name must be a basename")

    with ExitStack() as archive:
        try:
            fd = snapshot.fileno()
            info = os.fstat(fd)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 0
                or flags & (os.O_ACCMODE | os.O_PATH)
            ):
                raise ArchiveError(
                    "Archive input must be an anonymous read-only snapshot"
                )
            if info.st_size > limits.compressed_bytes:
                raise ArchiveError(
                    f"Archive exceeds compressed limit ({limits.compressed_bytes} bytes)"
                )
            if expected_size is not None and info.st_size != expected_size:
                raise ArchiveError("Archive size does not match its pin")
            snapshot.seek(0)
            spool, size = archive.enter_context(
                _archive_codec.decoded_spool(
                    directory,
                    archive_name,
                    lambda: _archive_codec.open_archive_stream(
                        Path(archive_name),
                        stdlib_zstd=_archive_codec.load_stdlib_zstd(),
                        find_binary=_archive_codec.find_system_binary,
                        snapshot=snapshot,
                    ),
                    max_bytes=limits.decoded_bytes,
                    limit_error=f"Archive exceeds decoded limit ({limits.decoded_bytes} bytes)",
                )
            )
            index = archive.enter_context(
                _arch_index.index_spool(spool, size, directory, selective=True)
            )
        except ArchiveError:
            raise
        except (OSError, ValueError) as exc:
            raise ArchiveError("Cannot open the verified archive snapshot") from exc
        yield SelectiveArchive(spool, index, size, limits.member_bytes)
