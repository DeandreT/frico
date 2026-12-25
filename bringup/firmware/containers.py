# SPDX-License-Identifier: MIT
"""Descriptor-confined local I/O for the native firmware stage consumer."""

from __future__ import annotations

from collections.abc import Sequence
import os
from typing import Final

_LOCAL_FS: Final[frozenset[bytes]] = frozenset(
    {b"btrfs", b"ext4", b"xfs", b"f2fs", b"tmpfs", b"zfs", b"bcachefs"}
)
_PROC_LIMIT: Final = 4 * 1024 * 1024


class Refused(ValueError):
    """A local path could not be confined independently of archive processing."""


def parent_fd(parts: Sequence[str]) -> int:
    if not parts or any(
        part in ("", ".", "..") or "/" in part or "\0" in part for part in parts
    ):
        raise Refused("Unsafe local path.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _proc_bytes(path: str) -> bytes:
    with open(path, "rb") as info:
        data = info.read(_PROC_LIMIT + 1)
    if len(data) > _PROC_LIMIT:
        raise Refused("Local filesystem metadata exceeds its size limit.")
    return data


def require_local(fd: int) -> None:
    info = _proc_bytes(f"/proc/self/fdinfo/{fd}")
    mount = next(
        (
            line.partition(b":")[2].strip()
            for line in info.splitlines()
            if line.startswith(b"mnt_id:")
        ),
        b"",
    )
    if mount:
        for line in _proc_bytes("/proc/self/mountinfo").splitlines():
            left, sep, right = line.partition(b" - ")
            if sep and left.split(maxsplit=1)[:1] == [mount]:
                fields = right.split(maxsplit=1)
                if fields and fields[0] in _LOCAL_FS:
                    return
                break
    raise Refused("Unsupported non-local filesystem.")
