# SPDX-License-Identifier: MIT
"""Deterministic PAX tar emission with read-through source verification."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import tarfile
from typing import BinaryIO, Protocol

from ._vfs_records import VfsEntry, VfsError


class _VerifiedStream(Protocol):
    bytes_read: int

    def read(self, size: int = -1) -> bytes: ...

    def hexdigest(self) -> str: ...


def write_canonical_tar(
    tar_path: Path,
    sorted_entries: Callable[[], list[VfsEntry]],
    verify_stream: Callable[[BinaryIO, int, str], _VerifiedStream],
) -> None:
    fd = os.open(tar_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with (
            os.fdopen(fd, "wb", closefd=False) as raw_fh,
            tarfile.open(fileobj=raw_fh, mode="w", format=tarfile.PAX_FORMAT) as tf,
        ):
            for e in sorted_entries():
                ti = tarfile.TarInfo(name=e.path)
                ti.uid = e.uid
                ti.gid = e.gid
                ti.uname = ""
                ti.gname = ""
                ti.mtime = e.mtime
                ti.mode = e.mode

                if e.kind == "dir":
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                elif e.kind == "symlink":
                    assert e.linkname is not None
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = e.linkname
                    ti.size = 0
                    tf.addfile(ti)
                elif e.kind == "hardlink":
                    assert e.linkname is not None
                    ti.type = tarfile.LNKTYPE
                    ti.linkname = e.linkname
                    ti.size = 0
                    tf.addfile(ti)
                elif e.kind == "file":
                    assert e.content_path is not None and e.sha256 is not None
                    ti.type = tarfile.REGTYPE
                    ti.size = e.size
                    src_fd = os.open(
                        e.content_path,
                        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    )
                    try:
                        # Wrap stream to verify SHA-256 & exact length during emission (anti-TOCTOU)
                        with os.fdopen(src_fd, "rb", closefd=False) as src_fh:
                            verifier = verify_stream(src_fh, e.size, e.path)
                            tf.addfile(ti, verifier)
                            if verifier.bytes_read != e.size:
                                raise VfsError(
                                    f"Source file /{e.path} changed size while emitting tar"
                                )
                            if verifier.hexdigest() != e.sha256:
                                raise VfsError(
                                    f"Source file /{e.path} changed content while emitting tar"
                                )
                    finally:
                        os.close(src_fd)
    except BaseException:
        os.close(fd)
        try:
            tar_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(fd)
