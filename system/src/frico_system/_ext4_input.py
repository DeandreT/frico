# SPDX-License-Identifier: MIT
"""Keep ext4 verification on the same regular inode as its paired-engine hash."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import stat

from .integrity import IntegrityError, sha256_file_bounded


class Ext4Error(RuntimeError):
    """Raised when ext4 assembly or read-only verification fails."""


@dataclass(frozen=True)
class E2fsTools:
    mke2fs: Path
    e2fsck: Path
    debugfs: Path
    mke2fs_version: tuple[int, int, int] | None
    supports_tarball_input: bool
    is_android_fork: bool


@dataclass(frozen=True)
class Ext4ImagePin:
    sha256: str
    size_bytes: int
    label: str = "Ext4 image"


def _debugfs_quote_path(virtual_path: str) -> str:
    """Quote a virtual path for debugfs commands, rejecting embedded double quotes."""
    if (
        '"' in virtual_path
        or "\n" in virtual_path
        or "\r" in virtual_path
        or "\x00" in virtual_path
    ):
        raise Ext4Error(
            f"Path contains characters unsupported by debugfs scripting: {virtual_path!r}"
        )
    full = "/" + virtual_path.lstrip("/") if virtual_path else "/"
    return f'"{full}"'


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(frozen=True)
class Ext4Input:
    path: Path
    fd: int
    initial: os.stat_result

    @property
    def tool_path(self) -> Path:
        # The paired engine and e2fsprogs open this pinned inode, not the
        # caller's pathname. The procfs link is generated internally.
        return Path(f"/proc/{os.getpid()}/fd/{self.fd}")

    def check_unchanged(self) -> None:
        try:
            stable = (
                _stamp(self.initial)
                == _stamp(os.fstat(self.fd))
                == _stamp(self.path.lstat())
            )
        except OSError:
            stable = False
        if not stable:
            raise Ext4Error(f"Ext4 image changed while being verified: {self.path}")

    def measure(
        self, max_bytes: int | None, *, require_ext4_magic: bool
    ) -> tuple[str, int]:
        if require_ext4_magic:
            if self.initial.st_size < 2048 or (
                max_bytes is not None and self.initial.st_size > max_bytes
            ):
                raise Ext4Error(
                    f"Native ext4 image size {self.initial.st_size} outside permitted bounds (2048..{max_bytes})"
                )
            try:
                with self.tool_path.open("rb") as image:
                    magic = os.pread(image.fileno(), 2, 1024 + 56)
            except OSError as exc:
                raise Ext4Error(
                    f"Failed reading ext4 superblock from {self.path}: {exc.strerror}"
                ) from exc
            if magic != b"\x53\xef":
                raise Ext4Error(
                    f"File is not a valid ext4 filesystem image (missing 0xEF53 superblock magic): {self.path}"
                )
        try:
            digest, size = sha256_file_bounded(
                self.tool_path, max_bytes=max_bytes, follow_symlinks=True
            )
        except IntegrityError as exc:
            raise Ext4Error(
                str(exc).replace(str(self.tool_path), str(self.path))
            ) from exc
        self.check_unchanged()
        if size != self.initial.st_size:
            raise Ext4Error(f"Ext4 image changed while being verified: {self.path}")
        return digest, size


@contextmanager
def open_ext4_input(path: Path) -> Generator[Ext4Input, None, None]:
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise Ext4Error(f"Image file does not exist: {path}") from exc
    except OSError as exc:
        raise Ext4Error(
            f"Cannot safely open ext4 image {path}: {exc.strerror}"
        ) from exc
    try:
        info = os.fstat(fd)
        if stat.S_ISLNK(info.st_mode):
            raise Ext4Error(f"Refusing to verify symlink image path: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise Ext4Error(
                f"Refusing non-regular image path (must be ordinary file): {path}"
            )
        image = Ext4Input(path, fd, info)
        image.check_unchanged()
        yield image
        image.check_unchanged()
    finally:
        os.close(fd)
