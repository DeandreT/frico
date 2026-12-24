# SPDX-License-Identifier: MIT
"""Descriptor-based access to explicitly named offline image files (Linux)."""

import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path


class ImageError(ValueError):
    """An input, image, or destination violates the diagnostics image contract."""


REPO = Path(__file__).resolve().parents[2]
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextmanager
def parent_directory(path, *, output=False):
    """Walk from / without following symlinks and retain the parent descriptor."""
    path = Path(path)
    if output and not path.is_absolute():
        raise ImageError("output path must be absolute")
    path = path.absolute()
    if ".." in path.parts or path == Path("/") or path.anchor != "/":
        raise ImageError("path must name a file or directory without '..'")
    if output and path.is_relative_to(REPO):
        raise ImageError("output must be outside the repository")

    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            if output and os.path.lexists(f"/proc/self/fd/{fd}/.git"):
                raise ImageError("output must be outside Git worktrees")
        if output:
            owner = os.fstat(fd)
            if owner.st_uid != os.geteuid() or stat.S_IMODE(owner.st_mode) != 0o700:
                raise ImageError("output parent must be caller-owned with mode 0700")
        yield fd, path.name
    finally:
        os.close(fd)


def read_descriptor(fd, limit, label):
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
        raise ImageError(f"{label}: expected a nonempty regular file of at most {limit} bytes")
    with open(f"/proc/self/fd/{fd}", "rb") as stream:
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    before_stamp = (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    after_stamp = (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    if len(data) != before.st_size or before_stamp != after_stamp:
        raise ImageError(f"{label}: file changed during read")
    return data


def read_file(path, limit, label):
    with parent_directory(path) as (parent, name):
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            return read_descriptor(fd, limit, label)
        finally:
            os.close(fd)


def write_fresh(path, data, check):
    """Publish a complete, checked file atomically, without replacing anything."""
    with parent_directory(path, output=True) as (parent, name):
        if os.path.lexists(f"/proc/self/fd/{parent}/{name}"):
            raise ImageError("output already exists")
        temp = ".frico-" + secrets.token_hex(16)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(temp, flags, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                result = check(read_descriptor(stream.fileno(), len(data), "output readback"))
            os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=parent)
        os.fsync(parent)
        return result


def write_extracted(path, files):
    """Write fixed-name payloads to a caller-owned, newly created private directory."""
    with parent_directory(path, output=True) as (parent, name):
        os.mkdir(name, 0o700, dir_fd=parent)
        made = []
        fd = None
        try:
            fd = os.open(name, DIR_FLAGS, dir_fd=parent)
            os.fchmod(fd, 0o700)
            for filename, data in files.items():
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                output = os.open(filename, flags, 0o600, dir_fd=fd)
                made.append(filename)
                with os.fdopen(output, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
        except OSError:
            for filename in made:
                os.unlink(filename, dir_fd=fd)
            os.rmdir(name, dir_fd=parent)
            raise
        finally:
            if fd is not None:
                os.close(fd)
