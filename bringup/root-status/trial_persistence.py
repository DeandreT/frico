#!/usr/bin/python3 -IB
# SPDX-License-Identifier: MIT
"""Once per installed trial boot, independent of the serial responder."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).parent))
from state_spec import MAX_SPEC, parse

TRIAL = "@TRIAL@"
MARK = ".frico-trial-persistence-v1"
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
NEW = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("invalid persistence evidence")


def mount_id(fd: int) -> str:
    info = Path(f"/proc/self/fdinfo/{fd}").read_text()
    numbers: list[str] = re.findall(r"^mnt_id:\s*([0-9]+)$", info, re.MULTILINE)
    (number,) = numbers
    return number


def mounts(home: int, source: int, var: int, root: int, run: int) -> None:
    require(os.path.samestat(os.fstat(home), os.fstat(source)))
    require(mount_id(var) == mount_id(root))
    with open("/proc/self/mountinfo", "rb") as stream:
        data = stream.read(1048577)
    require(len(data) <= 1048576)
    rows = {row[0]: row for row in map(str.split, os.fsdecode(data).splitlines())}
    for fd, path, base, kind in (
        (home, "/home", "/home", "ext4"),
        (source, "/run/frico-home", "/home", "ext4"),
        (root, "/", "/", "overlay"),
        (run, "/run", "/", "tmpfs"),
    ):
        row = rows[mount_id(fd)]
        require(row[3:5] == [base, path] and row[-3] == kind)
        require("rw" in row[5].split(","))
        if fd == root:
            require("upperdir=/ram/upper" in row[-1].split(","))


def read(directory: int, name: str, uid: int, mode: int = 0o600) -> bytes:
    fd = os.open(name, READ, dir_fd=directory)
    try:
        st = os.fstat(fd)
        require(mount_id(fd) == mount_id(directory))
        require(st.st_mode == stat.S_IFREG | mode and st.st_nlink == 1)
        require(st.st_uid == st.st_gid == uid and st.st_size <= MAX_SPEC)
        value = os.read(fd, MAX_SPEC + 1)
        require(len(value) == st.st_size)
        return value
    finally:
        os.close(fd)


def sync_write(fd: int, value: bytes) -> None:
    require(os.write(fd, value) == len(value))
    os.fsync(fd)


def as_user(home: int, value: bytes, new_fd: int | None = None) -> None:
    # /home is root-controlled. Only the exclusive new inode is handed to UID 1000.
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setgid(1000)
            os.setuid(1000)
            if new_fd is not None:
                sync_write(new_fd, value)
            require(read(home, MARK, 1000) == value)
        except (OSError, ValueError):
            os._exit(1)
        os._exit(0)
    require(os.waitpid(child, 0)[1] == 0)


def exists(directory: int) -> bool:
    try:
        os.stat(MARK, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def probe(home: int, var: int, spec: bytes, boot: str) -> bytes:
    require(
        parse(spec).prefix is not None and bool(re.fullmatch("[0-9a-f]{32}", TRIAL))
    )
    prefix = f"FRICO_TRIAL_V1 {TRIAL} {hashlib.sha256(spec).hexdigest()} ".encode()
    current = prefix + UUID(boot).hex.encode() + b"\n"
    if not exists(var):
        require(not exists(home))
        fd = os.open(MARK, NEW, 0o600, dir_fd=home)
        try:
            os.fchown(fd, 1000, 1000)
            as_user(home, current, fd)
        finally:
            os.close(fd)
        os.fsync(home)
        fd = os.open(MARK, NEW, 0o600, dir_fd=var)
        try:
            sync_write(fd, current)
        finally:
            os.close(fd)
        os.fsync(var)
        return b"written\n"

    previous = read(var, MARK, 0)
    require(previous.startswith(prefix))
    require(bool(re.fullmatch(rb"[0-9a-f]{32}\n", previous[len(prefix) :])))
    as_user(home, previous)
    require(previous != current)
    for directory, uid in ((home, 1000), (var, 0)):
        require(read(directory, MARK, uid) == previous)
    for directory in (home, var):
        os.unlink(MARK, dir_fd=directory)
        os.fsync(directory)
    return b"verified\n"


def main() -> None:
    with ExitStack() as stack:

        def directory(path: str) -> int:
            fd = os.open(path, READ | os.O_DIRECTORY)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            require(st.st_uid == 0 and not st.st_mode & 0o022)
            return fd

        run = directory("/run")
        result = os.open("frico-trial-persistence", NEW, 0o600, dir_fd=run)
        stack.callback(os.close, result)
        try:
            spec = read(run, "frico-state.spec", 0, 0o400)
            home, var = directory("/home"), directory("/var")
            mounts(home, directory("/run/frico-home"), var, directory("/"), run)
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            outcome = probe(home, var, spec, boot)
        except (OSError, ValueError, KeyError, IndexError):
            os.write(result, b"failed\n")
            raise SystemExit(1) from None
        require(os.write(result, outcome) == len(outcome))


if __name__ == "__main__":
    main()
