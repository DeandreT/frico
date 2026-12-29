# SPDX-License-Identifier: MIT
"""One fixed receipt in the installed trial's root-controlled overlay."""

import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import time

from association import check, identity
from state_spec import MAX_SPEC, parse

NAME = ".frico-late-return-v1"
FORMAT = struct.Struct(">4s32s16sQ4s")
TTL = 24 * 3600


def mount(path: str) -> str:
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        check(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022)
        info = Path(f"/proc/self/fdinfo/{fd}").read_text()
        numbers: list[str] = re.findall(r"^mnt_id:\s*(\d+)$", info, re.MULTILINE)
        (number,) = numbers
        return number
    finally:
        os.close(fd)


def read(path: Path, mode: int, parent: str, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        check(st.st_mode == stat.S_IFREG | mode and st.st_nlink == 1)
        check(st.st_uid == st.st_gid == 0 and st.st_size <= limit)
        info = Path(f"/proc/self/fdinfo/{fd}").read_text()
        check(re.findall(r"^mnt_id:\s*(\d+)$", info, re.MULTILINE) == [parent])
        data = os.read(fd, limit + 1)
        check(len(data) == st.st_size)
        return data
    finally:
        os.close(fd)


def state(pair: str, pin: str) -> bytes:
    root, run = mount("/"), mount("/run")
    check(mount("/var") == root)
    with open("/proc/self/mountinfo", "rb") as stream:
        data = stream.read(1048577)
    check(len(data) <= 1048576)
    rows = {r[0]: r for r in map(str.split, os.fsdecode(data).splitlines())}
    for key, path, kind in ((root, "/", "overlay"), (run, "/run", "tmpfs")):
        row = rows[key]
        check(row[3:5] == ["/", path] and row[-3] == kind and "rw" in row[5].split(","))
    check("upperdir=/ram/upper" in rows[root][-1].split(","))
    raw = read(Path("/run/frico-state.spec"), 0o400, run, MAX_SPEC)
    check(parse(raw).prefix is not None and hashlib.sha256(raw).hexdigest() == pin)
    return hashlib.sha256(bytes.fromhex(identity(pair)) + raw).digest()


def valid(result: bytes) -> bool:
    return len(result) == 4 and all(
        (phase == status == 0) or (1 <= phase <= 3 and status > 0)
        for phase, status in zip(result[::2], result[1::2], strict=True)
    )


def store(path: Path, key: bytes, boot: bytes, result: bytes) -> None:
    check(valid(result) and any(result))
    body = FORMAT.pack(b"FLR1", key, boot, int(time.time()), result)
    with path.open("xb") as output:
        output.write(body + hashlib.sha256(body).digest())
        output.flush()
        os.fsync(output.fileno())


def consume(path: Path, key: bytes, boot: bytes) -> bytes:
    data = read(path, 0o600, mount(str(path.parent)), FORMAT.size + 32)
    body = data[:-32]
    check(len(body) == FORMAT.size and hashlib.sha256(body).digest() == data[-32:])
    tag, binding, previous, created, result = FORMAT.unpack(body)
    check(tag == b"FLR1" and binding == key and previous != boot and any(previous))
    check(valid(result) and any(result))
    age = int(time.time()) - created
    check(age >= 0)
    path.unlink()
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    check(age <= TTL)
    return bytes(result)
