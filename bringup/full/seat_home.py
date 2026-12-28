# SPDX-License-Identifier: MIT
"""Check the disposable Frame guest's whole-device ext4 checkpoint."""

import ctypes
import os
from pathlib import Path
import pwd
import re
import stat

DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _read(path: str, limit: int = 4096) -> bytes:
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or not data.endswith(b"\n") or b"\0" in data:
        raise ValueError
    return data


def _mount_id(fd: int) -> bytes:
    rows = _read(f"/proc/self/fdinfo/{fd}").splitlines()
    (field,) = [line for line in rows if line.startswith(b"mnt_id:")]
    if not re.fullmatch(rb"mnt_id:[ \t]+[1-9][0-9]{0,19}", field):
        raise ValueError
    return field.split()[1]


def _mount(visible: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    data = _read("/proc/self/mountinfo", 1024 * 1024)
    (row,) = (
        line for line in data.splitlines() if line.split(None, 1)[:1] == [visible]
    )
    fields = row.split()
    if (
        len(fields) < 10
        or not fields[1].isdigit()
        or fields.index(b"-", 6) != len(fields) - 4
    ):
        raise ValueError
    return fields[4], fields[3], fields[-3], fields[2]


def _magic(fd: int) -> int:
    # Linux AArch64 struct statfs starts with a native long f_type.
    buf = (ctypes.c_long * 32)()
    if ctypes.CDLL(None).fstatfs(fd, ctypes.byref(buf)) != 0:
        raise OSError
    return int(buf[0])


def check_home() -> bool:
    """Emit only fixed check names, including the first failed check."""
    passed: list[str] = []
    step = "target"
    try:
        target = os.stat("/dev/vda")
        if not stat.S_ISBLK(target.st_mode):
            raise ValueError
        dev = target.st_rdev
        number = f"{os.major(dev)}:{os.minor(dev)}"
        event = _read(f"/sys/dev/block/{number}/uevent").splitlines()
        if b"DEVTYPE=disk" not in event or b"DEVNAME=vda" not in event:
            raise ValueError
        passed.append(step)
        step = "account"
        account = pwd.getpwuid(1000)
        if account.pw_name != "steamos" or account.pw_dir != "/home/steamos":
            raise ValueError
        passed.append(step)
        step = "home-open"
        home = os.open("/home", DIRECTORY)
        try:
            passed.append(step)
            step = "home-id"
            visible = _mount_id(home)
            passed.append(step)
            step = "mount-row"
            point, root, kind, device = _mount(visible)
            passed.append(step)
            for step, actual, expected in (
                ("mountpoint", point, b"/home"),
                ("root", root, b"/"),
                ("type", kind, b"ext4"),
                ("device", device, number.encode()),
            ):
                if actual != expected:
                    raise ValueError
                passed.append(step)
            step = "home-device"
            if os.fstat(home).st_dev != dev:
                raise ValueError
            passed.append(step)
            step = "magic"
            if _magic(home) != 0xEF53:
                raise ValueError
            passed.append(step)
            step = "user-open"
            user = os.open("steamos", DIRECTORY, dir_fd=home)
            try:
                passed.append(step)
                step = "user-owner"
                info = os.fstat(user)
                if info.st_uid != 1000:
                    raise ValueError
                passed.append(step)
                step = "user-device"
                if info.st_dev != dev or _mount_id(user) != visible:
                    raise ValueError
                passed.append(step)
            finally:
                os.close(user)
        finally:
            os.close(home)
    except (OSError, ValueError, KeyError):
        print("seat-home failed=" + step, "passed=" + ",".join(passed), flush=True)
        return False
    print("seat-home ok", "passed=" + ",".join(passed), flush=True)
    return True


if __name__ == "__main__":
    raise SystemExit(0 if check_home() else 1)
