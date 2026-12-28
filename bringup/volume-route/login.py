# SPDX-License-Identifier: MIT
"""Resolve only the current PAM worker. Environment values are cross-checks."""

from collections.abc import MutableMapping
import ctypes as c
import os
from pathlib import Path
import re
import stat


def check(ok: object, field: str) -> None:
    if not ok:
        raise ValueError(field)


class Login:
    def __init__(self) -> None:
        self.sd = c.CDLL("libsystemd.so.0")
        self.free = c.CDLL(None).free
        self.free.argtypes = [c.c_void_p]
        self.free.restype = None

    def get(self, name: str, sid: str | None = None) -> int | str:
        caller = name == "sd_pid_get_session"
        check(caller == (sid is None), name)
        arg = 0 if caller else sid.encode("ascii")
        fn = getattr(self.sd, name)
        if name.startswith("sd_session_is_"):
            rc = fn(arg)
            if rc < 0:
                raise OSError(-rc, name)
            return rc
        if name in ("sd_session_get_uid", "sd_session_get_vt"):
            out = c.c_uint()
        else:
            out = c.c_char_p()
        rc = fn(arg, c.byref(out))
        if rc < 0:
            raise OSError(-rc, name)
        check(rc == 0, name)
        if isinstance(out, c.c_uint):
            return out.value
        try:
            check(bool(out.value), name)
            return out.value.decode("ascii")
        finally:
            self.free(out)


def local() -> None:
    check(os.getuid() == os.geteuid() == 1000, "credentials")
    check(os.ttyname(0) == "/dev/tty1", "stdin")
    check(Path("/sys/class/tty/tty0/active").read_text() == "tty1\n", "foreground")
    caps = Path("/proc/self/status").read_text()
    for field in ("CapEff", "CapPrm", "CapAmb"):
        check(re.search(rf"^{field}:\s+0+$", caps, re.MULTILINE), field)
    runtime = Path("/run/user/1000")
    info = runtime.lstat()
    check(
        runtime.resolve(strict=True) == runtime
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == 1000
        and stat.S_IMODE(info.st_mode) == 0o700
        and os.access(runtime, os.R_OK | os.W_OK | os.X_OK),
        "runtime",
    )


def validate(
    login: Login, env: MutableMapping[str, str], original: str | None = None
) -> str:
    local()
    sid = login.get("sd_pid_get_session")
    if not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", sid):
        raise ValueError("caller")
    check(original is None or sid == original, "session-changed")
    for field, expected in (
        ("is_active", 1),
        ("is_remote", 0),
        ("get_uid", 1000),
        ("get_vt", 1),
        ("get_tty", "tty1"),
        ("get_class", "user"),
        ("get_seat", "seat0"),
        ("get_type", "tty"),
    ):
        check(login.get("sd_session_" + field, sid) == expected, field)
    values = {
        "XDG_SESSION_ID": sid,
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "XDG_SESSION_TYPE": "tty",
        "XDG_SESSION_CLASS": "user",
        "XDG_SEAT": "seat0",
        "XDG_VTNR": "1",
    }
    for key, value in values.items():
        check(env.get(key, value) == value, key)
    check(login.get("sd_pid_get_session") == sid, "caller-changed")
    if original is None:
        env.update(values)
    return sid
