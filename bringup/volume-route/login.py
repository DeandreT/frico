# SPDX-License-Identifier: MIT
"""Resolve only the current PAM worker. Environment values are cross-checks."""

from collections.abc import Callable, Generator, MutableMapping
from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import re
import stat
from typing import cast


class Failure(ValueError):
    def __init__(self, operation: str, number: int | None = None) -> None:
        super().__init__(operation)
        self.operation = operation
        self.number = number


@contextmanager
def operation(name: str) -> Generator[None, None, None]:
    try:
        yield
    except OSError as exc:
        raise Failure(name, exc.errno) from exc
    except (AttributeError, UnicodeError) as exc:
        raise Failure(name) from exc


def check(ok: object, field: str) -> None:
    if not ok:
        raise Failure(field)


class Login:
    def __init__(self) -> None:
        with operation("local.libsystemd"):
            self.sd = c.CDLL("libsystemd.so.0")
        with operation("local.libc"):
            self.free = c.CDLL(None).free
        self.free.argtypes = [c.c_void_p]
        self.free.restype = None

    def get(self, name: str, sid: str | None = None) -> int | str:
        caller = name == "sd_pid_get_session"
        check(caller == (sid is None), name)
        arg = 0 if sid is None else sid.encode("ascii")
        with operation(name):
            fn = getattr(self.sd, name)
        if name.startswith("sd_session_is_"):
            rc = cast(int, fn(arg))
            if rc < 0:
                raise Failure(name, -rc)
            return rc
        if name in ("sd_session_get_uid", "sd_session_get_vt"):
            out = c.c_uint()
        else:
            out = c.c_char_p()
        rc = fn(arg, c.byref(out))
        if rc < 0:
            raise Failure(name, -rc)
        check(rc == 0, name)
        if isinstance(out, c.c_uint):
            return out.value
        try:
            value = out.value
            if not value:
                raise Failure(name)
            with operation(name):
                return value.decode("ascii")
        finally:
            self.free(out)


CAP_FIELDS = ("CapEff", "CapPrm", "CapAmb", "CapInh", "CapBnd")


def capability_snapshot(phase: str, report: Callable[..., None]) -> dict[str, str]:
    with operation("local.proc_status"):
        lines = Path("/proc/self/status").read_bytes().splitlines()
    fields: dict[str, str] = {}
    for field in CAP_FIELDS:
        key = field.encode("ascii")
        rows = [row for row in lines if row.startswith(key + b":")]
        value = "missing" if not rows else "malformed"
        if len(rows) == 1:
            match = re.fullmatch(key + rb":[ \t]+([0-9a-fA-F]{16})", rows[0])
            if match:
                value = match[1].decode("ascii").lower()
        fields[field] = value
    report("capabilities", phase, *(f"{key}={value}" for key, value in fields.items()))
    for key, value in fields.items():
        if value in ("missing", "malformed"):
            raise Failure(f"local.{key}.{value}")
    return fields


def drop_worker_caps() -> None:
    """Apply only an empty set to this single-threaded worker before any child."""
    with operation("local.libcap"):
        lib = c.CDLL("libcap.so.2", use_errno=True)
        lib.cap_init.argtypes = []
        lib.cap_init.restype = c.c_void_p
        lib.cap_set_proc.argtypes = [c.c_void_p]
        lib.cap_set_proc.restype = c.c_int
        lib.cap_free.argtypes = [c.c_void_p]
        lib.cap_free.restype = c.c_int
    empty = lib.cap_init()
    if not empty:
        raise Failure("local.cap_init", c.get_errno())
    try:
        if lib.cap_set_proc(empty) != 0:
            raise Failure("local.cap_set_proc", c.get_errno())
    finally:
        lib.cap_free(empty)


def local(initial: bool, report: Callable[..., None]) -> None:
    with operation("local.uid"):
        check(os.getuid() == os.geteuid() == 1000, "local.uid")
    with operation("local.ttyname"):
        check(os.ttyname(0) == "/dev/tty1", "local.ttyname")
    with operation("local.foreground"):
        check(
            Path("/sys/class/tty/tty0/active").read_text() == "tty1\n",
            "local.foreground",
        )
    caps = capability_snapshot("entry" if initial else "recheck", report)
    # The bounding set is a ceiling, not an active grant. Never change it.
    if initial and any(int(caps[key], 16) for key in CAP_FIELDS[:-1]):
        drop_worker_caps()
        caps = capability_snapshot("after-drop", report)
    for field in CAP_FIELDS[:-1]:
        check(int(caps[field], 16) == 0, f"local.{field}.nonzero")
    runtime = Path("/run/user/1000")
    with operation("local.runtime_lstat"):
        info = runtime.lstat()
    with operation("local.runtime_resolve"):
        check(runtime.resolve(strict=True) == runtime, "local.runtime_resolve")
    check(stat.S_ISDIR(info.st_mode), "local.runtime_type")
    check(info.st_uid == 1000, "local.runtime_owner")
    check(stat.S_IMODE(info.st_mode) == 0o700, "local.runtime_mode")
    with operation("local.runtime_access"):
        check(os.access(runtime, os.R_OK | os.W_OK | os.X_OK), "local.runtime_access")


def validate(
    login: Login,
    env: MutableMapping[str, str],
    original: str | None = None,
    *,
    report: Callable[..., None],
) -> str:
    local(original is None, report)
    sid = login.get("sd_pid_get_session")
    if not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", sid):
        raise Failure("sd_pid_get_session")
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
        name = "sd_session_" + field
        check(login.get(name, sid) == expected, name)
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
