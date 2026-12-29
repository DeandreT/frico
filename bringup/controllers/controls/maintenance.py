# SPDX-License-Identifier: MIT
"""Unstaged, fixed-destination login1 request. No action on import."""

from collections.abc import Callable
import ctypes as c
import os
from pathlib import Path
from threading import Event, Lock
from typing import Literal, NamedTuple

_MANAGER = (
    b"org.freedesktop.login1",
    b"/org/freedesktop/login1",
    b"org.freedesktop.login1.Manager",
)
_INFINITY = (1 << 64) - 1
_busy = Lock()
Selection = Literal["empty", "bootloader", "other", "unknown"]


class Result(NamedTuple):
    request: Literal[
        "busy",
        "cancelled",
        "blocked",
        "unavailable",
        "setter-refused",
        "setter-uncertain",
        "stopped",
        "reboot-refused",
        "reboot-uncertain",
        "accepted",
    ]
    selection: Selection = "unknown"


class _Refused(OSError):
    """Explicit refusal, distinct from a lost D-Bus reply."""


class _Error(c.Structure):
    _fields_ = [("name", c.c_char_p), ("message", c.c_char_p), ("need_free", c.c_int)]


def _controls_context() -> bool:
    """Limit accidental invocation outside the selected unprivileged service."""
    return (
        os.getuid() == os.geteuid() == 1000
        and "NoNewPrivs:\t1" in Path("/proc/self/status").read_text().splitlines()
        and any(
            line.startswith("0::/user.slice/user-1000.slice/user@1000.service/")
            and line.endswith("/frico-pico-controls.service")
            for line in Path("/proc/self/cgroup").read_text().splitlines()
        )
    )


class _Login1:
    def __init__(self) -> None:
        self.sd = c.CDLL("libsystemd.so.0")
        self.bus = c.c_void_p()
        if self.sd.sd_bus_open_system(c.byref(self.bus)) < 0:
            raise OSError

    def close(self) -> None:
        self.sd.sd_bus_close_unref(self.bus)

    def ready(self) -> bool:
        return bool(
            self.sd.sd_bus_get_allow_interactive_authorization(self.bus) == 0
            and self.sd.sd_bus_set_method_call_timeout(self.bus, c.c_uint64(3_000_000))
            >= 0
        )

    def _read(self, name: bytes, signature: bytes = b"s") -> tuple[bytes | int, ...]:
        reply = c.c_void_p()
        try:
            if name in (b"CanRebootParameter", b"CanReboot"):
                rc = self.sd.sd_bus_call_method(
                    self.bus, *_MANAGER, name, None, c.byref(reply), b""
                )
            else:
                rc = self.sd.sd_bus_get_property(
                    self.bus, *_MANAGER, name, None, c.byref(reply), signature
                )
            if rc < 0:
                raise OSError
            values = {
                b"s": (c.c_char_p(),),
                b"b": (c.c_int(),),
                b"t": (c.c_uint64(),),
                b"(st)": (c.c_char_p(), c.c_uint64()),
            }[signature]
            if (
                self.sd.sd_bus_message_read(
                    reply, signature, *(c.byref(v) for v in values)
                )
                != 1
                or self.sd.sd_bus_message_at_end(reply, 0) != 1
            ):
                raise OSError
            out = tuple(v.value for v in values)
            if None in out:
                raise OSError
            return tuple(x for x in out if x is not None)
        finally:
            self.sd.sd_bus_message_unref(reply)

    def clear_to_request(self) -> bool:
        # A normal delay inhibitor is handled by logind. Do not skip it.
        return (
            self._read(b"CanRebootParameter") == (b"yes",)
            and self._read(b"CanReboot") == (b"yes",)
            and self._read(b"RebootToFirmwareSetup", b"b") == (0,)
            and self._read(b"RebootToBootLoaderEntry") == (b"",)
            and self._read(b"RebootToBootLoaderMenu", b"t") == (_INFINITY,)
            and all(
                b"shutdown" not in bytes(self._read(prop)[0]).split(b":")
                for prop in (b"BlockInhibited", b"BlockWeakInhibited")
            )
            and self._read(b"PreparingForSleep", b"b") == (0,)
            and self._read(b"PreparingForShutdown", b"b") == (0,)
            and self._read(b"ScheduledShutdown", b"(st)")
            in ((b"", 0), (b"", _INFINITY))
        )

    def selection(self) -> Selection:
        (value,) = self._read(b"RebootParameter")
        if value == b"":
            return "empty"
        return "bootloader" if value == b"bootloader" else "other"

    def _send(self, *, reboot: bool) -> None:
        error, reply = _Error(), c.c_void_p()
        try:
            method, signature, argument = (
                (b"Reboot", b"b", 0)
                if reboot
                else (b"SetRebootParameter", b"s", b"bootloader")
            )
            rc = self.sd.sd_bus_call_method(
                self.bus,
                *_MANAGER,
                method,
                c.byref(error),
                c.byref(reply),
                signature,
                argument,
            )
            if rc < 0:
                if error.name in (
                    b"org.freedesktop.DBus.Error.AccessDenied",
                    b"org.freedesktop.DBus.Error.InteractiveAuthorizationRequired",
                    b"org.freedesktop.login1.OperationInProgress",
                ):
                    raise _Refused
                raise OSError
            if self.sd.sd_bus_message_at_end(reply, 1) != 1:
                raise OSError
        finally:
            self.sd.sd_bus_error_free(c.byref(error))
            self.sd.sd_bus_message_unref(reply)


def _snapshot(api: _Login1) -> Selection:
    try:
        return api.selection()
    except OSError:
        return "unknown"


def _request(api: _Login1, confirm: Callable[[], bool], cancelled: Event) -> Result:
    if not api.ready() or not api.clear_to_request():
        return Result("blocked")
    current = api.selection()
    if current != "empty":
        return Result("blocked", current)
    if cancelled.is_set() or confirm() is not True or cancelled.is_set():
        return Result("cancelled")
    if not api.clear_to_request():
        return Result("blocked")
    current = api.selection()
    if current != "empty":
        return Result("blocked", current)
    # Last cancellation point. There is no owner or compare-and-clear API.
    if cancelled.is_set():
        return Result("cancelled")
    try:
        api._send(reboot=False)
    except _Refused:
        return Result("setter-refused", _snapshot(api))
    except OSError:
        return Result("setter-uncertain", _snapshot(api))
    try:
        ready = api.clear_to_request()
    except OSError:
        ready = False
    current = _snapshot(api)
    if not ready or current != "bootloader":
        return Result("stopped", current)
    try:
        api._send(reboot=True)
    except _Refused:
        return Result("reboot-refused", _snapshot(api))
    except OSError:
        return Result("reboot-uncertain", _snapshot(api))
    return Result("accepted", current)


def request_bootloader(*, confirm: Callable[[], bool], cancelled: Event) -> Result:
    """Call off the UI thread with a fresh explicit final confirmation callback."""
    if cancelled.is_set():
        return Result("cancelled")
    if not _busy.acquire(blocking=False):
        return Result("busy")
    try:
        if not _controls_context():
            return Result("unavailable")
        api = _Login1()
        try:
            return _request(api, confirm, cancelled)
        finally:
            api.close()
    except (OSError, AttributeError):
        return Result("unavailable")
    finally:
        _busy.release()
