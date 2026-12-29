# SPDX-License-Identifier: MIT
"""Query the full OS on the Phoenix root port after feed() has returned."""

import argparse
from collections.abc import Callable, Generator
from contextlib import contextmanager
import json
import os
import re
import secrets
import select
import termios
import time
import tty
from typing import Any, Literal, NotRequired, TypedDict


@contextmanager
def _raw(fd: int) -> Generator[None, None, None]:
    original = termios.tcgetattr(fd) if os.isatty(fd) else None
    blocking = os.get_blocking(fd)
    try:
        if original is not None:
            tty.setraw(fd, termios.TCSANOW)
        os.set_blocking(fd, False)
        yield
    finally:
        os.set_blocking(fd, blocking)
        if original is not None:
            termios.tcsetattr(fd, termios.TCSANOW, original)


def _send(fd: int, data: bytes, deadline: float) -> None:
    while data:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([], [fd], [], left)[1]:
            raise TimeoutError("Phoenix write timed out")
        written = os.write(fd, data)
        if not written:
            raise OSError("Phoenix disconnected")
        data = data[written:]


def _query(
    fd: int,
    timeout: float,
    request_reboot: bool,
    kind: bytes = b"STATUS",
    *,
    strict: bool = False,
    discover: bool = True,
    before_return: Callable[[], None] | None = None,
) -> str:
    token = secrets.token_hex(8).encode("ascii")
    trial = kind == b"STATUS_BOOTLOADER"
    discovery = strict and discover and kind == b"STATUS" and not request_reboot
    pending: list[bytes] = []
    prefix = b"FRICO_OS_BOOTLOADER_V1 " if trial else b"FRICO_OS_V1 "
    response = re.compile(
        prefix + (rb"([0-9a-f]{16})" if discovery else token) + rb" pid1=systemd state="
        rb"(initializing|starting|running|degraded|maintenance|stopping|offline)"
    )
    if not trial and kind != b"STATUS":
        response = re.compile(b"FRICO_" + kind + b"_V1 " + token + rb" ([a-z0-9? /-]+)")
    absolute_reply = kind in (
        b"PSI",
        b"TRACKING2",
        b"TRACKING3",
        b"STOCK",
        b"STOCK2",
        b"XCPU",
    )
    deadline = time.monotonic() + timeout
    retry = 0
    line = bytearray()
    with _raw(fd):
        while (now := time.monotonic()) < deadline:
            if now >= retry:
                if discovery:
                    if pending:
                        token = secrets.token_hex(8).encode("ascii")
                    pending.append(token)
                # Finish any stale partial line on a re-opened transport.
                request = b"\nFRICO_OS_" + kind + b" " + token + b"\n"
                if kind == b"PANEL":
                    # Legacy responders silently ignore this line. One send,
                    # one journal query and one reply under the same deadline.
                    request = b"\nFRICO_OS_PANEL_REASON " + token + request
                _send(fd, request, deadline)
                retry = now + (1 if kind in (b"STATUS", b"STATUS_BOOTLOADER") else 12)
                # Keep initial status discovery while the service starts.
                # In strict mode every subsequent query is single-shot.
                if (
                    (strict and not discovery)
                    or kind.startswith(b"PAIR_")
                    or kind in (b"TURNIP", b"STEAMVR", b"POWER", b"VKD3D", b"DXVK")
                ):
                    retry = deadline
                if absolute_reply:
                    now = time.monotonic()
            left = min(deadline, retry) - now
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                continue
            if absolute_reply and time.monotonic() >= deadline:
                break
            data = os.read(fd, 512)
            if not data:
                raise OSError("Phoenix disconnected")
            for index, byte in enumerate(data):
                if byte == 10:
                    match = response.fullmatch(bytes(line))
                    line.clear()
                    if strict and not match:
                        raise ValueError("unexpected trial reply")
                    if match:
                        value = match[2 if discovery else 1]
                        if (
                            strict
                            and kind in (b"STATUS", b"STATUS_BOOTLOADER")
                            and value in (b"maintenance", b"stopping", b"offline")
                        ):
                            raise ValueError("systemd is not starting or running")
                        if discovery:
                            # Startup TCSAFLUSH can discard a prefix of requests.
                            # After the first reply, stop sending and consume the
                            # remaining synchronous replies in order before LOGIN.
                            if retry != deadline and match[1] in pending:
                                del pending[: pending.index(match[1])]
                                retry = deadline
                            if pending.pop(0) != match[1]:
                                raise ValueError("unexpected discovery reply")
                            if pending:
                                continue
                        if strict and index != len(data) - 1:
                            raise ValueError("unexpected trial reply")
                        if request_reboot:
                            command = (
                                b"FRICO_OS_REBOOT_BOOTLOADER "
                                if trial
                                else b"FRICO_OS_REBOOT_NORMAL "
                            )
                            if before_return is not None:
                                before_return()
                            _send(fd, command + token + b"\n", deadline)
                        if absolute_reply and time.monotonic() >= deadline:
                            raise TimeoutError(f"late {kind.decode()} reply")
                        return str(value, "ascii")
                elif len(line) < 1024:
                    line.append(byte)
                else:
                    line[0] = 0
    raise TimeoutError("no matching Phoenix systemd status")


class StationUnavailable(RuntimeError):
    """The station explicitly reported unavailable."""


def hands(fd: int, *, strict: bool = False) -> dict[str, str]:
    text = _query(fd, 12, False, b"HANDS", strict=strict)
    if strict and text == "unavailable":
        raise StationUnavailable("PICO station unavailable; check the running driver")
    if not re.fullmatch(r"(connected|away|unknown) (connected|away|unknown)", text):
        if strict:
            raise ValueError("invalid station reply")
        raise RuntimeError("PICO station unavailable; check the running driver")
    left, right = text.split()
    return {"left": left, "right": right}


def pair_missing(fd: int, hand: str) -> str:
    if hand not in ("left", "right"):
        raise ValueError("expected left or right")
    state = hands(fd)[hand]
    if state != "unknown":
        return state
    print(
        "Wake both controllers first. A sleeping bond may be invisible on a new "
        "home. Listening can erase it even if pairing times out."
    )
    if input(f"Only for a known missing hand, type 'pair {hand}': ") != f"pair {hand}":
        return "cancelled"
    print(
        f"Allow 20 seconds to reconnect. After 25 seconds hold Trigger + Home "
        f"on the {hand} controller for 6 seconds. Keep the cable connected.",
        flush=True,
    )
    result = _query(fd, 112, False, b"PAIR_" + hand.upper().encode("ascii"))
    if result not in (
        "connected",
        "away",
        "paired",
        "busy",
        "refused",
        "noreply",
        "timeout",
        "stop-failed",
        "unavailable",
    ):
        raise RuntimeError("unexpected station reply")
    return result


def status(fd: int, timeout: float = 120, *, strict: bool = False) -> str:
    return _query(fd, timeout, False, strict=strict)


def status_once(fd: int, timeout: float = 30) -> str:
    """Verify a live service after a binary transfer without discovery retries."""
    return _query(fd, timeout, False, strict=True, discover=False)


def reboot(fd: int, timeout: float = 10) -> str:
    """Return the observed state before sending the normal reboot request."""
    return _query(fd, timeout, True)


def reboot_bootloader(
    fd: int, timeout: float = 10, *, before_return: Callable[[], None] | None = None
) -> str:
    """Request a trial return only after a matching opt-in status reply."""
    return _query(
        fd,
        timeout,
        True,
        b"STATUS_BOOTLOADER",
        strict=before_return is not None,
        before_return=before_return,
    )


_FIELDS = ("ActiveState", "SubState", "Result")
_VALID = (
    "active inactive failed activating deactivating reloading refreshing maintenance missing unknown",
    "running plugged tentative exited dead failed condition start-pre start start-post reload stop stop-post auto-restart auto-restart-queued stop-sigterm stop-sigkill final-sigterm final-sigkill cleaning unknown",
    "success resources protocol timeout exit-code signal core-dump watchdog start-limit-hit oom-kill exec-condition assert condition unknown",
)


def _summary(data: str, units: str, flags: str) -> dict[str, object]:
    *values, bits = data.split(" ")
    out: dict[str, object] = {}
    for key, value in zip(units.split(), values, strict=True):
        *fields, code = value.split("/")
        if code != "?" and (not code.isdecimal() or len(code) > 3 or int(code) > 255):
            raise ValueError("unexpected exit status")
        if any(v not in valid.split() for v, valid in zip(fields, _VALID, strict=True)):
            raise ValueError("unexpected service state")
        record: dict[str, object] = dict(zip(_FIELDS, fields, strict=True))
        if key not in ("adsp", "audiopd", "audio"):
            record["ExecMainStatus"] = None if code == "?" else int(code)
        out[key] = record
    for key, bit in zip(flags.split(), bits, strict=True):
        out[key] = {"0": False, "1": True, "?": None}[bit]
    return out


PSI_SECONDS = 0.5
PSI_TOTALS = ("cpu_some", "memory_some", "memory_full", "io_some", "io_full")


def psi(fd: int) -> dict[str, int] | None:
    data = _query(fd, PSI_SECONDS, False, b"PSI", strict=True)
    if data == "unavailable":
        return None
    words = data.split(" ")
    if len(words) != 7 or not all(
        re.fullmatch(r"0|[1-9][0-9]{0,19}", w) for w in words
    ):
        raise ValueError("invalid PSI fields")
    values = list(map(int, words))
    start, end, _, mem, mem_full, io, io_full = values
    if max(values) >= 2**64 or end < start or mem_full > mem or io_full > io:
        raise ValueError("inconsistent PSI snapshot")
    return dict(zip(("start_us", "end_us", *PSI_TOTALS), values, strict=True))


def power(
    fd: int, timeout: float = 10, *, strict: bool = False
) -> dict[str, int | str | None]:
    """Sample the battery and fan state once without starting any services."""
    data = _query(fd, timeout, False, b"POWER", strict=strict)
    match = re.fullmatch(
        r"(\?|[0-9]{1,3}) (charging|discharging|not-charging|full|\?) "
        r"(\?|-?[0-9]{1,4}) (\?|[0-9]{1,3}) (\?|[0-9]{1,5}) ([01?]{3})",
        data,
    )
    if not match:
        raise ValueError("invalid power reply")
    capacity, status, temp, duty, rpm, flags = match.groups()

    def reading(text: str, high: int, low: int = 0) -> int | None:
        if text == "?":
            return None
        if not low <= int(text) <= high:
            raise ValueError("invalid power reply")
        return int(text)

    if (rpm != "?" and flags != "001") or (duty != "?" and rpm == "?"):
        raise ValueError("invalid power reply")
    error, sleep, fresh = ({"0": False, "1": True, "?": None}[bit] for bit in flags)
    return {
        "capacity_percent": reading(capacity, 100),
        "status": None if status == "?" else status,
        "temp_decicelsius": reading(temp, 1500, -500),
        "fan_duty_percent": reading(duty, 100),
        "fan_rpm": reading(rpm, 65535),
        "fan_error": error,
        "fan_sleep": sleep,
        "fan_fresh": fresh,
    }


def login(fd: int, timeout: float = 30, *, strict: bool = False) -> dict[str, object]:
    """Observe the existing graphical login before probing user services."""
    return _summary(
        _query(fd, timeout, False, b"LOGIN", strict=strict),
        "sddm user_manager logind gamescope",
        "can_graphical sddm_session graphical_session graphical_active "
        "gamescope_notify_ready gamescope_main",
    )


_DISPLAY_MARKERS = [
    "main_abrt",
    "main_segv",
    "oom_kill",
    "start_limit",
    "assertion",
    "terminate",
    "openvr_init",
    "backend_create",
    "missing_extension",
    "device_lost",
    "vulkan_oom",
    "vulkan_init",
    "incompatible_driver",
    "vulkan_setup",
    "zink_device",
    "xwayland_failure",
    "wayland_display",
    "allocation_failure",
    "no_direct_display",
    "direct_surface_failure",
    "x11_io_abort",
    "controller_stream_failure",
    "steamvr_version_mismatch",
    "dummy_black_texture",
    "headless_commit",
    "queue_submit",
    "semaphore_counter",
    "wait_semaphores",
    "reset_command_buffer",
    "begin_command_buffer",
    "end_command_buffer",
    "x11_orderly_shutdown",
    "wait_frame_sync",
    "vulkan_composite",
    "allocate_memory",
    "create_image",
    "create_image_view",
    "xwayland_xwm_startup",
]


def display(fd: int, timeout: float = 30) -> dict[str, object]:
    """One strict, non-activating observation. Return only fixed fields."""
    data = _query(fd, timeout, False, b"DISPLAY", strict=True)
    parts = data.split(" ")
    if len(parts) != 24 or not re.fullmatch("[01?]{9}", parts[4]):
        raise ValueError("invalid display reply")
    units = "gamescope steamvr steam panel"
    out = _summary(
        " ".join(parts[:5]),
        units,
        "dsi_connected dsi_enabled native_mode bl_power_writable worn "
        "vrserver_live vrcompositor_live monado_mapped station_socket",
    )

    def numeric(v: str, limit: int = 2**64 - 1) -> int | None:
        if v == "?":
            return None
        if not re.fullmatch("[0-9]{1,20}", v) or int(v) > limit:
            raise ValueError("invalid display number")
        return int(v)

    out["bl_power"] = numeric(parts[5], 4)
    names = "worn_age_s mem_available_kib swap_total_kib swap_free_kib oom_kills"
    for name, token in zip(names.split(), parts[6:11], strict=True):
        out[name] = numeric(token)
    for unit, token in zip(units.split()[:3], parts[11:14], strict=True):
        record = out[unit]
        assert isinstance(record, dict)
        keys = "MainPID NRestarts ExecMainCode ExecMainStartTimestampMonotonic ExecMainExitTimestampMonotonic"
        for key, value, limit in zip(
            keys.split(),
            token.split("/"),
            (4194304, 2**32 - 1, 3, 2**64 - 1, 2**64 - 1),
            strict=True,
        ):
            record[key] = numeric(value, limit)
    scope, markers, abort, x11, xwayland, fatal, stamp, result = parts[14:22]
    index = numeric(fatal, 30)
    if (
        scope not in ("boot-tail", "empty", "unavailable")
        or not re.fullmatch("[1?]{38}", markers)
        or (scope == "unavailable" and "1" in markers)
        or (
            scope == "empty"
            and any(
                bit == "1" and i not in (18, 19, 21) for i, bit in enumerate(markers)
            )
        )
        or (scope != "boot-tail" and (abort, x11, xwayland) != ("?", "?", "?"))
        or (
            index is not None
            and (index not in (20, *range(22, 31)) or markers[index] != "1")
        )
        or (
            index is None
            and (stamp != "?" or markers[20] == "1" or "1" in markers[22:31])
        )
        or ((result != "?") != (index is not None and index >= 25))
        or (
            result != "?"
            and (
                not re.fullmatch("-?[0-9]{1,10}", result)
                or not -(2**31) <= int(result) < 2**31
            )
        )
        or (abort != "?" and markers[0] != "1")
        or (x11 != "?" and markers[20] != "1")
    ):
        raise ValueError("invalid display journal evidence")
    out["journal"] = scope
    out["signatures"] = [
        name for name, bit in zip(_DISPLAY_MARKERS, markers, strict=True) if bit == "1"
    ]
    out["main_abrt_us"] = numeric(abort)
    out["x11_io_abort_us"] = numeric(x11)
    out["xwayland_exit_us"] = numeric(xwayland)
    out["last_fatal"] = None if index is None else _DISPLAY_MARKERS[index]
    out["last_fatal_us"] = numeric(stamp)
    out["vk_result"] = None if result == "?" else int(result)
    for name, token in zip(
        ("gamescope_core", "xwayland_core"), parts[22:], strict=True
    ):
        pid, sig, stamp = token.split("/")
        if token == "?/?/?":
            out[name] = None
        elif (
            not numeric(pid, 4194304) or not numeric(sig, 64) or numeric(stamp) is None
        ):
            raise ValueError("invalid display crash metadata")
        else:
            out[name] = {"pid": int(pid), "signal": int(sig), "reported_us": int(stamp)}
    return out


_STARTUP = (
    "",
    "no_space",
    "xopen_display",
    "unable_open_display",
    "glx_visual",
    "repair",
    "unpack",
    "platform_rejection",
    "direct_enabled",
    "direct_surface",
    "hmd_swapchain",
    "no_direct_display",
    "surface_failed",
    "present_wait_failed",
    "startup_complete",
    "assert",
    "controller_stream_failed",
    "driver_load_failed",
    "pipe_connect_failed",
    "permission_denied",
)


def _startup(data: str) -> dict[str, object]:
    def integer(text: str, high: int = 2**64 - 1, low: int = 0) -> int:
        if not re.fullmatch("[0-9]{1,20}", text) or not low <= int(text) <= high:
            raise ValueError("invalid startup number")
        return int(text)

    def event(text: str) -> str:
        code = integer(text)
        if 1001 <= code <= 1999:
            return f"vr_init_{code - 1000}"
        if not 0 < code < len(_STARTUP):
            raise ValueError("unknown startup marker")
        return _STARTUP[code]

    out: dict[str, object] = {}

    def flags(text: str, names: str) -> None:
        if not re.fullmatch("[01?]+", text):
            raise ValueError("invalid startup flags")
        for name, bit in zip(names.split(), text, strict=True):
            out[name] = None if bit == "?" else bit == "1"

    parts = data.split(" ")
    files = parts[0] != "unavailable"
    if files:
        flags(parts[0], "primary_read primary_write render_read render_write")
        names = "vrstartup vrstartup_previous vrserver vrserver_previous vrcompositor vrcompositor_previous steam_output"
        for name, token in zip(names.split(), parts[1:8], strict=True):
            if token == "?":
                out[name] = None
                continue
            age, cut, *markers = token.split("/")
            if len(markers) > 6 or (integer(cut, 3) >= 2 and len(markers) != 6):
                raise ValueError("invalid log coverage")
            out[name] = {
                "age_s": None if age == "?" else integer(age, 2**32 - 1),
                "middle_skipped": bool(int(cut) & 1),
                "events_skipped": bool(int(cut) & 2),
                "events": [event(v) for v in markers],
            }
    parts = parts[8 if files else 1 :]
    out["file_probe"] = "available" if files else "unavailable"
    if parts == ["unavailable"]:
        return {**out, "system_probe": "unavailable"}
    if len(parts) != 13:
        raise ValueError("invalid startup reply")
    out["system_probe"] = "available"
    out["uptime_ms"] = None if parts[0] == "?" else integer(parts[0])
    if parts[1] == "?":
        out["xwayland"] = None
    else:
        bits, *procs = parts[1].split("/")
        flags(
            bits, "gamescope_native_vrclient compositor_primary_fd compositor_render_fd"
        )
        if len(procs) > 2:
            raise ValueError("unexpected Xwayland count")
        servers = []
        for proc in procs:
            pid, start = proc.split("-")
            servers.append(
                {"pid": integer(pid, 4194304, 1), "start_ms": integer(start)}
            )
        out["xwayland"] = servers
    kinds = ("other", "tmpfs", "btrfs", "overlay", "ext")
    for name, token in zip(("shm", "home", "tmp", "var"), parts[2:6], strict=True):
        if token == "?":
            out[name] = None
            continue
        kind, free, inodes = token.split("/")
        out[name] = {
            "type": kinds[integer(kind, 4)],
            "available_kib": integer(free),
            "free_inodes": None if inodes == "?" else integer(inodes),
        }
    if "-" in parts[6:11] and parts[6:11] != ["-"] * 5:
        raise ValueError("invalid core coverage")
    out["core_query"] = "unavailable" if parts[6] == "-" else "boot-tail"
    for name, token in zip(
        ("vrstartup", "vrserver", "vrcompositor", "steam", "steamwebhelper"),
        parts[6:11],
        strict=True,
    ):
        reports = []
        for report in [] if token in ("-", "?") else token.split("/"):
            pid, sig, stamp = report.split("-")
            reports.append(
                {
                    "pid": integer(pid, 4194304, 1),
                    "signal": integer(sig, 64, 1),
                    "reported_ms": integer(stamp),
                }
            )
        if len(reports) > 2:
            raise ValueError("invalid core count")
        out[name + "_core"] = reports
    sources = ("steam", "steamvr", "vrstartup", "vrserver", "vrcompositor")
    for key, token in zip(("journal_first", "journal_last"), parts[11:], strict=True):
        records = []
        for entry in [] if token in ("?", "0") else token.split("/"):
            src, code, stamp = entry.split("-")
            records.append(
                {
                    "source": sources[integer(src, 4)],
                    "event": event(code),
                    "ms": integer(stamp),
                }
            )
        if len(records) > 3:
            raise ValueError("invalid journal count")
        out[key] = None if token == "?" else records
    return out


def startup(fd: int, timeout: float = 4.5) -> dict[str, object]:
    return _startup(_query(fd, timeout, False, b"STARTUP", strict=True))


def startup2(fd: int, timeout: float = 4.5) -> dict[str, object]:
    data = _query(fd, timeout, False, b"STARTUP2", strict=True)
    legacy, _, token = data.rpartition(" ")
    report = _startup(legacy)
    if token in (
        "busy",
        "late",
        "churn",
        "truncated",
        "overflow",
        "mismatch",
        "denied",
        "incomplete",
    ):
        report["named_shm"] = {"status": token}
    elif re.fullmatch(r"(0|[1-9][0-9]{0,3})/(0|[1-9][0-9]{0,11})", token):
        count, blocks = map(int, token.split("/"))
        if count > 1024 or (count == 0 and blocks):
            raise ValueError("inconsistent named allocation")
        report["named_shm"] = {"status": "ok", "count": count, "blocks_512": blocks}
    else:
        raise ValueError("invalid named allocation")
    return report


_DRIVER_EVENTS = frozenset(
    [
        "imu-request",
        "sensor-worn",
        "sensor-off",
        "imu-lost",
        "imu-back",
        "tracker-start",
        "first-set",
        "set-rejected",
        "fusion-start",
        "fusion-gap",
        "position-hold",
        "tracker-reset",
        "test-reset",
    ]
)
_ADAPTER_EVENTS = frozenset(("pose-thread", "adapter-worn", "adapter-off"))


class Tracking(TypedDict):
    sample_ms: int | None
    head: str
    tail: str
    events: dict[str, dict[str, int | str]]


def tracking(fd: int, previous_ms: int | None = None) -> Tracking:
    """Strict current-boot observation. Times use the device journal clock."""
    payload = _query(fd, 4.5, False, b"TRACKING", strict=True)
    if payload == "unavailable":
        return {
            "sample_ms": None,
            "head": "unavailable",
            "tail": "unavailable",
            "events": {},
        }

    def stamp(text: str) -> int:
        if not re.fullmatch(r"0|[1-9][0-9]{0,12}", text):
            raise ValueError("invalid tracking timestamp")
        return int(text)

    now, head, tail, *items = payload.split(" ")
    sample = stamp(now)
    if (
        (previous_ms is not None and sample < previous_ms)
        or (head == tail == "unavailable")
        or not {head, tail} <= {"ok", "limited", "unavailable"}
    ):
        raise ValueError("invalid tracking coverage")
    events: dict[str, dict[str, int | str]] = {}
    for item in items:
        name, start, end = item.split("/")
        first, last = stamp(start), stamp(end)
        if (
            name in events
            or name not in _DRIVER_EVENTS | _ADAPTER_EVENTS
            or not first <= last <= sample
        ):
            raise ValueError("invalid tracking event")
        events[name] = {
            "source": "vrserver" if name in _ADAPTER_EVENTS else "steamvr",
            "first_ms": first,
            "last_ms": last,
            "latest": "baseline"
            if previous_ms is None
            else "since_previous"
            if last > previous_ms
            else "previous",
        }
    return {"sample_ms": sample, "head": head, "tail": tail, "events": events}


_LIFE = {
    "ir": "imu-request",
    "il": "imu-lost",
    "ib": "imu-back",
    "sw": "sensor-worn",
    "so": "sensor-off",
    "aw": "adapter-worn",
    "ao": "adapter-off",
    "ts": "tracker-start",
    "pt": "pose-thread",
    "fsu": "fusion-start",
    "fg": "stale-correction",
    "ph": "runaway-hold",
    "rr": "reset-request",
    "rt": "test-reset",
    "ra": "re-anchor",
    "rf": "reset-failure",
}
_CAMERA = {
    "ex": "exposure-mismatch",
    "co": "counter-mismatch",
    "ca": "counter-adopted",
    "ct": "camera-timeout",
    "cs": "scene-stall",
    "sc": "restart-silent-camera",
    "nc": "restart-incomplete",
    "nt": "restart-no-tracking-frames",
    "nf": "restart-no-frames",
    "ns": "restart-capture-start",
    "ef": "restart-all-failed",
    "sl": "restart-sleep",
    "te": "restart-test",
    "di": "basalt-imu-drop",
    "rp": "basalt-frame-replacement",
}


def tracking2(fd: int, previous_ms: int | None = None) -> dict[str, Any]:
    """Two fresh tails for [start_ms, sample_ms); tied times have no ordering."""
    payload = _query(fd, 4.5, False, b"TRACKING2", strict=True)
    return _interval(payload, previous_ms, 24)


def _interval(payload: str, previous_ms: int | None, keep: int) -> dict[str, Any]:
    if payload == "unavailable":
        return {"sample_ms": None, "incomplete": True, "gap": True}
    fields = payload.split(" ")

    def number(text: str) -> int:
        if not re.fullmatch(r"0|[1-9][0-9]{0,12}", text):
            raise ValueError("invalid tracking interval number")
        return int(text)

    def take() -> str:
        if not fields:
            raise ValueError("truncated tracking interval")
        return fields.pop(0)

    start, end = number(take()), number(take())
    if start >= end or (previous_ms is not None and end <= previous_ms):
        raise ValueError("invalid tracking interval")
    gap = start != (previous_ms or 0)
    result: dict[str, Any] = {
        "start_ms": start,
        "sample_ms": end,
        "baseline": previous_ms is None,
    }
    times: set[int] = set()
    ties = starts = False
    for key, names in (("lifecycle", _LIFE), ("camera", _CAMERA)):
        header = take()
        if header == "unavailable":
            result[key] = {"coverage": "unavailable"}
            gap = True
            continue
        coverage, size = header.split("/")
        count = number(size)
        if (
            coverage not in ("ok", "limited", "gap")
            or count > 128
            or (coverage in ("ok", "limited") and count == 128)
            or (coverage == "limited" and not start)
        ):
            raise ValueError("invalid tracking interval coverage")
        events = []
        last = start
        for _ in range(min(count, keep)):
            code, stamp = take().split("/")
            ms = number(stamp)
            scene = key == "camera" and re.fullmatch("[fm][begn][slu]", code)
            if (not scene and code not in names) or not last <= ms < end:
                raise ValueError("invalid tracking interval event")
            last = ms
            ties |= ms in times
            times.add(ms)
            if scene:
                starts |= code[0] == "f"
                events.append(
                    {
                        "event": "first-set" if code[0] == "f" else "mailbox-milestone",
                        "ms": ms,
                        "at_default_exposure_limit": code[1] in "be",
                        "at_analog_gain_limit": code[1] in "bg",
                        "submission_age": {
                            "s": "below-period",
                            "l": "at-least-period",
                            "u": "unknown",
                        }[code[2]],
                    }
                )
            else:
                starts |= code in ("ts", "pt", "ir", "fsu")
                events.append({"event": names[code], "ms": ms})
        result[key] = {
            "coverage": coverage,
            "observed": count,
            "omitted": count - len(events),
            "events": events,
        }
        gap |= coverage == "gap" or count > len(events)
    if fields:
        raise ValueError("extra tracking interval fields")
    result.update(
        gap=gap,
        ties=ties,
        start_marker=starts,
        incomplete=any(
            result[k]["coverage"] == "unavailable" for k in ("lifecycle", "camera")
        ),
    )
    return result


def stock_tracking(fd: int, previous_ms: int | None = None) -> dict[str, Any]:
    """One stock feed observation; age and confidence are independent."""
    text = _query(fd, 4.5, False, b"STOCK", strict=True)
    return _stock(text, previous_ms)


def _stock(text: str, previous_ms: int | None) -> dict[str, Any]:
    if text == "unavailable":
        return {"sample_ms": None, "incomplete": True, "gap": True}
    stamp, *fields = text.split(" ")
    if not re.fullmatch(r"0|[1-9][0-9]{0,12}", stamp) or (
        previous_ms is not None and int(stamp) <= previous_ms
    ):
        raise ValueError("invalid stock timestamp")
    unit = "missing inactive skipped starting failed unknown"
    progress = "advancing stationary unknown"
    allowed = {
        "cdsp_unit": unit + " completed",
        "listener": unit + " running restarting",
        "daemon": unit + " running restarting",
        "cdsp": "running offline crashed suspended absent unknown",
        "feed": "absent invalid initialized unknown",
        "generation": "waiting baseline same changed replaced reset unknown",
        "camera": progress,
        "imu": progress,
        "poses": progress,
        "pose_age": "fresh stale absent unknown",
        "confidence": "zero positive unknown",
        "heartbeat": "recent old unknown",
    }
    result: dict[str, Any] = {"sample_ms": int(stamp)}
    for (name, values), value in zip(allowed.items(), fields, strict=True):
        if value not in values.split():
            raise ValueError("invalid stock observation")
        result[name] = value
    generation = result["generation"]
    same = generation == "same"
    if (
        (result["feed"] == "initialized") != (generation != "unknown")
        or (generation == "unknown" and result["heartbeat"] != "unknown")
        or any((value != "unknown") != same for value in fields[6:8])
        or (not same and result["poses"] != "unknown")
        or (result["poses"] == "unknown" and result["pose_age"] != "unknown")
        or (result["poses"] == "advancing" and result["pose_age"] == "unknown")
        or (not same and result["pose_age"] != "unknown")
        or (result["pose_age"] in ("fresh", "stale"))
        != (result["confidence"] != "unknown")
        or (result["pose_age"] == "absent" and result["poses"] == "advancing")
    ):
        raise ValueError("inconsistent stock observation")
    result["gap"] = generation in ("changed", "replaced", "reset", "unknown") or (
        generation == "baseline" and previous_ms is not None
    )
    result["incomplete"] = "unknown" in fields[:5] or result["feed"] == "invalid"
    return result


def _counter(value: str, limit: int = 2**64 - 1) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", value) or int(value) > limit:
        raise ValueError("invalid tracking counter")
    return int(value)


def _detail(value: str, window: int, daemon: bool) -> dict[str, Any]:
    report: dict[str, Any] = {"coverage": "unknown"}
    if value == "unknown":
        return report
    parts = value.split("/")
    if daemon:
        *parts, losses, restarts = parts
        if not parts:
            raise ValueError("missing daemon report")
        report.update(
            loss_rows=_counter(losses, 128), restart_rows=_counter(restarts, 128)
        )
        if report["loss_rows"] + report["restart_rows"] > 128:
            raise ValueError("invalid daemon event count")
        if parts == ["unknown"]:
            return report
    if parts[0] == "stale":
        _, age = parts
        stamp = _counter(age, window)
        if stamp <= 30_000:
            raise ValueError("invalid stale tracking report")
        return {**report, "coverage": "stale", "age_ms": stamp}
    age, epoch, *data = parts
    stamp = _counter(age, min(window, 30_000))
    if not stamp or epoch not in ("reset", "baseline", "sample"):
        raise ValueError("invalid tracking report age or epoch")
    report.update(coverage="observed", age_ms=stamp, epoch=epoch)
    if daemon:
        sets, imu, tracked, skipped, gap = map(_counter, data)
        if tracked > imu:
            raise ValueError("invalid tracked pose count")
        report.update(
            sets_fed=sets,
            imu_fed=imu,
            tracked_poses=tracked,
            skipped=skipped,
            longest_gap_tenths_ms=gap,
        )
        return report
    sets, solved, timeouts, *hands = data
    total = _counter(sets)
    if not total or total % 250:
        raise ValueError("invalid controller report cadence")
    report.update(
        sets=total,
        solved=_counter(solved, total),
        imu_timeouts=_counter(timeouts, total),
    )
    if hands == ["unknown"]:
        return {**report, "left": None, "right": None}
    if not report["solved"] or len(hands) != 8:
        raise ValueError("invalid controller report")
    for name, fields in (("left", hands[:4]), ("right", hands[4:])):
        tracked, imu, leds, inliers = fields
        if tracked not in ("tracked", "untracked") or imu not in ("on", "off"):
            raise ValueError("invalid controller state")
        count = _counter(leds, 2**31 - 1)
        report[name] = {
            "tracked": tracked == "tracked",
            "imu": imu == "on",
            "leds": count,
            "inliers": _counter(inliers, count),
        }
    return report


def tracking_detail(fd: int, previous_ms: int | None, stock: bool) -> dict[str, Any]:
    text = _query(fd, 4.5, False, b"STOCK2" if stock else b"TRACKING3", strict=True)
    if text == "unavailable":
        return {"sample_ms": None, "incomplete": True, "gap": True}
    if stock:
        head, start, controller, daemon = text.rsplit(" ", 3)
        result = _stock(head, previous_ms)
        result["start_ms"] = _counter(start, 9_999_999_999_999)
        result["gap"] |= result["start_ms"] != (previous_ms or 0)
    else:
        head, controller = text.rsplit(" ", 1)
        result = _interval(head, previous_ms, 16)
    if result["sample_ms"] is None or result["start_ms"] >= result["sample_ms"]:
        raise ValueError("invalid tracking detail window")
    window = result["sample_ms"] - result["start_ms"]
    result["controllers"] = _detail(controller, window, False)
    if stock:
        result["slamd"] = _detail(daemon, window, True)
    for key in ("controllers", "slamd") if stock else ("controllers",):
        if result[key].get("epoch") == "reset" or result[key]["coverage"] != "observed":
            result["gap"] = True
    return result


class PanelEvent(TypedDict):
    source_us: int
    received_us: int
    result: str


class PanelSample(TypedDict):
    before_us: int | None
    after_us: int | None
    dsi_enabled: bool | None
    journal: str
    journal_reason: NotRequired[str]
    latest: dict[str, PanelEvent | None]


def panel(fd: int) -> PanelSample:
    """One independent sample. Never infer an absent event from a missing slot."""
    data = _query(fd, 4.5, False, b"PANEL", strict=True)
    fields = data.split(" ")
    if len(fields) not in (8, 9):
        raise ValueError("invalid panel response")
    start, end, enabled, coverage = fields[:4]

    def stamp(value: str) -> int:
        if not re.fullmatch("[1-9][0-9]{0,19}", value) or int(value) >= 2**64:
            raise ValueError("invalid panel clock")
        return int(value)

    before = after = None
    if (start, end) != ("?", "?"):
        before, after = stamp(start), stamp(end)
        if before > after:
            raise ValueError("reversed panel sample")
    if enabled not in ("0", "1", "?") or coverage not in (
        "unavailable",
        "empty",
        "tail",
        "limited",
    ):
        raise ValueError("invalid panel state")
    latest: dict[str, PanelEvent | None] = {}
    for name, token in zip(
        ("prepare0", "prepare1", "wake0", "wake1"), fields[4:8], strict=True
    ):
        latest[name] = None
        if token == "?":
            continue
        parts = token.split("/")
        if len(parts) != 3 or coverage not in ("tail", "limited") or before is None:
            raise ValueError("invalid panel evidence")
        source, received = stamp(parts[0]), stamp(parts[1])
        if not source <= received <= before or not (
            parts[2] in ("read", "error")
            or (name.startswith("wake") and parts[2] == "short")
        ):
            raise ValueError("invalid panel event")
        latest[name] = PanelEvent(
            source_us=source, received_us=received, result=parts[2]
        )
    sample = PanelSample(
        before_us=before,
        after_us=after,
        dsi_enabled=None if enabled == "?" else enabled == "1",
        journal=coverage,
        latest=latest,
    )
    if len(fields) == 9:
        reason = fields[8]
        if (
            coverage != "unavailable"
            or (reason == "clock") != (before is None)
            or reason
            not in (
                "boot",
                "clock",
                "spawn",
                "io",
                "exit124",
                "query",
                "size",
                "export",
                "duplicate",
                "identity",
                "message",
                "stamp",
                "boottime",
                "order",
            )
        ):
            raise ValueError("invalid panel journal reason")
        sample["journal_reason"] = reason
    return sample


def intervening_prepare(
    earlier: PanelSample,
    later: PanelSample,
    *,
    same_boot_clock_error_us: int | None = None,
) -> tuple[int, ...] | None:
    """Positive link witnesses only. Require a known common boot and clock bound."""
    end, start = earlier["after_us"], later["before_us"]
    margin = same_boot_clock_error_us
    if (
        margin is None
        or margin < 0
        or end is None
        or start is None
        or earlier["dsi_enabled"] is not False
        or later["dsi_enabled"] is not False
    ):
        return None
    return (
        tuple(
            link
            for link in (0, 1)
            if (event := later["latest"][f"prepare{link}"]) is not None
            and end + margin < event["source_us"] < start - margin
            and event["received_us"] < start
        )
        or None
    )


class SteamVR(TypedDict):
    scope: Literal["boot-tail", "unavailable"]
    platform_rejection: bool | None
    direct_enabled: bool | None
    direct_surface: bool | None
    hmd_swapchain: bool | None
    direct_failure: bool | None
    hmd_not_found_108: bool | None
    ipc_307: bool | None


_PLATFORM = frozenset(
    [
        "phoenix",
        "pico4",
        "sm8250",
        "sm8650",
        "kona-mtp",
        "kona",
        "deckard",
        "virt",
        "bare8250",
        "bare8650",
        "other",
    ]
)


def persistence(fd: int, timeout: float = 4.5) -> str:
    """Read the trial's boot-local result without starting a write or a return."""
    data = _query(fd, timeout, False, b"PERSISTENCE", strict=True)
    if data not in ("written", "verified", "failed", "unavailable"):
        raise ValueError("invalid persistence result")
    return data


def volume_metadata(fd: int) -> dict[str, str | int | None]:
    """One final passive observation; only a stable sample carries counts."""
    data = _query(fd, 8, False, b"VOLUME", strict=True)
    if data in ("unavailable", "changed"):
        return {"main": data}
    match = re.fullmatch(
        r"same (missing|0|[1-9][0-9]{0,3}) (missing|0|[1-9][0-9]{0,3})", data
    )
    if not match:
        raise ValueError("invalid volume metadata")
    up, down = (None if v == "missing" else int(v) for v in match.groups())
    if (up or 0) + (down or 0) > 4096:
        raise ValueError("invalid volume metadata")
    return {
        "main": "same",
        "up": "missing" if up is None else "expected",
        "down": "missing" if down is None else "expected",
        "up_fds": up,
        "down_fds": down,
    }


def aborts(fd: int) -> dict[str, int] | None:
    """One anonymous tail of stock compositor reports. None means query failure."""
    data = _query(fd, 8, False, b"ABORTS", strict=True)
    if data == "unavailable":
        return None
    names = (
        "reports",
        "missing",
        "truncated",
        "unusable",
        "ambiguous",
        "usable",
        "abort_chain",
        "perception",
    )
    fields = data.split(" ")
    invalid = "invalid abort counts"
    if len(fields) != len(names) or not all(
        re.fullmatch(r"0|[1-9]|1[0-6]", field) for field in fields
    ):
        raise ValueError(invalid)
    counts = list(map(int, fields))
    total, _, _, _, ambiguous, usable, chain, perception = counts
    if (
        total != sum(counts[1:6])
        or not perception <= usable <= chain <= usable + ambiguous
    ):
        raise ValueError(invalid)
    return dict(zip(names, counts, strict=True))


class XcpuCounts(TypedDict):
    coverage: Literal["capped", "tail"]
    candidates: int
    verified: int
    unverified: int


class XcpuSummary(XcpuCounts):
    selection: Literal["none", "ambiguous"]


XcpuLimit = (
    dict[str, int | Literal["unlimited"]] | Literal["absent", "unusable", "ambiguous"]
)


class XcpuSingle(XcpuCounts):
    selection: Literal["single"]
    reported_us: int | None
    cpu_seconds: XcpuLimit
    rt_us: XcpuLimit


def xcpu(fd: int) -> XcpuSummary | XcpuSingle | None:
    """One bounded current-boot tail. Only a single verified candidate has details."""
    data = _query(fd, 8, False, b"XCPU", strict=True)
    if data == "unavailable":
        return None
    invalid = "invalid compositor limits"

    def number(s: str, maximum: int) -> int:
        if not re.fullmatch(r"0|[1-9][0-9]{0,19}", s) or int(s) > maximum:
            raise ValueError(invalid)
        return int(s)

    def pair(s: str) -> XcpuLimit:
        if s in ("absent", "unusable", "ambiguous"):
            return s
        values = s.split("/")
        if len(values) != 2:
            raise ValueError(invalid)
        return {
            key: v if v == "unlimited" else number(v, 2**64 - 2)
            for key, v in zip(("soft", "hard"), values, strict=True)
        }

    fields = data.split(" ")
    if len(fields) not in (2, 5):
        raise ValueError(invalid)
    total = number(fields[0], 8)
    verified = number(fields[1], total)
    if (total == verified == 1) != (len(fields) == 5):
        raise ValueError(invalid)
    counts: XcpuCounts = {
        "coverage": "capped" if total == 8 else "tail",
        "candidates": total,
        "verified": verified,
        "unverified": total - verified,
    }
    if len(fields) == 2:
        return {**counts, "selection": "none" if total == 0 else "ambiguous"}
    return {
        **counts,
        "selection": "single",
        "reported_us": None if fields[2] == "unknown" else number(fields[2], 2**64 - 1),
        "cpu_seconds": pair(fields[3]),
        "rt_us": pair(fields[4]),
    }


def platform(fd: int) -> dict[str, Any]:
    """Independent responder views and bounded service stdout endpoints."""
    fields = _query(fd, 8, False, b"PLATFORM", strict=True).split(" ")
    invalid = "invalid platform evidence"
    if len(fields) != 11:
        raise ValueError(invalid)

    def tree(compatible: str, model: str) -> dict[str, Any]:
        special = {"empty", "malformed", "unavailable"}
        values = compatible.split("/")
        if model not in _PLATFORM | special or (
            compatible not in special
            and (len(values) > 8 or not set(values) <= _PLATFORM)
        ):
            raise ValueError(invalid)
        return {"compatible": values, "model": model}

    def number(value: str, limit: int) -> int:
        if not re.fullmatch("0|[1-9][0-9]{0,19}", value) or int(value) > limit:
            raise ValueError(invalid)
        return int(value)

    proc, sysfs = tree(*fields[:2]), tree(*fields[2:4])
    scope, total, skipped, hits, kinds, first, last = fields[4:]
    result = {
        "proc": proc,
        "sysfs": sysfs,
        "coverage": scope,
        "rows": None,
        "skipped": None,
        "matches": None,
        "classes": None,
        "first": None,
        "last": None,
    }
    if scope == "unavailable" and fields[5:] == ["?"] * 6:
        return result
    rows = number(total, 512)
    lost = number(skipped, rows)
    count = number(hits, rows - lost)
    if scope != ("limited" if rows == 512 else "tail"):
        raise ValueError(invalid)
    result.update(rows=rows, skipped=lost, matches=count, classes=[])
    if not count:
        if (kinds, first, last) != ("?", "?", "?"):
            raise ValueError(invalid)
        return result
    classes = kinds.split("/")
    if classes != sorted(set(classes)) or not set(classes) <= _PLATFORM | {
        "empty",
        "malformed",
    }:
        raise ValueError(invalid)

    def event(word: str) -> dict[str, Any]:
        parts = word.split("/")
        if (
            len(parts) != 3
            or parts[1] not in classes
            or parts[2] not in ("vrstartup", "vrserver", "vrcompositor", "unknown")
        ):
            raise ValueError(invalid)
        us = number(parts[0], 2**64 - 1)
        if not us:
            raise ValueError(invalid)
        return {"monotonic_us": us, "class": parts[1], "journal_exe": parts[2]}

    a, b = event(first), event(last)
    if (
        a["monotonic_us"] > b["monotonic_us"]
        or (count == 1 and a != b)
        or len(set(classes) - {a["class"], b["class"]}) > max(0, count - 2)
    ):
        raise ValueError(invalid)
    result.update(classes=classes, first=a, last=b)
    return result


def steamvr(fd: int, timeout: float = 8, *, strict: bool = False) -> SteamVR:
    """Reported markers only. A null flag means unknown across possibly mixed attempts."""
    data = _query(fd, timeout, False, b"STEAMVR", strict=strict)
    if not re.fullmatch(r"boot-tail [1?]{7}|unavailable \?{7}", data):
        raise ValueError("invalid SteamVR evidence")
    scope, bits = data.split()
    seen = [True if bit == "1" else None for bit in bits]
    return SteamVR(
        scope="boot-tail" if scope == "boot-tail" else "unavailable",
        platform_rejection=seen[0],
        direct_enabled=seen[1],
        direct_surface=seen[2],
        hmd_swapchain=seen[3],
        direct_failure=seen[4],
        hmd_not_found_108=seen[5],
        ipc_307=seen[6],
    )


def turnip(fd: int, timeout: float = 11, *, strict: bool = False) -> dict[str, object]:
    """Optional clean steamos query. No presentation or display acquisition."""
    names = [
        "VK_KHR_surface",
        "VK_KHR_display",
        "VK_EXT_direct_mode_display",
        "VK_EXT_acquire_drm_display",
        "VK_KHR_swapchain",
        "VK_EXT_display_control",
        "VK_EXT_image_drm_format_modifier",
        "VK_EXT_physical_device_drm",
        "VK_KHR_external_semaphore_fd",
        "VK_KHR_external_memory_fd",
        "vk_display",
        "native_72",
        "native_90",
    ]
    try:
        stage, bits = _query(fd, timeout, False, b"TURNIP", strict=strict).split(" ")
        if strict and stage == "unknown" and bits != "?" * 13:
            raise ValueError("invalid unknown graphics result")
        if stage not in [
            "manifest",
            "imports",
            "negotiation",
            "loader",
            "extensions",
            "instance",
            "empty",
            "enumeration",
            "other",
            "a650",
            "unknown",
        ] or not re.fullmatch(r"[01?]{13}", bits):
            raise ValueError("unexpected graphics result")
    except (TimeoutError, ValueError):
        if strict:
            raise
        stage, bits = "unknown", "?" * len(names)
    flags = [{"1": True, "0": False, "?": None}[b] for b in bits]
    direct = None
    if stage == "a650" and None not in flags[:10]:
        direct = all(flags[:10])
    return {
        "turnip": stage,
        "direct_extensions_advertised": direct,
        **dict(zip(names, flags, strict=True)),
    }


_DXVK_REVISION = "a6764047e587178283fcde4073ae6e1410af594f"
# FRICO_DXVK_V1 wire order. Never infer positions from the helper's JSON order.
_DXVK_REQUIRED = [
    "loaderVulkan1.3",
    "deviceVulkan1.3",
    "graphicsComputeQueue",
    "pushConstantsWithoutHeap",
    "depthBiasClamp",
    "depthClamp",
    "dualSrcBlend",
    "fillModeNonSolid",
    "fullDrawIndexUint32",
    "geometryShader",
    "imageCubeArray",
    "independentBlend",
    "multiDrawIndirect",
    "multiViewport",
    "occlusionQueryPrecise",
    "robustBufferAccess",
    "sampleRateShading",
    "shaderClipDistance",
    "shaderCullDistance",
    "shaderImageGatherExtended",
    "shaderInt64",
    "shaderSampledImageArrayDynamicIndexing",
    "textureCompressionBC",
    "shaderDrawParameters",
    "bufferDeviceAddress",
    "descriptorIndexing",
    "descriptorBindingSampledImageUpdateAfterBind",
    "descriptorBindingUpdateUnusedWhilePending",
    "descriptorBindingPartiallyBound",
    "hostQueryReset",
    "runtimeDescriptorArray",
    "samplerMirrorClampToEdge",
    "scalarBlockLayout",
    "timelineSemaphore",
    "uniformBufferStandardLayout",
    "vulkanMemoryModel",
    "computeFullSubgroups",
    "dynamicRendering",
    "maintenance4",
    "shaderDemoteToHelperInvocation",
    "shaderZeroInitializeWorkgroupMemory",
    "subgroupSizeControl",
    "synchronization2",
    "VK_KHR_swapchain",
    "VK_EXT_depth_clip_enable",
    "VK_EXT_robustness2",
    "VK_KHR_maintenance5",
    "VK_KHR_maintenance6",
    "depthClipEnable",
    "robustBufferAccess2",
    "nullDescriptor",
    "maintenance5",
    "maintenance6",
]


class DxvkRequired(TypedDict):
    status: str
    checks: dict[str, bool | None]
    missing: list[str]
    unavailable: list[str]


class DxvkReport(TypedDict):
    dxvk: str
    revision: str | None
    required: DxvkRequired
    push_constants: dict[str, int | bool | None]
    VK_EXT_descriptor_heap: bool | None
    storageBuffer8BitAccess: bool | None


def _dxvk_adapter(bits: str, limit: int, heap: str, storage: str) -> bool:
    queried = bits.startswith("11")
    return (
        limit <= 0xFFFFFFFF
        and (bits[3] == "1") == (limit >= 256)
        and (bits[1] == "0" or storage != "?")
        and all((bit != "?") == queried for bit in bits[4:43])
        and all((bit != "?") == (heap != "?") for bit in bits[43:48])
        and all(
            (bit != "?") == (queried and bits[index] == "1")
            for bit, index in zip(bits[48:], (44, 45, 45, 46, 47), strict=True)
        )
    )


def dxvk(fd: int, timeout: float = 11, *, strict: bool = False) -> DxvkReport:
    """Read the packaged DXVK default checks without forwarding helper text."""
    try:
        text = _query(fd, timeout, False, b"DXVK", strict=strict)
    except TimeoutError:
        if strict:
            raise
        text = ""
    stage, bits, heap, storage = "unknown", "?" * 53, "?", "?"
    limit = None
    if re.fullmatch(rf"unavailable {_DXVK_REVISION} [01?]\?{{52}} \? \? \?", text):
        stage, _, bits, _, _, _ = text.split(" ")
    elif re.fullmatch(
        rf"a650 {_DXVK_REVISION} [01]{{4}}[01?]{{49}} (0|[1-9][0-9]{{0,9}}) [01?] [01?]",
        text,
    ):
        _, _, flags, number, advertised, access = text.split(" ")
        if _dxvk_adapter(flags, int(number), advertised, access):
            stage, bits, limit, heap, storage = (
                "a650",
                flags,
                int(number),
                advertised,
                access,
            )
    if strict and stage == "unknown" and text != f"unknown ? {bits} ? ? ?":
        raise ValueError("invalid DXVK reply")
    decode: dict[str, bool | None] = {"1": True, "0": False, "?": None}
    checks = dict(zip(_DXVK_REQUIRED, map(decode.__getitem__, bits), strict=True))
    missing = sorted(k for k, v in checks.items() if v is False)
    unavailable = sorted(k for k, v in checks.items() if v is None)
    return {
        "dxvk": stage,
        "revision": None if stage == "unknown" else _DXVK_REVISION,
        "required": {
            "status": "missing"
            if missing
            else "unavailable"
            if unavailable
            else "observed",
            "checks": checks,
            "missing": missing,
            "unavailable": unavailable,
        },
        "push_constants": {
            "descriptorHeapDefault": False,
            "minimumWithoutHeap": 256,
            "maxPushConstantsSize": limit,
        },
        "VK_EXT_descriptor_heap": decode[heap],
        "storageBuffer8BitAccess": decode[storage],
    }


_VKD3D_REQUIRED = (
    "loaderVulkan1.3",
    "deviceVulkan1.3",
    "shaderDrawParameters",
    "samplerMirrorClampToEdge",
    "descriptorIndexing",
    "shaderStorageTexelBufferArrayNonUniformIndexing",
    "shaderStorageImageArrayNonUniformIndexing",
    "descriptorBindingVariableDescriptorCount",
    "VK_KHR_push_descriptor",
    "VK_EXT_robustness2",
    "robustBufferAccess2",
    "robustImageAccess2",
    "nullDescriptor",
)
_VKD3D_LIMITS = (
    "maxPerStageDescriptorUpdateAfterBindSampledImages",
    "maxPerStageDescriptorUpdateAfterBindStorageImages",
    "maxPerStageDescriptorUpdateAfterBindStorageBuffers",
)


def vkd3d(fd: int, timeout: float = 11, *, strict: bool = False) -> dict[str, object]:
    """Read fixed vkd3d-proton prerequisite flags, never a readiness verdict."""
    try:
        text = _query(fd, timeout, False, b"VKD3D", strict=strict)
    except TimeoutError:
        if strict:
            raise
        text = ""
    stage, bits, limits, buffer = "unknown", "?" * 13, "???", "?"
    if re.fullmatch(r"unavailable [01?]\?{12} \?{3} \?", text):
        stage, bits, limits, buffer = text.split(" ")
    elif re.fullmatch(r"a650 [01]{2}[01?]{11} [01?]{3} [01?]", text):
        _, flags, values, feature = text.split(" ")
        core = flags[3:8] + values
        extensions = flags[8:] + feature
        if (
            (flags[1] == "0" or "?" not in flags[2:8])
            and (core == "?" * 8 or "?" not in core)
            and re.fullmatch(r"\?{6}|[01]0\?{3}[01]|[01]1[01]{4}", extensions)
        ):
            stage, bits, limits, buffer = "a650", flags, values, feature
    if strict and stage == "unknown" and text != "unknown ????????????? ??? ?":
        raise ValueError("invalid VKD3D reply")
    decode: dict[str, bool | None] = {"1": True, "0": False, "?": None}
    checks = dict(zip(_VKD3D_REQUIRED, map(decode.__getitem__, bits), strict=True))
    thresholds = dict(zip(_VKD3D_LIMITS, map(decode.__getitem__, limits), strict=True))
    return {
        "vkd3d": stage,
        "required": {
            "checks": checks,
            "missing": [k for k, v in checks.items() if v is False],
            "unavailable": [k for k, v in checks.items() if v is None],
        },
        "descriptor_set_path": {
            "minimum": 1_000_000,
            "meets_minimum": thresholds,
            "below_minimum": [k for k, v in thresholds.items() if v is False],
        },
        "descriptorBuffer": decode[buffer],
    }


def audio(fd: int, timeout: float = 30, *, strict: bool = False) -> dict[str, object]:
    return _summary(
        _query(fd, timeout, False, b"AUDIO", strict=strict),
        "adsp audiopd audio",
        "wpctl_ok speaker_present speaker_default mic_present mic_default auto_null_present",
    )


def services(
    fd: int, timeout: float = 30, *, strict: bool = False
) -> dict[str, object]:
    return _summary(
        _query(fd, timeout, False, b"SERVICES", strict=strict),
        "display_manager imu fan battery_guard persist wlan0 wifi_mac network_manager "
        "wpa_supplicant resolved hci0 bluetooth_mac bluetooth iwd gamescope steamvr steam",
        "msm_render bonded_panel",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("acm")
    parser.add_argument("--timeout", type=float, default=120)
    reboot_mode = parser.add_mutually_exclusive_group()
    reboot_mode.add_argument("--reboot", action="store_true")
    reboot_mode.add_argument("--reboot-bootloader", action="store_true")
    parser.add_argument("--login", action="store_true")
    parser.add_argument("--display", action="store_true")
    parser.add_argument("--sharp-panel", action="store_true")
    parser.add_argument(
        "--startup",
        action="store_true",
        help="include early VR and Steam evidence with --display",
    )
    parser.add_argument("--power", action="store_true")
    parser.add_argument("--services", action="store_true")
    parser.add_argument("--steamvr", action="store_true")
    parser.add_argument("--platform", action="store_true")
    parser.add_argument("--aborts", action="store_true")
    parser.add_argument("--persistence", action="store_true")
    parser.add_argument(
        "--xcpu", action="store_true", help="terminal compositor SIGXCPU limits"
    )
    parser.add_argument("--audio", action="store_true")
    parser.add_argument("--hands", action="store_true")
    parser.add_argument("--turnip", action="store_true")
    parser.add_argument("--vkd3d", action="store_true")
    parser.add_argument("--dxvk", action="store_true")
    parser.add_argument("--pair-missing", choices=("left", "right"))
    args = parser.parse_args()
    if args.startup and not args.display:
        parser.error("--startup requires --display")
    if args.pair_missing and (args.reboot or args.reboot_bootloader):
        parser.error("pairing and reboot require separate requests")
    fd = os.open(args.acm, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        strict = (
            args.display
            or args.sharp_panel
            or args.dxvk
            or args.platform
            or args.aborts
            or args.persistence
            or args.xcpu
        )
        state = status(fd, args.timeout, strict=strict)
        print(f"FRICO_OS_V1 pid1=systemd state={state}", flush=True)
        if args.login or args.display:
            print(json.dumps(login(fd, strict=strict)), flush=True)
        if args.display:
            print(json.dumps(display(fd)), flush=True)
        if args.startup:
            print(json.dumps(startup(fd)), flush=True)
        if args.sharp_panel:
            print(json.dumps(panel(fd)), flush=True)
        if args.power:
            print(json.dumps(power(fd)), flush=True)
        if args.services:
            print(json.dumps(services(fd)), flush=True)
        if args.steamvr:
            print(json.dumps(steamvr(fd)), flush=True)
        if args.platform:
            print(json.dumps(platform(fd)), flush=True)
        if args.aborts:
            print(json.dumps(aborts(fd)), flush=True)
        if args.turnip:
            print(json.dumps(turnip(fd)), flush=True)
        if args.vkd3d:
            print(json.dumps(vkd3d(fd)), flush=True)
        if args.dxvk:
            print(json.dumps(dxvk(fd)), flush=True)
        if args.audio:
            print(json.dumps(audio(fd)), flush=True)
        if args.hands:
            print(json.dumps(hands(fd)), flush=True)
        if args.xcpu:
            print(json.dumps(xcpu(fd)), flush=True)
        if args.pair_missing:
            outcome = pair_missing(fd, args.pair_missing)
            print(f"{args.pair_missing}: {outcome}", flush=True)
            if outcome not in ("paired", "connected"):
                raise SystemExit(1)
            print(json.dumps(hands(fd)), flush=True)
        persistence_failed = False
        if args.persistence:
            result = persistence(fd)
            print(json.dumps({"persistence": result}), flush=True)
            persistence_failed = result in ("failed", "unavailable")
        if args.reboot:
            reboot(fd)
            print("Normal reboot requested; verify the next boot separately.")
        if args.reboot_bootloader:
            reboot_bootloader(fd)
            print("Bootloader reboot requested; verify the next boot separately.")
        if persistence_failed:
            raise SystemExit(1)
    finally:
        os.close(fd)
