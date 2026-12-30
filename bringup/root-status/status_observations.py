# SPDX-License-Identifier: MIT
"""Decode display, startup and tracking observations without touching the port."""

from collections.abc import Callable
import re
from typing import TYPE_CHECKING, Any, Literal, TypedDict

if TYPE_CHECKING:
    from client import Tracking


class UpdateFeed(TypedDict):
    scope: str
    partial: bool
    markers: list[str]


class Updater(TypedDict):
    bootstrap: UpdateFeed
    atomupd: UpdateFeed
    rauc: UpdateFeed


_BOOTSTRAP = (
    "check manifest-download package-download downloaded install updated "
    "manifest-failure download-failure"
)
_ATOM = (
    "metadata-request metadata-response metadata-fetch-failure "
    "metadata-rejected install install-failure"
)
_RAUC = (
    "install installed install-failure rejected bundle-transfer "
    "slot-a-lookup-error slot-b-lookup-error boot-state-error"
)


def _update_feed(data: str, scopes: str, labels: str) -> UpdateFeed:
    allowed = scopes.split()
    if data == "unavailable" or (data in allowed and data in ("absent", "changed")):
        return UpdateFeed(scope=data, partial=True, markers=[])
    match = re.fullmatch(r"([a-z]+)/([01])/([01]{8})", data)
    if match:
        scope, partial, bits = match.groups()
        names = labels.split()
        if (
            scope in allowed
            and scope not in ("absent", "changed")
            and int(bits, 2) < 1 << len(names)
            and (scope != "empty" or "1" not in bits)
        ):
            return UpdateFeed(
                scope=scope,
                partial=partial == "1",
                markers=[v for i, v in enumerate(names) if bits[-1 - i] == "1"],
            )
    raise ValueError("invalid updater feed")


def update_base(text: str) -> UpdateFeed:
    return _update_feed(text, "existing absent", _BOOTSTRAP)


def updater(text: str) -> Updater:
    parts = text.split(" ")
    if len(parts) != 3:
        raise ValueError("invalid updater report")
    client, atom, rauc = parts
    a = _update_feed(atom, "tail empty", _ATOM)
    r = _update_feed(rauc, "tail empty", _RAUC)
    if (atom == "unavailable") != (rauc == "unavailable") or a["partial"] != r[
        "partial"
    ]:
        raise ValueError("inconsistent updater journal")
    return Updater(
        bootstrap=_update_feed(client, "appended appeared absent changed", _BOOTSTRAP),
        atomupd=a,
        rauc=r,
    )


class Bluetooth(TypedDict):
    registered: bool | None
    bluez_owned: bool | None
    powered: bool | None
    soft_blocked: bool | None
    hard_blocked: bool | None


def bluetooth(data: str) -> Bluetooth:
    if (
        not re.fullmatch(r"[01?]{5}", data)
        or (data[2] != "?" and data[:2] != "11")
        or (data[0] != "1" and data[3:] != "??")
    ):
        raise ValueError("invalid BTREADY observation")
    registered, owned, powered, soft, hard = (
        {"1": True, "0": False, "?": None}[c] for c in data
    )
    return Bluetooth(
        registered=registered,
        bluez_owned=owned,
        powered=powered,
        soft_blocked=soft,
        hard_blocked=hard,
    )


class ExtensionList(TypedDict):
    state: str
    bytes: int
    tokens: int | None


class PicoInit(TypedDict):
    scope: Literal["boot-tail"]
    coverage: str
    compositor: str | None
    instance_list: ExtensionList | None
    instance: str | None
    device_list: ExtensionList | None
    device: str | None
    output: str | None
    adapters: int | None
    diagnostic: str | None
    end: str | None


def _pico_number(text: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,9}", text) or int(text) >= 2**32:
        raise ValueError("invalid PICOINIT count")
    return int(text)


def _extension_list(text: str) -> ExtensionList | None:
    if text == "?":
        return None
    kind, size, tokens = text.split("/")
    n, count = _pico_number(size), _pico_number(tokens)
    if not {
        "absent": n == 0,
        "empty": n == 1,
        "valid": count > 0 and 7 * count <= n <= min(4096, 256 * count + 1),
        "oversize": n > 4096,
        "bad-length": 1 <= n <= 4096,
        "bad-token": 2 <= n <= 4096,
    }.get(kind) or (kind != "valid" and count):
        raise ValueError("invalid PICOINIT list")
    return {
        "state": kind,
        "bytes": n,
        "tokens": count if kind in ("valid", "empty") else None,
    }


def pico_init(text: str) -> PicoInit:
    """Decode one historical attempt. Coverage never implies a running panel."""
    result: PicoInit = {
        "scope": "boot-tail",
        "coverage": text,
        "compositor": None,
        "instance_list": None,
        "instance": None,
        "device_list": None,
        "device": None,
        "output": None,
        "adapters": None,
        "diagnostic": None,
        "end": None,
    }
    if text in ("missing", "unavailable", "ambiguous", "malformed"):
        return result
    coverage, compositor, il, instance, dl, device, output, diagnostic, end = (
        text.split(" ")
    )
    creation = ("?", "ok", "failed", "unsupported")
    early = ("selection-absent", "graphics-absent", "enumeration-failed")
    if (
        coverage not in ("partial", "complete")
        or compositor not in ("?", "ready", "unavailable", "missing-method")
        or instance not in creation
        or device not in creation
        or diagnostic not in ("?", "loader-failed", "unavailable", *early)
        or end not in ("?", "opened", "open-failed", "init-failed")
    ):
        raise ValueError("invalid PICOINIT classification")
    a, b = _extension_list(il), _extension_list(dl)
    if output != "?":
        state, count = output.split("/")
        adapters = _pico_number(count)
        if (
            state not in ("selected", "other", "unmatched", "unknown", "unavailable")
            or adapters < (2 if state == "other" else 1)
            or device == "?"
            or not a
            or (state != "unavailable" and a["state"] not in ("valid", "empty"))
        ):
            raise ValueError("invalid PICOINIT output")
        result.update(output=state, adapters=adapters)
    stopped = ("absent", "oversize")
    if (
        compositor != "ready"
        and (a or diagnostic != "?")
        or instance != "?"
        and (not a or a["state"] in stopped)
        or b
        and instance != "ok"
        or device != "?"
        and (not b or b["state"] in stopped)
        or diagnostic in early
        and (instance != "ok" or b)
        or diagnostic in ("loader-failed", "unavailable")
        and a
        or end == "init-failed"
        and compositor != "?"
    ):
        raise ValueError("inconsistent PICOINIT stages")
    failure = (
        compositor in ("missing-method", "unavailable")
        or diagnostic in ("loader-failed", *early)
        or instance in ("failed", "unsupported")
        or any(item and item["state"] in stopped for item in (a, b))
    )
    if end == "opened" and (failure or device in ("failed", "unsupported")):
        raise ValueError("contradictory PICOINIT outcome")
    terminal = end == "init-failed" or failure or output != "?"
    if (coverage == "complete") != (end != "?" and terminal):
        raise ValueError("invalid PICOINIT coverage")
    result.update(
        coverage=coverage,
        compositor=None if compositor == "?" else compositor,
        instance_list=a,
        instance=None if instance == "?" else instance,
        device_list=b,
        device=None if device == "?" else device,
        diagnostic=None if diagnostic == "?" else diagnostic,
        end=None if end == "?" else end,
    )
    return result


class PollWindow(TypedDict):
    other_ms: int | None
    rt_ms: int | None


class PollSlot(TypedDict):
    state: str
    budget: str
    first_wait: str | None
    first_counter: str | None
    flags: list[str]
    equal: PollWindow | None
    poll: PollWindow | None
    mixed: PollWindow | None


class PresentPoll(TypedDict):
    order: Literal["claim-only"]
    first: PollSlot
    replacement: PollSlot


_POLL_FLAGS = [
    "wait",
    "returned",
    "zero",
    "timeout",
    "error",
    "entryrt",
    "returnrt",
    "interrupted",
    "cpu10",
    "cpu50",
    "cpu90",
    "counter",
    "read",
    "changed",
    "broken",
    "switch",
    "policy",
    "equal",
    "poll",
    "rt",
    "other",
]


def _poll_slot(text: str) -> PollSlot:
    slot: PollSlot = {
        "state": "unknown",
        "budget": "unknown",
        "first_wait": None,
        "first_counter": None,
        "flags": [],
        "equal": None,
        "poll": None,
        "mixed": None,
    }
    if text in ("missing", "invalid", "unstable", "unknown", "lost", "overlap"):
        slot["state"] = text
        return slot
    if text in ("unknown/time", "unknown/unknown"):
        slot["budget"] = text.split("/")[1]
        return slot
    state, budget, names, *levels = text.split("/")
    flags = names.split("-")
    f = set(flags)
    if (
        state != "observed"
        or budget not in ("unknown", "time", "reads", "waits")
        or flags != [name for name in _POLL_FLAGS if name in f]
        or len(levels) != 6
        or any(x not in ("?", "10", "50", "90") for x in levels)
    ):
        raise ValueError("invalid PRESENT2 slot")
    waiting = "wait" in f and "returned" not in f
    reading = "counter" in f and "read" not in f
    groups = bool(f & {"equal", "poll"})
    if (
        "wait" not in f
        and f & {"returned", "zero", "entryrt"}
        or "returned" not in f
        and (
            budget == "waits"
            or f
            & {
                "timeout",
                "error",
                "returnrt",
                "interrupted",
                "cpu10",
                "cpu50",
                "cpu90",
                "poll",
            }
        )
        or {"timeout", "error"} <= f
        or {"zero", "timeout"} <= f
        and "poll" not in f
        or "cpu90" in f
        and "cpu50" not in f
        or "cpu50" in f
        and "cpu10" not in f
        or "read" in f
        and "counter" not in f
        or "read" not in f
        and (budget == "reads" or f & {"changed", "broken", "equal"})
        or waiting
        and reading
        or (waiting or reading)
        and budget in ("waits", "reads")
        or groups != bool(f & {"rt", "other"})
        or "switch" in f
        and not groups
        or "policy" in f
        and not {"rt", "other"} <= f
    ):
        raise ValueError("inconsistent PRESENT2 flags")

    def window(index: int, required: set[str]) -> PollWindow:
        other, rt = levels[index : index + 2]
        for value, policy in ((other, "other"), (rt, "rt")):
            if value != "?" and (policy not in f or not required <= f):
                raise ValueError("inconsistent PRESENT2 milestone")
        return {
            "other_ms": None if other == "?" else int(other),
            "rt_ms": None if rt == "?" else int(rt),
        }

    if "wait" in f:
        slot["first_wait"] = (
            "entered"
            if waiting
            else "timeout"
            if "timeout" in f
            else "error"
            if "error" in f
            else "ok"
        )
    if "counter" in f:
        slot["first_counter"] = "entered" if reading else "returned"
    slot.update(
        state=state,
        budget=budget,
        flags=flags,
        equal=window(0, {"equal"}),
        poll=window(2, {"poll"}),
        mixed=window(4, {"equal", "poll"}),
    )
    return slot


def present_poll(text: str) -> PresentPoll:
    first, replacement = text.split(" ")
    return {
        "order": "claim-only",
        "first": _poll_slot(first),
        "replacement": _poll_slot(replacement),
    }


class PresentSlot(TypedDict):
    state: str
    budget: str
    first_failure_policy: str
    through_failure: list[str] | None
    later: list[str] | None


class PresentSummary(TypedDict):
    order: Literal["claim-only"]
    first: PresentSlot
    replacement: PresentSlot


_PRESENT = (
    "ok",
    "timeout",
    "error",
    "base",
    "advanced",
    "equal",
    "unavailable",
    "decreased",
    "run8",
    "run64",
    "cpu1",
    "cpu10",
    "cpu50",
    "cpu90",
    "rt",
    "other",
    "policyunknown",
    "cpuunknown",
    "rt50",
    "rt90",
    "nextadvanced",
    "nextequal",
    "nextunknown",
)


def _phase(text: str) -> list[str] | None:
    if text == "unknown":
        return None
    flags = text.split("-")
    if flags != [name for name in _PRESENT if name in flags]:
        raise ValueError("invalid presentation classifications")
    return flags


def _slot(text: str) -> PresentSlot:
    state, *parts = text.split("/")
    result: PresentSlot = {
        "state": state,
        "budget": "unknown",
        "first_failure_policy": "unknown",
        "through_failure": None,
        "later": None,
    }
    if not parts and state in ("missing", "invalid", "unstable", "unknown"):
        return result
    budget, *fields = parts
    if budget not in ("truncated", "unknown"):
        raise ValueError("invalid presentation budget")
    result["budget"] = budget
    if not fields and state in ("phase-race", "unknown"):
        return result
    policy, before, after = fields
    first, later = _phase(before), _phase(after)
    if state != "observed" or not first:
        raise ValueError("invalid presentation claim")
    failures = {"timeout", "error"}.intersection(first)
    if policy == "none":
        if failures or later:
            raise ValueError("unexpected presentation phase")
    elif (
        policy not in ("rt", "other", "unknown")
        or len(failures) != 1
        or ("policyunknown" if policy == "unknown" else policy) not in first
    ):
        raise ValueError("invalid first wait failure")
    result.update(first_failure_policy=policy, through_failure=first, later=later)
    return result


def present_summary(text: str) -> PresentSummary:
    first, replacement = text.split(" ")
    return {
        "order": "claim-only",
        "first": _slot(first),
        "replacement": _slot(replacement),
    }


INTERFACE_TOTALS = (
    "carrier_changes",
    "rx_bytes",
    "tx_bytes",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
)


def interface_sample(data: str) -> dict[str, int] | None:
    if data == "unavailable":
        return None
    start, end, shift, replaced, carrier, *counts = data.split(" ")
    unsigned = [start, end, *counts]
    if (
        len(counts) != len(INTERFACE_TOTALS)
        or not all(re.fullmatch(r"0|[1-9][0-9]{0,19}", w) for w in unsigned)
        or not re.fullmatch(r"0|-?[1-9][0-9]{0,19}", shift)
        or replaced not in ("0", "1")
        or carrier not in ("0", "1", "?")
        or max(map(int, unsigned)) >= 2**64
        or abs(int(shift)) >= 2**64
        or int(end) < int(start)
    ):
        raise ValueError("invalid interface snapshot")
    row = dict(zip(INTERFACE_TOTALS, map(int, counts), strict=True))
    row.update(
        start_us=int(start),
        end_us=int(end),
        shift_us=int(shift),
        replaced=int(replaced),
    )
    if carrier != "?":
        row["carrier"] = int(carrier)
    return row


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


def display(
    data: str, _summary: Callable[[str, str, str], dict[str, object]]
) -> dict[str, object]:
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


def startup(data: str) -> dict[str, object]:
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


def startup2(data: str) -> dict[str, object]:
    legacy, _, token = data.rpartition(" ")
    report = startup(legacy)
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


def tracking(payload: str, previous_ms: int | None) -> "Tracking":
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


def interval(
    payload: str, previous_ms: int | None, keep: int, *, detailed: bool = False
) -> dict[str, Any]:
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
            values = {}
            if detailed and key == "lifecycle" and code.startswith("ph:"):
                code, speed, error = code.split(":")
                values = {
                    "speed_cm_s": _counter(speed, 65535),
                    "velocity_disagreement_cm_s": _counter(error, 65535),
                }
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
                events.append({"event": names[code], "ms": ms, **values})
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


def stock_report(text: str, previous_ms: int | None) -> dict[str, Any]:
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


def tracking_detail(text: str, previous_ms: int | None, stock: bool) -> dict[str, Any]:
    if text == "unavailable":
        return {"sample_ms": None, "incomplete": True, "gap": True}
    if stock:
        head, start, controller, daemon = text.rsplit(" ", 3)
        details = {"controllers": controller, "slamd": daemon}
        result = stock_report(head, previous_ms)
        result["start_ms"] = _counter(start, 9_999_999_999_999)
        result["gap"] |= result["start_ms"] != (previous_ms or 0)
    else:
        head, controller = text.rsplit(" ", 1)
        details = {"controllers": controller}
        result = interval(head, previous_ms, 16, detailed=True)
    if result["sample_ms"] is None or result["start_ms"] >= result["sample_ms"]:
        raise ValueError("invalid tracking detail window")
    window = result["sample_ms"] - result["start_ms"]
    for key, payload in details.items():
        report = _detail(payload, window, key == "slamd")
        result[key] = report
        if report.get("epoch") == "reset" or report["coverage"] != "observed":
            result["gap"] = True
    return result
