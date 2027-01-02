# SPDX-License-Identifier: MIT
"""Optional route evidence for an already accepted, single-window Proton pair."""

import io
import os
from pathlib import Path
import re
import stat

LIMIT = 8 << 20
LAYER = b"VK_LAYER_FROG_gamescope_wsi_aarch64"
PREFIX = b"[Gamescope WSI] "
STACK = [b"<Application>", b"||", b"<Loader>", b"||"]
INSERT_ROW = re.compile(
    rb'\[Vulkan Loader\] INFO \| LAYER: +Insert instance layer "([^"\r\n]+)" \(([^)\r\n]+)\)'
)
ROUTE_PATTERN = (
    rb"direct|fallback|override-requested|unknown(?: (?:renderer|log|boundary|"
    rb"truncated|executable|"
    rb"insertion(?:-(?:syntax|layer|duplicate|boundary|order))?|"
    rb"instance|device|mapping|layer|refresh|surface|swapchain|teardown))?"
)
INSERT_DETAIL_PATTERN = (
    rb"(?:pre|in-inst|post-inst|in-dev|post-dev|after-a|after-b) "
    rb"(?:gamescope|gamescope-arch|mesa-select|mesa-other|valve-overlay|"
    rb"valve-fossilize|valve-other|other-layer|no-loader|interleaved|bad-tag|bad-body) "
    rb"[0-9+]{6}"
)


class Rejection(ValueError):
    """Only fixed stage names and bounded summaries may cross the boundary."""

    def __init__(self, stage: str, detail: str | None = None) -> None:
        super().__init__(stage)
        self.stage = stage
        self.detail = detail


def _cap(count: int) -> str:
    return str(count) if count < 10 else "+"


def _syntax_kind(row: bytes) -> str:
    if not row.startswith(b"[Vulkan Loader] "):
        return "interleaved" if b"[Vulkan Loader] " in row else "no-loader"
    if not row.startswith(b"[Vulkan Loader] INFO | LAYER: "):
        return "bad-tag"
    return "bad-body"


def _layer_kind(name: bytes) -> str:
    if name == LAYER:
        return "gamescope"
    if name.startswith(b"VK_LAYER_FROG_gamescope_wsi"):
        return "gamescope-arch"
    if name == b"VK_LAYER_MESA_device_select":
        return "mesa-select"
    if name.startswith(b"VK_LAYER_MESA_"):
        return "mesa-other"
    if name.startswith(b"VK_LAYER_VALVE_steam_overlay"):
        return "valve-overlay"
    if name.startswith(b"VK_LAYER_VALVE_steam_fossilize"):
        return "valve-fossilize"
    if name.startswith(b"VK_LAYER_VALVE_"):
        return "valve-other"
    return "other-layer"


def _insertion_context(
    offset: int, a: int, b: int, stack: list[bytes], device: list[bytes]
) -> str:
    if offset > b:
        return "after-b"
    if offset > a:
        return "after-a"
    if not stack:
        return "pre"
    if stack is device:
        return "post-dev" if stack[-1] == b"<Device>" else "in-dev"
    return "post-inst" if stack[-1] == b"<Drivers>" else "in-inst"


def _insertion_summary(
    data: bytes,
    a: int,
    b: int,
    offset: int,
    stack: list[bytes],
    device: list[bytes],
    kind: str,
) -> str:
    ctx = _insertion_context(offset, a, b, stack, device)
    gamescope = other = syntax = late = instances = devices = 0
    pos = 0
    seen_load = False
    for raw in io.BytesIO(data):
        pos += len(raw)
        line = raw[:-1]
        if not seen_load and re.search(
            rb"trace:loaddll:.*Loaded .*\\swap12\.exe\b", line, re.IGNORECASE
        ):
            seen_load = True
        if not seen_load:
            continue
        if b"Insert instance layer" in line:
            if pos > a:
                late += 1
            else:
                matched = INSERT_ROW.fullmatch(line)
                if not matched:
                    syntax += 1
                elif matched.group(1) == LAYER:
                    gamescope += 1
                else:
                    other += 1
        if pos <= a:
            if b"vkCreateInstance layer callstack" in line:
                instances += 1
            elif b"vkCreateDevice layer callstack" in line:
                devices += 1
    counts = "".join(
        _cap(n) for n in (gamescope, other, syntax, late, instances, devices)
    )
    return f"{ctx} {kind} {counts}"


def require(ok: object, stage: str = "renderer") -> None:
    if not ok:
        raise Rejection(stage)


def renderer(lines: list[str]) -> tuple[int, bool, int, int]:
    """Both pidfd-backed samples must agree with the seat's focused XID."""
    events = []
    for row in lines:
        if re.search(
            r" (?:wsi-boundary|runtime XID|runtime PRESENT|renderer \d+ gamescope-wsi-mapped) ",
            row,
        ):
            stamp, _, value = row.partition(" ")
            require(re.fullmatch(r"\d+\.\d+", stamp))
            if value.startswith("wsi-boundary "):
                require(
                    re.fullmatch(r"wsi-boundary (first|second) \d{1,8}", value),
                    "boundary",
                )
            events.append(value)
    require(len(events) == 8)
    first, one, mapping, window, second, two, other, again = events
    for fence, present in enumerate((one, two), 1):
        require(
            re.fullmatch(
                rf"runtime PRESENT fence={fence} wrong=0 adapter=(llvmpipe|lavapipe)",
                present,
            )
        )
    require(mapping == other and window == again)
    mapped = re.fullmatch(
        r"renderer [1-9]\d* gamescope-wsi-mapped (True|False)", mapping
    )
    xid = re.fullmatch(r"runtime XID b'([1-9]\d{0,9})'", window)
    a = re.fullmatch(r"wsi-boundary first (\d{1,8})", first)
    b = re.fullmatch(r"wsi-boundary second (\d{1,8})", second)
    flag = mapped[1] if mapped else None
    if not (isinstance(flag, str) and xid and a and b):
        raise ValueError
    require(int(xid[1]) < 2**32)
    return int(xid[1]), flag == "True", int(a[1]), int(b[1])


def classify(data: bytes, xid: int, mapped: bool, a: int, b: int) -> str:
    """Reject ambiguous wrapper-wide output, including a second Vulkan client."""
    require(0 < a <= b <= len(data) <= LIMIT, "boundary")
    require(data.endswith(b"\n"), "truncated")
    instance: list[bytes] = []
    device: list[bytes] = []
    stack = instance
    expected = STACK
    inserted = False
    loaded = False
    surface: list[bytes] = []
    teardown: list[bytes] = []
    offset = 0
    for raw in io.BytesIO(data):
        offset += len(raw)
        row = raw[:-1]
        if re.search(rb"trace:loaddll:.*Loaded .*\\swap12\.exe\b", row, re.IGNORECASE):
            require(not loaded and offset <= a, "executable")
            loaded = True
        if (
            b"Insert instance layer" in row
            or b"vkCreateInstance layer callstack" in row
            or b"vkCreateDevice layer callstack" in row
        ):
            require(loaded, "executable")
        if b"Insert instance layer" in row:
            matched = INSERT_ROW.fullmatch(row)
            if not matched:
                raise Rejection(
                    "insertion-syntax",
                    _insertion_summary(
                        data, a, b, offset, stack, device, _syntax_kind(row)
                    ),
                )
            layer_name = matched.group(1)
            if layer_name != LAYER:
                raise Rejection(
                    "insertion-layer",
                    _insertion_summary(
                        data, a, b, offset, stack, device, _layer_kind(layer_name)
                    ),
                )
            if inserted:
                raise Rejection(
                    "insertion-duplicate",
                    _insertion_summary(data, a, b, offset, stack, device, "gamescope"),
                )
            if offset > a:
                raise Rejection(
                    "insertion-boundary",
                    _insertion_summary(data, a, b, offset, stack, device, "gamescope"),
                )
            if stack:
                raise Rejection(
                    "insertion-order",
                    _insertion_summary(data, a, b, offset, stack, device, "gamescope"),
                )
            inserted = True
            expected = [*STACK, LAYER, b"||"]
        if b"vkCreateDevice layer callstack" in row:
            require(instance == [b"instance", *expected, b"<Drivers>"], "instance")
            require(not device and offset <= a, "device")
            require(
                re.fullmatch(
                    rb"\[Vulkan Loader\] DRIVER: +vkCreateDevice layer callstack setup to:",
                    row,
                ),
                "device",
            )
            stack = device
            stack.append(b"device")
        elif b"vkCreateInstance layer callstack" in row:
            require(not stack and offset <= a, "instance")
            require(
                re.fullmatch(
                    rb"\[Vulkan Loader\] LAYER: +vkCreateInstance layer callstack setup to:",
                    row,
                ),
                "instance",
            )
            stack.append(b"instance")
        elif stack and stack[-1] not in (b"<Drivers>", b"<Device>"):
            # Mixed DRIVER | LAYER records print DRIVER. Layer metadata,
            # names and their trailing separators are LAYER-only.
            structural = stack is device and (
                len(stack) <= len(STACK) or len(stack) == len(expected) + 1
            )
            prefix = b"DRIVER" if structural else b"LAYER"
            require(
                offset <= a and row.startswith(b"[Vulkan Loader] " + prefix + b": "),
                "device" if stack is device else "instance",
            )
            field = row.partition(b": ")[2].strip()
            if not inserted or not field.startswith(
                (
                    b"Type:",
                    b"Enabled By:",
                    b"Disable Env Var:",
                    b"This layer ",
                    b"Manifest:",
                    b"Library:",
                )
            ):
                stack.append(field)
        if b"[Gamescope WSI]" not in row:
            continue
        require(instance == [b"instance", *expected, b"<Drivers>"], "instance")
        require(mapped and inserted, "mapping")
        require(row.startswith(PREFIX), "layer")
        msg = row[len(PREFIX) :]
        if b"Not a gamescope swapchain" in msg:
            raise Rejection("layer")
        if msg.startswith(b"Swapchain received new refresh cycle:"):
            require(
                len(surface) == 4
                and not teardown
                and re.fullmatch(
                    rb"Swapchain received new refresh cycle: \d+\.\d{2}ms", msg
                ),
                "refresh",
            )
        elif msg.startswith((b"Destroying swapchain:", b"Destroyed swapchain:")):
            require(offset - len(raw) >= b and len(teardown) < 2, "teardown")
            teardown.append(msg)
        elif msg.startswith(
            (
                b"Creating Gamescope surface",
                b"Made gamescope surface",
                b"Creating swapchain",
                b"Created swapchain",
            )
        ):
            require(offset <= a and len(surface) < 4, "surface")
            if len(surface) >= 2:
                require(device == [b"device", *expected, b"<Device>"], "device")
            surface.append(msg)
        elif msg.startswith(
            (
                b"Failed",
                b"Refusing",
                b"Swapchain retired",
                b"Forcing swapchain recreation",
                b"CreateSwapchainKHR:",
                b"QueuePresentKHR:",
            )
        ):
            raise Rejection("layer")
    require(loaded, "executable")
    require(instance == [b"instance", *expected, b"<Drivers>"], "instance")
    require(device == [b"device", *expected, b"<Device>"], "device")
    require(mapped == inserted, "mapping")
    if not mapped:
        return "direct"
    require(len(surface) == 4, "surface")
    start, made, decision, created = surface
    window = b"0x%x" % xid
    require(start == b"Creating Gamescope surface: xid: " + window, "surface")
    require(made == b"Made gamescope surface for xid: " + window, "surface")
    flip = re.fullmatch(
        b"Creating swapchain for xid: "
        + window
        + rb" - oldSwapchain: \(nil\) - provided minImageCount: \d+ - minImageCount: [1-9]\d*"
        rb" - format: \S+ - colorspace: \S+ - flip: (true|false)",
        decision,
    )
    chain = re.fullmatch(
        b"Created swapchain for xid: "
        + window
        + rb" swapchain: (0x[1-9a-f][0-9a-f]*) - imageCount: [1-9]\d*",
        created,
    )
    if not flip or not chain:
        raise Rejection("swapchain")
    if teardown:
        require(
            teardown
            == [
                b"Destroying swapchain: " + chain[1],
                b"Destroyed swapchain: " + chain[1],
            ],
            "teardown",
        )
    # DXGI supplies no matching pair of compositor timing IDs.
    return "override-requested" if flip[1] == b"true" else "fallback"


def diagnose(home: Path, lines: list[str]) -> tuple[str, str | None, str | None]:
    """Read only the caller's existing disposable file, after both drains."""
    try:
        pair = renderer(lines)
        fd = os.open(home / "readback.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as log:
            info = os.fstat(fd)
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_size <= LIMIT,
                "log",
            )
            data = log.read(LIMIT + 1)
            require(len(data) == info.st_size, "log")
        return classify(data, *pair), None, None
    except Rejection as exc:
        return "unknown", exc.stage, exc.detail
    except OSError:
        return "unknown", "log", None
    except ValueError:
        return "unknown", "renderer", None


def route(home: Path, lines: list[str]) -> tuple[str, str | None]:
    """Return only the route verdict and optional fixed rejection stage."""
    verdict, rejection, _ = diagnose(home, lines)
    return verdict, rejection
