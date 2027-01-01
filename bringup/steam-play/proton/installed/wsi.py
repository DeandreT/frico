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


def require(ok: object) -> None:
    if not ok:
        raise ValueError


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
            events.append(value)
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
    require(0 < a <= b <= len(data) <= LIMIT and data.endswith(b"\n"))
    instance: list[bytes] = []
    device: list[bytes] = []
    stack = instance
    inserted = False
    loaded = False
    surface: list[bytes] = []
    teardown: list[bytes] = []
    offset = 0
    for raw in io.BytesIO(data):
        offset += len(raw)
        row = raw[:-1]
        if re.search(rb"trace:loaddll:.*Loaded .*\\swap12\.exe\b", row, re.IGNORECASE):
            require(not loaded and offset <= a)
            loaded = True
        if b"Insert instance layer" in row:
            require(loaded and not inserted and not stack and offset <= a)
            require(
                re.fullmatch(
                    rb'\[Vulkan Loader\] INFO \| LAYER: +Insert instance layer "'
                    + LAYER
                    + rb'" \(.+\)',
                    row,
                )
            )
            inserted = True
        if b"vkCreateDevice layer callstack" in row:
            require(
                instance and instance[-1] == b"<Drivers>" and not device and offset <= a
            )
            require(
                re.fullmatch(
                    rb"\[Vulkan Loader\] DRIVER: +vkCreateDevice layer callstack setup to:",
                    row,
                )
            )
            stack = device
            stack.append(b"device")
        elif b"vkCreateInstance layer callstack" in row:
            require(loaded and not stack and offset <= a)
            require(
                re.fullmatch(
                    rb"\[Vulkan Loader\] LAYER: +vkCreateInstance layer callstack setup to:",
                    row,
                )
            )
            stack.append(b"instance")
        elif stack and stack[-1] not in (b"<Drivers>", b"<Device>"):
            require(
                offset <= a
                and row.startswith(
                    (b"[Vulkan Loader] LAYER: ", b"[Vulkan Loader] DRIVER: ")
                )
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
        require(
            mapped
            and row.startswith(PREFIX)
            and instance
            and instance[-1] == b"<Drivers>"
        )
        msg = row[len(PREFIX) :]
        if b"Not a gamescope swapchain" in msg:
            raise ValueError
        if msg.startswith(b"Swapchain received new refresh cycle:"):
            require(len(surface) == 4 and not teardown)
        elif msg.startswith((b"Destroying swapchain:", b"Destroyed swapchain:")):
            require(offset - len(raw) >= b and len(teardown) < 2)
            teardown.append(msg)
        elif msg.startswith(
            (
                b"Creating Gamescope surface",
                b"Made gamescope surface",
                b"Creating swapchain",
                b"Created swapchain",
            )
        ):
            require(offset <= a and len(surface) < 4)
            if len(surface) >= 2:
                require(device and device[-1] == b"<Device>")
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
            raise ValueError
    require(mapped == inserted)
    expected = [*STACK, LAYER, b"||"] if inserted else STACK
    require(instance == [b"instance", *expected, b"<Drivers>"])
    require(device == [b"device", *expected, b"<Device>"])
    if not mapped:
        return "direct"
    start, made, decision, created = surface
    window = b"0x%x" % xid
    require(start == b"Creating Gamescope surface: xid: " + window)
    require(made == b"Made gamescope surface for xid: " + window)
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
        raise ValueError
    if teardown:
        require(
            teardown
            == [
                b"Destroying swapchain: " + chain[1],
                b"Destroyed swapchain: " + chain[1],
            ]
        )
    # DXGI supplies no matching pair of compositor timing IDs.
    return "override-requested" if flip[1] == b"true" else "fallback"


def route(home: Path, lines: list[str]) -> str:
    """Read only the caller's existing disposable file, after both drains."""
    try:
        pair = renderer(lines)
        fd = os.open(home / "readback.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as log:
            info = os.fstat(fd)
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_size <= LIMIT
            )
            data = log.read(LIMIT + 1)
            require(len(data) == info.st_size)
        return classify(data, *pair)
    except (OSError, ValueError):
        return "unknown"
