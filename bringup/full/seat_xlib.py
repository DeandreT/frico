# SPDX-License-Identifier: MIT
"""Guest-only, external X11 and full-composition checks for seat_xlib.c."""

import ctypes as c
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

WIDTH, HEIGHT = 1280, 800
PATCH = 48
IEND = b"\0\0\0\0IEND\xaeB`\x82"


def launch_history(
    trace: str, initial: int, programs: list[str]
) -> tuple[dict[int, int], int, list[str]]:
    """Follow observed forks and successful execs, including same-PID exec."""
    progress: dict[int, int] = {initial: 0}
    reached = 0
    events = []
    for line in trace.splitlines():
        if "sched_process_fork:" in line:
            parent, child = (int(n) for n in re.findall(r"pid=(\d+)", line))
            if parent in progress:
                progress[child] = progress[parent]
        elif "sched_process_exec:" in line:
            match = re.search(r"filename=(.*?) pid=(\d+) old_pid=(\d+)", line)
            if not match:
                raise ValueError("unrecognized exec trace")
            path, pid, old = match.groups()
            stage = progress.get(int(old))
            if stage is not None:
                if stage < len(programs) and path == programs[stage]:
                    stage += 1
                    reached = max(reached, stage)
                if int(old) != int(pid):
                    progress.pop(int(old), None)
                progress[int(pid)] = stage
        elif "sys_exit_execve:" in line or "sys_enter_exit_group:" in line:
            match = re.search(
                r"-(\d+)\s+.*?(sys_exit_execve|sys_enter_exit_group):\s*(?:error_code:\s*)?(-?(?:0x)?[0-9a-f]+)",
                line,
            )
            if match and int(match[1]) in progress:
                value = int(match[3], 0)
                depth = progress[int(match[1])]
                if match[2] == "sys_exit_execve":
                    if value >= 1 << 63:
                        value -= 1 << 64
                    if value < 0:
                        events.append(f"stage={depth} exec errno={-value}")
                else:
                    events.append(f"stage={depth} exit_group={value & 255}")
        elif "sched_process_exit:" in line:
            match = re.search(r"pid=(\d+)", line)
            if match:
                progress.pop(int(match[1]), None)
    return progress, reached, events


def lineage(trace: str, initial: int, client: int, programs: list[str]) -> None:
    progress, _, _ = launch_history(trace, initial, programs)
    if progress.get(client) != len(programs):
        raise ValueError("incomplete launch chain")


def expected(token: str, phase: int) -> tuple[int, int]:
    return int(token[:6], 16), int(token[6:12], 16) ^ (phase * 0xFFFFFF)


def record(text: str, token: str, phase: int, prior: int | None) -> int:
    nonce, stage, window, left, right = text.split()
    xid = int(window)
    if (
        nonce != token
        or stage != str(phase)
        or not 0 < xid <= 0xFFFFFFFF
        or (prior is not None and prior != xid)
        or (int(left, 16), int(right, 16)) != expected(token, phase)
    ):
        raise ValueError("wrong phase or window")
    return xid


def pixels(rgb: bytes, colors: tuple[int, int]) -> bool:
    if len(rgb) != WIDTH * HEIGHT * 3:
        raise ValueError("wrong composition size")
    for x, color in zip((296, 936), colors, strict=True):
        row = color.to_bytes(3, "big") * PATCH
        for y in range(376, 376 + PATCH):
            start = 3 * (y * WIDTH + x)
            if rgb[start : start + len(row)] != row:
                return False
    return True


def decode(data: bytes) -> bytes:
    if not data.endswith(IEND) or len(data) > 6_000_000:
        raise ValueError("missing or partial composition")
    png = c.CDLL("libpng16.so.16")
    # png_image begins with opaque pointer, version, width, height and format.
    image = (c.c_uint32 * 64)()
    image[2] = 1
    buf = c.create_string_buffer(data)
    try:
        if not png.png_image_begin_read_from_memory(image, buf, c.c_size_t(len(data))):
            raise ValueError("PNG header")
        if tuple(image[3:5]) != (WIDTH, HEIGHT):
            raise ValueError("PNG dimensions")
        image[5] = 2  # PNG_FORMAT_RGB
        out = c.create_string_buffer(WIDTH * HEIGHT * 3)
        if not png.png_image_finish_read(image, None, out, 0, None):
            raise ValueError("PNG decode")
        return out.raw
    finally:
        png.png_image_free(image)


def capture() -> bytes:
    with tempfile.TemporaryDirectory(dir=os.environ["XDG_RUNTIME_DIR"]) as folder:
        path = Path(folder) / "frame.png"
        os.mkfifo(path, 0o600)
        fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        try:
            subprocess.run(
                ["gamescopectl", "screenshot", str(path), "3"], timeout=8, check=True
            )
            end = time.monotonic() + 30
            data = bytearray()
            while not data.endswith(IEND):
                remaining = end - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    raise TimeoutError(f"composition bytes: {len(data)}")
                data.extend(os.read(fd, 65536))
                if len(data) > 6_000_000:
                    raise ValueError("oversize composition")
            return decode(bytes(data))
        finally:
            os.close(fd)


def drawable(window: int, colors: tuple[int, int]) -> None:
    x = c.CDLL("libX11.so.6")
    composite = c.CDLL("libXcomposite.so.1")
    x.XOpenDisplay.restype = x.XGetImage.restype = c.c_void_p
    x.XGetPixel.restype = composite.XCompositeNameWindowPixmap.restype = c.c_ulong
    display = c.c_void_p(x.XOpenDisplay(b":1"))
    if not display:
        raise ValueError("game Xwayland unavailable")
    try:
        fields = [c.c_uint() for _ in range(6)]
        if not x.XGetGeometry(
            display, window, c.byref(c.c_ulong()), *(c.byref(f) for f in fields)
        ) or tuple(f.value for f in fields[:4]) != (0, 0, WIDTH, HEIGHT):
            raise ValueError("window geometry")
        pixmap = composite.XCompositeNameWindowPixmap(display, window)
        if not pixmap:
            raise ValueError("no named pixmap")
        for target in (window, pixmap):
            for pos, color in zip((296, 936), colors, strict=True):
                im = c.c_void_p(
                    x.XGetImage(
                        display, target, pos, 376, PATCH, PATCH, c.c_ulong(-1), 2
                    )
                )
                if not im:
                    raise ValueError("no drawable")
                try:
                    for i in range(PATCH * PATCH):
                        if x.XGetPixel(im, i % PATCH, i // PATCH) & 0xFFFFFF != color:
                            raise ValueError("drawable mismatch")
                finally:
                    x.XDestroyImage(im)
        x.XFreePixmap(display, pixmap)
    finally:
        x.XCloseDisplay(display)


def compare(window: int, token: str, phase: int) -> None:
    """Keep the client waiting until a complete matching frame arrives."""
    signal.alarm(105)
    colors = expected(token, phase)
    for attempt in range(1, 3):
        drawable(window, colors)
        start = time.monotonic()
        try:
            match = pixels(capture(), colors)
        except (TimeoutError, ValueError, subprocess.SubprocessError) as exc:
            print("capture", phase, attempt, type(exc).__name__, str(exc), flush=True)
            continue
        print("composition", phase, attempt, match, start, time.monotonic(), flush=True)
        if match:
            drawable(window, colors)
            signal.alarm(0)
            return
    raise ValueError("no matching composition")


def window_gone(window: int) -> None:
    x = c.CDLL("libX11.so.6")
    x.XOpenDisplay.restype = c.c_void_p
    display = c.c_void_p(x.XOpenDisplay(b":1"))
    if not display:
        raise ValueError("display lost")
    try:
        root = x.XDefaultRootWindow(display)
        count = c.c_uint()
        children = c.POINTER(c.c_ulong)()
        if not x.XQueryTree(
            display,
            root,
            c.byref(c.c_ulong()),
            c.byref(c.c_ulong()),
            c.byref(children),
            c.byref(count),
        ):
            raise ValueError("cannot query Xwayland tree")
        if window in children[: count.value]:
            raise ValueError("window still present")
        if children:
            x.XFree(children)
    finally:
        x.XCloseDisplay(display)
