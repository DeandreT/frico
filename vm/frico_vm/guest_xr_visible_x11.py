# SPDX-License-Identifier: MIT
"""Wait for actual pixels in the focused Monado X11 window before capture."""

from __future__ import annotations

import ctypes as C
from pathlib import Path
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from _ctypes import CFuncPtr, _Pointer

WINDOW = C.c_ulong
INT = C.c_int
DISPLAY = C.c_void_p


class Attrs(C.Structure):
    _fields_ = [
        *((name, INT) for name in ("x", "y", "width", "height", "border", "depth")),
        ("visual", C.c_void_p),
        ("root", WINDOW),
        *(
            (name, INT)
            for name in ("kind", "bit_gravity", "win_gravity", "backing_store")
        ),
        ("backing_planes", WINDOW),
        ("backing_pixel", WINDOW),
        ("save_under", INT),
        ("colormap", WINDOW),
        ("map_installed", INT),
        ("map_state", INT),
        *((name, C.c_long) for name in ("all_events", "your_events", "unpropagated")),
        ("override", INT),
        ("screen", C.c_void_p),
    ]


class Visual(C.Structure):
    _fields_ = [
        ("ext_data", C.c_void_p),
        ("id", WINDOW),
        ("kind", INT),
        ("red", WINDOW),
        ("green", WINDOW),
        ("blue", WINDOW),
    ]


if TYPE_CHECKING:
    _ArgumentType = type[
        C.c_void_p
        | C.c_char_p
        | C.c_ulong
        | C.c_int
        | C.c_uint
        | CFuncPtr
        | _Pointer[C.c_ulong]
        | _Pointer[C.c_int]
        | _Pointer[C.c_char_p]
        | _Pointer[Attrs]
    ]


xlib = C.CDLL("libX11.so.6")


def api(name: str, result: type[object], *args: _ArgumentType) -> CFuncPtr:
    function: CFuncPtr = getattr(xlib, name)
    function.restype = result
    function.argtypes = args
    return function


ERR_HANDLER = C.CFUNCTYPE(INT, DISPLAY, C.c_void_p)
ignore_xerror = ERR_HANDLER(lambda *_: 0)
api("XSetErrorHandler", C.c_void_p, ERR_HANDLER)(ignore_xerror)
open_display = api("XOpenDisplay", DISPLAY, C.c_char_p)
close_display = api("XCloseDisplay", INT, DISPLAY)
focused = api("XGetInputFocus", INT, DISPLAY, C.POINTER(WINDOW), C.POINTER(INT))
attributes = api("XGetWindowAttributes", INT, DISPLAY, WINDOW, C.POINTER(Attrs))
title = api("XFetchName", INT, DISPLAY, WINDOW, C.POINTER(C.c_char_p))
free = api("XFree", INT, C.c_void_p)
image_for = api(
    "XGetImage", C.c_void_p, DISPLAY, WINDOW, INT, INT, C.c_uint, C.c_uint, WINDOW, INT
)
pixel = api("XGetPixel", WINDOW, C.c_void_p, INT, INT)
destroy_image = api("XDestroyImage", INT, C.c_void_p)


def stereo_patterns(display: int) -> bool:
    window, revert = WINDOW(), INT()
    record = Attrs()
    focused(display, C.byref(window), C.byref(revert))
    if window.value <= 1 or not attributes(display, window, C.byref(record)):
        return False
    if (record.width, record.height, record.map_state, record.override) != (
        640,
        240,
        2,
        0,
    ):
        return False
    name = C.c_char_p()
    if not title(display, window, C.byref(name)):
        return False
    try:
        if name.value != b"Monado":
            return False
    finally:
        free(name)
    image = image_for(display, window, 0, 0, 640, 240, WINDOW(-1).value, 2)
    if not image:
        return False
    try:
        masks = C.cast(record.visual, C.POINTER(Visual)).contents
        channels = (masks.red, masks.green, masks.blue)
        if not all(channels):
            return False
        factors = [(mask, mask & -mask, mask // (mask & -mask)) for mask in channels]

        def color(x: int, y: int, bright: tuple[int, int, int]) -> bool:
            value = pixel(image, x, y)
            levels = tuple(
                (value & mask) // low * 255 // maximum for mask, low, maximum in factors
            )
            return all(
                level >= 150 if on else level <= 70 for level, on in zip(levels, bright)
            )

        for offset, bg, center in (
            (0, (1, 0, 0), (0, 0, 1)),
            (320, (0, 1, 0), (1, 1, 0)),
        ):
            for y in (32, 206):
                if not all(color(offset + x, y, bg) for x in (48, 160, 272)):
                    return False
            for y in (82, 110, 138):
                if not all(color(offset + x, y, center) for x in (120, 160, 200)):
                    return False
                if not all(color(offset + x, y, bg) for x in (48, 272)):
                    return False
        same, _ = WINDOW(), INT()
        focused(display, C.byref(same), C.byref(_))
        return same.value == window.value
    finally:
        destroy_image(image)


def main() -> int:
    d = open_display(None)
    if not d:
        return 1
    progress = Path("/run/xr/count")
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            count = int(progress.read_text()) if progress.is_file() else 0
            if 8 <= count <= 96 and stereo_patterns(d):
                # The controller can only request one screenshot once this
                # record is published. No X writes or screenshot retries.
                ready = Path("/run/xr/inspect.tmp")
                ready.write_text(f"{count}\n")
                ready.rename("/run/xr/inspect-ready")
                return 0
            time.sleep(0.12)
        return 1
    finally:
        close_display(d)


if __name__ == "__main__":
    raise SystemExit(main())
