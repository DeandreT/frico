# SPDX-License-Identifier: MIT
"""Native seat observer adapted from #1007's seat_pixels.py."""

import ctypes as c
import os
from pathlib import Path
import select
import struct
import subprocess as sp
import sys
import tempfile
import time
import zlib

W, H = 800, 600
RED, CYAN = b"\xff\0\0", b"\0\xff\xff"


def expected(phase: int) -> bytes:
    left = (100, 500)[phase]
    flat = RED * W * 150
    return flat + (RED * left + CYAN * 200 + RED * (600 - left)) * 300 + flat


def score(rgb: bytes, phase: int, baseline: bytes | None) -> tuple[bool, int]:
    if len(rgb) != W * H * 3:
        raise ValueError("incorrect RGB extent")
    changed = -1
    if baseline is not None:
        # Both accepted frames have only red and cyan, whose red components differ.
        if baseline == expected(0) and rgb == expected(1):
            changed = sum(a != b for a, b in zip(baseline[::3], rgb[::3], strict=True))
        else:
            changed = sum(
                a != b
                for a, b in zip(
                    struct.iter_unpack("3s", baseline),
                    struct.iter_unpack("3s", rgb),
                    strict=True,
                )
            )
    return rgb == expected(phase) and (not phase or changed == 120000), changed


def complete(data: bytearray) -> bool:
    if len(data) < 8:
        return False
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("signature")
    pos = 8
    while pos + 12 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, pos)
        end = pos + 12 + size
        if end > len(data):
            return False
        if (
            zlib.crc32(data[pos + 4 : end - 4])
            != struct.unpack_from(">I", data, end - 4)[0]
        ):
            raise ValueError("CRC")
        if pos == 8 and (
            kind != b"IHDR"
            or size != 13
            or struct.unpack_from(">IIB", data, 16) != (W, H, 8)
            or data[25] not in (2, 6)
        ):
            raise ValueError("IHDR")
        if kind == b"IEND":
            if size or end != len(data):
                raise ValueError("IEND")
            return True
        pos = end
    return False


class Image(c.Structure):
    _fields_ = [
        ("opaque", c.c_void_p),
        ("version", c.c_uint),
        ("width", c.c_uint),
        ("height", c.c_uint),
        ("format", c.c_uint),
        ("flags", c.c_uint),
        ("entries", c.c_uint),
        ("error", c.c_uint),
        ("message", c.c_char * 64),
    ]


def decode(data: bytearray) -> bytes:
    if not complete(data):
        raise ValueError("incomplete PNG")
    png = c.CDLL("libpng16.so.16")
    image = Image(version=1)
    # libpng retains this address after begin_read returns.
    source = (c.c_ubyte * len(data)).from_buffer(data)
    rgba = c.create_string_buffer(W * H * 4)
    try:
        if not png.png_image_begin_read_from_memory(
            c.byref(image), source, c.c_size_t(len(data))
        ):
            raise ValueError("PNG header")
        if (image.width, image.height) != (W, H):
            raise ValueError("size")
        image.format = 3  # PNG_FORMAT_RGBA
        if not png.png_image_finish_read(c.byref(image), None, rgba, 0, None):
            raise ValueError("PNG decode")
        pixels = bytearray(rgba.raw)
        del pixels[3::4]
        return bytes(pixels)
    finally:
        png.png_image_free(c.byref(image))


def event(*args: object) -> None:
    print(round(time.monotonic(), 3), *args, file=sys.stderr, flush=True)


def composition() -> bytes:
    with tempfile.TemporaryDirectory(dir=os.environ["XDG_RUNTIME_DIR"]) as directory:
        fifo = Path(directory) / "full.png"
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        data = bytearray()
        try:
            event("request")
            cmd = sp.run(
                ["gamescopectl", "screenshot", fifo, "3"],
                timeout=8,
                check=False,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            )
            event("command", cmd.returncode)
            cmd.check_returncode()
            end = time.monotonic() + 30
            while time.monotonic() < end:
                if not select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
                    break
                data.extend(os.read(fd, 65536))
                if len(data) > 6000000:
                    raise ValueError("oversized PNG")
                if data.endswith(b"IEND\xaeB`\x82") and complete(data):
                    event("IEND", len(data))
                    return decode(data)
            raise TimeoutError(f"PNG bytes={len(data)}")
        finally:
            os.close(fd)


class XImage(c.Structure):
    _fields_ = (
        [(n, c.c_int) for n in ("w", "h", "offset", "format")]
        + [("data", c.c_void_p)]
        + [
            (n, c.c_int)
            for n in ("order", "unit", "bitorder", "pad", "depth", "stride", "bpp")
        ]
        + [(n, c.c_ulong) for n in ("red", "green", "blue")]
    )


class Visual(c.Structure):
    _fields_ = [
        ("ext", c.c_void_p),
        ("id", c.c_ulong),
        ("kind", c.c_int),
        ("red", c.c_ulong),
        ("green", c.c_ulong),
        ("blue", c.c_ulong),
    ]


def drawable(mode: str) -> bytes:
    # Short-lived worker: X errors and blocked calls cannot strand the PE.
    x = c.CDLL("libX11.so.6")
    x.XOpenDisplay.restype = c.c_void_p
    d = c.c_void_p(x.XOpenDisplay(b":1"))
    if not d or x.XDisplayWidth(d, 0) != W or x.XDisplayHeight(d, 0) != H:
        raise ValueError("game screen")
    root = x.XDefaultRootWindow(d)
    focus, unused = c.c_ulong(), c.c_int()
    x.XGetInputFocus(d, c.byref(focus), c.byref(unused))
    children = c.POINTER(c.c_ulong)()
    parent, tree, count = c.c_ulong(), c.c_ulong(), c.c_uint()
    if not x.XQueryTree(
        d, root, c.byref(tree), c.byref(parent), c.byref(children), c.byref(count)
    ):
        raise ValueError("window tree")
    matches = []
    for child_id in children[: count.value] if count.value else []:
        name = c.c_char_p()
        if (
            x.XFetchName(d, c.c_ulong(child_id), c.byref(name))
            and name.value == b"FricoSwap"
        ):
            matches.append(child_id)
    (win,) = matches
    window = c.c_ulong(win)
    event(mode, "XID", win, "focused", focus.value == win)
    # XWindowAttributes: inspect only the ABI prefix through map_state.
    attrs = (c.c_ulong * 64)()
    if not x.XGetWindowAttributes(d, window, attrs):
        raise ValueError("window")
    raw = bytes(attrs)
    if (
        struct.unpack_from("ii", raw, 8) != (W, H)
        or struct.unpack_from("i", raw, 92)[0] != 2
    ):
        raise ValueError("geometry/map state")
    tx, ty, child = c.c_int(), c.c_int(), c.c_ulong()
    if not x.XTranslateCoordinates(
        d, window, root, 0, 0, c.byref(tx), c.byref(ty), c.byref(child)
    ):
        raise ValueError("translate")
    if tx.value or ty.value:
        raise ValueError("window offset")
    if mode == "id":
        if focus.value != win:
            raise ValueError("natural focus is not FricoSwap")
        return str(win).encode()
    visual = Visual.from_address(attrs[3])
    masks = (0xFF0000, 0xFF00, 0xFF)
    depth = struct.unpack_from("i", raw, 20)[0]
    if depth not in (24, 32) or (visual.red, visual.green, visual.blue) != masks:
        raise ValueError("window visual")
    if mode == "pixmap":
        comp = c.CDLL("libXcomposite.so.1")
        comp.XCompositeNameWindowPixmap.restype = c.c_ulong
        win = comp.XCompositeNameWindowPixmap(d, window)
    x.XGetImage.restype = c.POINTER(XImage)
    image = x.XGetImage(d, c.c_ulong(win), 0, 0, W, H, c.c_ulong(-1), 2).contents
    # Pixmaps do not carry a visual. Xlib can leave all three masks zero.
    allowed = (masks, (0, 0, 0)) if mode == "pixmap" else (masks,)
    if (
        (
            image.w,
            image.h,
            image.offset,
            image.format,
            image.order,
            image.depth,
            image.bpp,
        )
        != (W, H, 0, 2, 0, depth, 32)
        or (image.red, image.green, image.blue) not in allowed
        or not W * 4 <= image.stride <= W * 8
    ):
        raise ValueError("XImage layout")
    buf = c.string_at(image.data, image.stride * H)
    rgb = bytearray(W * H * 3)
    for y in range(H):
        row = buf[y * image.stride : y * image.stride + W * 4]
        for channel in range(3):
            rgb[y * W * 3 + channel : (y + 1) * W * 3 : 3] = row[2 - channel :: 4]
    return f"{window.value} {int(focus.value == window.value)}\n".encode() + rgb


if __name__ == "__main__":
    if os.getuid() != 1000 or not Path("/run/frico-proton-guest").is_file():
        raise SystemExit("private seat required")
    sys.stdout.buffer.write(
        composition() if sys.argv[1] == "full" else drawable(sys.argv[1])
    )
