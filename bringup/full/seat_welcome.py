# SPDX-License-Identifier: MIT
"""Read only the two approved welcome regions in the disposable Frame guest."""

import ctypes as c
import hashlib
import os
from pathlib import Path
import re
import select
import signal
import subprocess as sp
import sys
import tempfile
import time

REGIONS = ((277, 177, 218, 384), (574, 715, 132, 55))
REFERENCE = "74748a0a9712d5e012bd3758f6bc026e51dc82e1e61e4e68b6a1b13c0090afaf"
clock = time.monotonic


def log(*fields: object) -> None:
    print("VIS", f"{clock():.3f}", *fields, flush=True)


def score(data: bytes | None, target: bytes) -> tuple[str, float | None]:
    if data is None:
        return "unreadable", None
    if len(data) != len(target):
        return "format", None
    error = sum(abs(a - b) for a, b in zip(data, target, strict=True))
    status = "match" if error < 6 * len(data) else "different"
    if data.count(data[:1]) == len(data):
        status = "uniform"
    return status, round(error / len(data), 3)


class Sequence:
    def __init__(self, reference: bytes) -> None:
        self.targets = reference[: 218 * 384], reference[218 * 384 :]
        self.window = self.start = self.last = None
        self.previous = [set(), set()]

    def bind(self, window: tuple[str, int], changed: bool = False) -> None:
        if changed or (self.window is not None and self.window != window):
            raise RuntimeError("surface-replaced")
        self.window = window

    def sample(self, frames: list[tuple[bytes | None, ...]], now: float) -> float:
        good = len(frames) == 3
        for i, target in enumerate(self.targets):
            values = [f[i] for f in frames]
            results = [score(v, target) for v in values]
            same = values[0] is not None and values[0] == values[1]
            stale = (
                same
                and len(values) == 3
                and values[2] != values[0]
                and values[2] in self.previous[i]
            )
            if same and results[0][0] in ("different", "match"):
                self.previous[i].add(values[0])
            log(("controller", "continue")[i], results, "earlier-composition", stale)
            good &= all(s == "match" for s, _ in results) and not stale
        if not good or (self.last is not None and now - self.last > 30):
            self.start = None
        if good and self.start is None:
            self.start = now
        self.last = now
        return 0 if self.start is None else now - self.start


def request() -> bytes:
    with tempfile.TemporaryDirectory(dir="/run/user/1000") as folder:
        fifo = Path(folder) / "frame.png"
        os.mkfifo(fifo, 0o600)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        try:
            log("composition-request")
            with sp.Popen(
                ["gamescopectl", "screenshot", str(fifo), "3"],
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
            ) as cmd:
                try:
                    buf = bytearray()
                    end = clock() + 22
                    while clock() < end and len(buf) < 6000000:
                        if cmd.poll() not in (None, 0):
                            raise RuntimeError("composition-command")
                        if select.select([fd], [], [], 0.2)[0]:
                            buf.extend(os.read(fd, 65536))
                            if buf.endswith(b"\0\0\0\0IEND\xaeB`\x82"):
                                if cmd.wait(3):
                                    raise RuntimeError("composition-status")
                                return bytes(buf)
                    raise RuntimeError("composition-incomplete")
                finally:
                    if cmd.poll() is None:
                        cmd.kill()
        finally:
            os.close(fd)


def png(data: bytes) -> tuple[bytes, ...]:
    lib = c.CDLL("libpng16.so.16")
    image = c.create_string_buffer(192)
    info = (c.c_uint * 4).from_buffer(image, c.sizeof(c.c_void_p))
    info[0] = 1
    try:
        if not lib.png_image_begin_read_from_memory(image, data, c.c_size_t(len(data))):
            raise RuntimeError("png-header")
        if tuple(info[1:3]) != (1280, 800):
            raise RuntimeError("png-size")
        info[3] = 3  # PNG_FORMAT_RGBA
        out = c.create_string_buffer(1280 * 800 * 4)
        if not lib.png_image_finish_read(image, None, out, 0, None):
            raise RuntimeError("png-decode")
        return tuple(
            b"".join(
                out[(j * 1280 + x) * 4 + 1 : (j * 1280 + x + w) * 4 : 4]
                for j in range(y, y + h)
            )
            for x, y, w, h in REGIONS
        )
    finally:
        lib.png_image_free(image)


P, U, I = c.c_void_p, c.c_ulong, c.c_int


class Image(c.Structure):
    _fields_ = (
        [(k, I) for k in ("width", "height", "offset", "format")]
        + [("data", P)]
        + [
            (k, I)
            for k in ("order", "unit", "bitorder", "pad", "depth", "stride", "bpp")
        ]
        + [("red", U), ("green", U)]
    )


def function(lib: c.CDLL, name: str, result: type, *args: type) -> c._CFuncPtr:
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


class Surfaces:
    def __init__(self) -> None:
        x = c.CDLL("libX11.so.6")
        self.errors = []
        self.handler = c.CFUNCTYPE(I, P, P)(self.error)
        function(x, "XSetErrorHandler", P, P)(self.handler)
        self.sync = function(x, "XSync", I, P, I)
        self.pending = function(x, "XPending", I, P)
        self.watch = function(x, "XSelectInput", I, P, U, c.c_long)
        self.get = function(
            x, "XGetImage", c.POINTER(Image), P, U, I, I, c.c_uint, c.c_uint, U, I
        )
        self.destroy = function(x, "XDestroyImage", I, c.POINTER(Image))
        self.free = function(x, "XFreePixmap", I, P, U)
        self.name = function(
            c.CDLL("libXcomposite.so.1"), "XCompositeNameWindowPixmap", U, P, U
        )
        self.connections = {}
        self.window_depth = None
        for display in (":0", ":1"):
            conn = function(x, "XOpenDisplay", P, c.c_char_p)(display.encode())
            if not conn:
                raise RuntimeError("display-" + display)
            self.connections[display] = conn

    def error(self, display: int, error: int) -> int:
        self.errors.append(c.c_ubyte.from_address(error + 32).value)
        return 0

    def candidates(self) -> list[tuple[str, int]]:
        found = []
        for display in self.connections:

            def query(*args: str | bytes, display: str = display) -> bytes:
                return sp.check_output(
                    ["xwininfo", "-display", display, *args],
                    stderr=sp.DEVNULL,
                    timeout=5,
                )

            log("tree", display)
            for line in query("-root", "-tree").splitlines():
                m = re.match(rb"\s*(0x[0-9a-f]+).*?\s(\d+)x(\d+)[+-]", line)
                if not m or min(int(m[2]), int(m[3])) < 360:
                    continue
                steam = bool(
                    re.search(
                        rb'\("steam(?:webhelper)?" "steam(?:webhelper)?"\)',
                        line,
                        re.IGNORECASE,
                    )
                )
                view = b"IsViewable" in query("-id", m[1])
                log(
                    display,
                    "steam",
                    steam,
                    "size",
                    int(m[2]),
                    int(m[3]),
                    "viewable",
                    view,
                )
                if steam and view and (int(m[2]), int(m[3])) == (1280, 800):
                    found.append((display, int(m[1], 16)))
        return found

    def regions(self, conn: int, drawable: int, label: str) -> tuple[bytes | None, ...]:
        result = []
        for x, y, w, h in REGIONS:
            im = self.get(conn, drawable, x, y, w, h, -1, 2)
            if not im:
                log(label, x, "get-image", self.errors)
                self.errors.clear()
                result.append(None)
                continue
            try:
                v = im.contents
                # XGetImage has no Visual for a pixmap. Use the naming
                # window's verified layout only at the same depth.
                green = v.green == 0xFF00 or (
                    label == "pixmap" and v.green == 0 and self.window_depth == v.depth
                )
                if not green or (v.width, v.height, v.bpp, v.order, v.stride) != (
                    w,
                    h,
                    32,
                    0,
                    w * 4,
                ):
                    log(label, x, "format", v.depth, v.bpp, v.stride)
                    result.append(b"")
                else:
                    if label == "window":
                        self.window_depth = v.depth
                    result.append(c.string_at(v.data, w * h * 4)[1::4])
            finally:
                self.destroy(im)
        return tuple(result)

    def capture(self, seq: Sequence) -> float:
        found = self.candidates()
        if not found and seq.window is None:
            log("missing-viewable-steam")
            return 0
        if len(found) != 1:
            raise RuntimeError("multiple-windows" if found else "window-lost")
        display, win = found[0]
        conn = self.connections[display]
        if seq.window is None:
            self.watch(conn, win, 1 << 17)  # StructureNotifyMask, no input
        self.sync(conn, 0)
        seq.bind(found[0], self.errors or self.pending(conn))
        log("window-read", display)
        self.window_depth = None
        window = self.regions(conn, win, "window")
        pix = self.name(conn, win)
        self.sync(conn, 0)
        if self.errors or not pix:
            log("name-pixmap", self.errors)
            self.errors.clear()
            named = (None, None)
        else:
            try:
                named = self.regions(conn, pix, "pixmap")
            finally:
                self.free(conn, pix)
        frames = [window, named]
        log(
            "pre-composition",
            *[
                tuple(score(v, t) for v, t in zip(f, seq.targets, strict=True))
                for f in frames
            ],
        )
        if all(score(f[0], seq.targets[0])[0] == "match" for f in frames):
            frames.append(png(request()))
            if self.regions(conn, win, "after") != window:
                log("changed-during-composition")
                seq.sample(frames[:2], clock())
                return 0
        self.sync(conn, 0)
        seq.bind(found[0], self.errors or self.pending(conn))
        return seq.sample(frames, clock())


def main() -> int:
    if (
        os.getuid() != 1000
        or "frico.welcome=once" not in Path("/proc/cmdline").read_text().split()
    ):
        return 1
    ref = Path("/usr/libexec/seat-reference").read_bytes()
    if hashlib.sha256(ref).hexdigest() != REFERENCE:
        return 1
    seq = Sequence(ref)
    x = Surfaces()
    for line in sys.stdin:
        if line != "sample\n":
            return 1
        signal.alarm(55)
        seconds = x.capture(seq)
        signal.alarm(0)
        print("INTERVAL", seconds, flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - redact the diagnostic
        log(
            "failure",
            type(e).__name__,
            str(e) if type(e) is RuntimeError else "",
            e.__traceback__.tb_next.tb_lineno,
        )
        sys.exit(1)
