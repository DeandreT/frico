# SPDX-License-Identifier: MIT
"""Read only the two approved welcome regions in the disposable Frame guest."""

from collections.abc import Callable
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
from typing import Any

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
        self.generation = 1

    def reset(self, reason: str) -> None:
        log("discontinuity", self.generation, reason)
        self.generation += 1
        self.window = self.start = self.last = None

    def bind(self, window: tuple[str, int]) -> None:
        if self.window is not None and self.window != window:
            log("replacement", *self.window, *window)
            self.reset("identity")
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
        gap = self.last is not None and now - self.last > 30
        if not good or gap:
            if self.start is not None:
                log("interval-reset", self.generation, "gap" if gap else "frame")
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
                c.string_at(c.addressof(out) + (j * 1280 + x) * 4, w * 4)[1::4]
                for j in range(y, y + h)
            )
            for x, y, w, h in REGIONS
        )
    finally:
        lib.png_image_free(image)


P, U, I = c.c_void_p, c.c_ulong, c.c_int


class Error(c.Structure):
    _fields_ = [
        ("kind", I),
        ("display", P),
        ("resource", U),
        ("serial", U),
        ("code", c.c_ubyte),
        ("request", c.c_ubyte),
        ("minor", c.c_ubyte),
    ]


class Event(c.Structure):
    # XEvent is 24 longs. StructureNotify shares this prefix; only
    # ConfigureNotify has the complete geometry below.
    _fields_ = [
        ("kind", I),
        ("serial", U),
        ("sent", I),
        ("display", P),
        ("recipient", U),
        ("window", U),
        ("x", I),
        ("y", I),
        ("width", I),
        ("height", I),
        ("border", I),
        ("padding", U * 15),
    ]


class Attributes(c.Structure):
    _fields_ = [
        ("x", I),
        ("y", I),
        ("width", I),
        ("height", I),
        ("border", I),
        ("depth", I),
        ("visual", P),
        ("root", U),
        ("kind", I),
        ("bit_gravity", I),
        ("win_gravity", I),
        ("backing_store", I),
        ("planes", U),
        ("pixel", U),
        ("save_under", I),
        ("colormap", U),
        ("installed", I),
        ("map_state", I),
        ("all_masks", c.c_long),
        ("mask", c.c_long),
        ("propagate", c.c_long),
        ("override", I),
        ("screen", P),
    ]


class ClassHint(c.Structure):
    _fields_ = [("instance", P), ("name", P)]


STRUCTURE = {
    17: "destroy",
    18: "unmap",
    19: "map",
    21: "reparent",
    22: "configure",
    24: "gravity",
    26: "circulate",
}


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


def function(lib: c.CDLL, name: str, result: type, *args: type) -> Callable[..., Any]:
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


class Surfaces:
    settled = False

    def __init__(self, displays: tuple[str, ...] = (":0", ":1")) -> None:
        x = c.CDLL("libX11.so.6")
        self.errors: list[tuple[int, int, int, int, int, int]] = []
        self.handler = c.CFUNCTYPE(I, P, P)(self.error)
        function(x, "XSetErrorHandler", P, P)(self.handler)
        self.sync = function(x, "XSync", I, P, I)
        self.pending = function(x, "XPending", I, P)
        self.read = function(x, "XNextEvent", I, P, c.POINTER(Event))
        self.serial = function(x, "XNextRequest", U, P)
        self.attributes = function(
            x, "XGetWindowAttributes", I, P, U, c.POINTER(Attributes)
        )
        self.hint = function(x, "XGetClassHint", I, P, U, c.POINTER(ClassHint))
        self.release = function(x, "XFree", I, P)
        self.watch = function(x, "XSelectInput", I, P, U, c.c_long)
        self.get = function(
            x, "XGetImage", c.POINTER(Image), P, U, I, I, c.c_uint, c.c_uint, U, I
        )
        self.destroy = function(x, "XDestroyImage", I, c.POINTER(Image))
        self.free = function(x, "XFreePixmap", I, P, U)
        self.name = function(
            c.CDLL("libXcomposite.so.1"), "XCompositeNameWindowPixmap", U, P, U
        )
        self.connections: dict[str, int] = {}
        self.first: dict[int, int] = {}
        self.roots: dict[int, int] = {}
        self.watched: tuple[str, int] | None = None
        self.window_depth = None
        for display in displays:
            conn = function(x, "XOpenDisplay", P, c.c_char_p)(display.encode())
            if not conn:
                raise RuntimeError("display-" + display)
            self.connections[display] = conn
            self.roots[conn] = function(x, "XDefaultRootWindow", U, P)(conn)
            self.first[conn] = self.serial(conn)
            log("server", display, "root", self.roots[conn])

    def error(self, display: int, error: int) -> int:
        e = Error.from_address(error)
        if len(self.errors) <= 32:
            self.errors.append(
                (
                    display if display == e.display else 0,
                    e.serial,
                    e.resource,
                    e.code,
                    e.request,
                    e.minor,
                )
            )
        return 0

    def barrier(self, phase: str) -> bool:
        """Fence both request streams. Never assign errors by XID alone."""
        changed = False
        fatal = False
        for display, conn in self.connections.items():
            self.sync(conn, 0)
            count = self.pending(conn)
            if count > 64:
                raise RuntimeError("event-overflow")
            for _ in range(count):
                e = Event()
                self.read(conn, c.byref(e))
                if e.display != conn:
                    raise RuntimeError("event-display")
                changed = True
                if self.settled and (e.kind != 22 or e.sent):
                    fatal = True
                if e.kind in STRUCTURE:
                    geometry = (
                        (e.x, e.y, e.width, e.height, e.border) if e.kind == 22 else ()
                    )
                    log(
                        "structure",
                        phase,
                        display,
                        STRUCTURE[e.kind],
                        e.window,
                        e.serial,
                        "synthetic",
                        bool(e.sent),
                        *geometry,
                    )
                    if self.watched != (display, e.window) or e.recipient != e.window:
                        fatal = True
                    # A synthetic event still invalidates the original interval.
                    # Only the server can confirm destruction of the resource.
                    if e.kind == 17 and not e.sent:
                        self.watched = None
                else:
                    log("pending-event", phase, display, e.kind, e.serial)
        for source, serial, resource, code, request_code, minor in self.errors:
            name = next(
                (d for d, ptr in self.connections.items() if ptr == source), "unknown"
            )
            current = source in self.first and self.first[
                source
            ] <= serial < self.serial(source)
            target = self.watched is not None and name == self.watched[0]
            same_window = target and self.watched == (name, resource)
            log(
                "x-error",
                phase,
                name,
                serial,
                resource,
                code,
                request_code,
                minor,
                "current",
                current,
                "target-display",
                target,
                "target-window",
                same_window,
            )
            changed = True
            if (
                not current
                or not target
                or phase == "before"
                or (phase != "images" and not same_window)
            ):
                fatal = True
        if fatal or len(self.errors) > 32 or (self.settled and self.errors):
            raise RuntimeError("unattributed-x")
        self.errors.clear()
        for conn in self.connections.values():
            self.first[conn] = self.serial(conn)
        return changed

    def steam_class(self, conn: int, win: int) -> bool:
        hint = ClassHint()
        if not self.hint(conn, win, c.byref(hint)):
            return False
        values = (hint.instance, hint.name)
        try:
            return all(
                p and c.string_at(p).lower() in (b"steam", b"steamwebhelper")
                for p in values
            )
        finally:
            for p in values:
                if p:
                    self.release(p)

    def candidates(self) -> list[tuple[str, int]]:
        found = []
        inspected = 0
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
                if not steam:
                    continue
                inspected += 1
                if inspected > 16:
                    raise RuntimeError("candidate-limit")
                win = int(m[1], 16)
                a = Attributes()
                conn = self.connections[display]
                if not self.attributes(conn, win, c.byref(a)):
                    log("attributes-unavailable", display, win)
                    continue
                log(
                    "candidate",
                    display,
                    win,
                    a.root,
                    a.x,
                    a.y,
                    a.width,
                    a.height,
                    a.map_state,
                )
                if a.root != self.roots[conn]:
                    raise RuntimeError("server-root")
                if a.map_state == 2 and (a.width, a.height) == (1280, 800):
                    found.append((display, win))
        return found

    def regions(self, conn: int, drawable: int, label: str) -> tuple[bytes | None, ...]:
        result = []
        for x, y, w, h in REGIONS:
            im = self.get(conn, drawable, x, y, w, h, -1, 2)
            if not im:
                log(label, x, "get-image-failed")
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

    def drawables(self, conn: int, win: int) -> list[tuple[bytes | None, ...]]:
        self.window_depth = None
        window = self.regions(conn, win, "window")
        pix = self.name(conn, win)
        self.sync(conn, 0)
        if self.errors or not pix:
            log("name-pixmap-failed")
            named = (None, None)
        else:
            try:
                named = self.regions(conn, pix, "pixmap")
            finally:
                self.free(conn, pix)
        return [window, named]

    def capture(self, seq: Sequence) -> float:
        changed = self.barrier("before")
        found = self.candidates()
        changed |= self.barrier("inventory")
        if len(found) > 1:
            log("ambiguous", len(found))
            raise RuntimeError("multiple-windows")
        if seq.window and found and seq.window != found[0]:
            log("identity-change", *seq.window, *found[0])
        if changed:
            seq.reset("inventory-event-or-error")
            return 0
        if not found:
            log("missing-viewable-steam")
            if seq.window:
                seq.reset("window-lost")
            return 0
        display, win = found[0]
        conn = self.connections[display]
        if self.watched != found[0]:
            if self.watched:
                old, xid = self.watched
                self.watch(self.connections[old], xid, 0)
                if self.barrier("unwatch"):
                    seq.reset("unwatch")
                    return 0
            self.watched = found[0]
            self.watch(conn, win, 1 << 17)  # StructureNotifyMask, no input
        a = Attributes()
        ok = self.attributes(conn, win, c.byref(a))
        verified = self.steam_class(conn, win)
        if (
            self.barrier("watch")
            or not ok
            or (a.root, a.width, a.height, a.map_state)
            != (self.roots[conn], 1280, 800, 2)
        ):
            seq.reset("watch-or-geometry")
            return 0
        if not verified:
            raise RuntimeError("class-lost")
        seq.bind(found[0])
        log("window-read", seq.generation, display, win, a.x, a.y, a.width, a.height)
        frames = self.drawables(conn, win)
        log(
            "pre-composition",
            *[
                tuple(score(v, t) for v, t in zip(f, seq.targets, strict=True))
                for f in frames
            ],
        )
        if self.barrier("images"):
            seq.reset("images")
            return 0
        if all(score(f[0], seq.targets[0])[0] == "match" for f in frames):
            frames.append(png(request()))
            after = self.regions(conn, win, "after")
            if self.barrier("composition"):
                seq.reset("composition")
                return 0
            if after != frames[0]:
                log("changed-during-composition")
                seq.sample(frames[:2], clock())
                return 0
        return seq.sample(frames, clock())


def main(surface_type: type[Surfaces] = Surfaces) -> int:
    if (
        os.getuid() != 1000
        or "frico.welcome=once" not in Path("/proc/cmdline").read_text().split()
    ):
        return 1
    ref = Path("/usr/libexec/seat-reference").read_bytes()
    if hashlib.sha256(ref).hexdigest() != REFERENCE:
        return 1
    seq = Sequence(ref)
    x = surface_type()
    for line in sys.stdin:
        if line != "sample\n":
            return 1
        signal.alarm(55)
        seconds = x.capture(seq)
        signal.alarm(0)
        print("INTERVAL", seconds, seq.generation, flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - redact the diagnostic
        log(
            "failure",
            type(e).__name__,
            str(e) if type(e) is RuntimeError else "",
            e.__traceback__.tb_next.tb_lineno
            if e.__traceback__ and e.__traceback__.tb_next
            else 0,
        )
        sys.exit(1)
