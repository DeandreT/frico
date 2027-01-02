# SPDX-License-Identifier: MIT
"""SteamVR dashboard tab for the logged-in Phoenix seat."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import fcntl
import os
from pathlib import Path
import signal
import struct
import sys
from threading import Event
import time
from types import FrameType
from typing import cast

sys.path.insert(0, str(Path(__file__).resolve().parent))
from panel import Panel

WIDTH, HEIGHT = 1120, 600
OBSERVE_INIT = False
MouseEvent = tuple[int, int, float, float, float, int, int]

# Five columns, low bit at the top. No font files or window system needed.
GLYPHS = """
    7e0909097e 7f49494936 3e41414122 7f4141221c 7f49494941 7f09090901
    3e4141497a 7f0808087f 00417f4100 2040413f01 7f08142241 7f40404040
    7f020c027f 7f0408107f 3e4141413e 7f09090906 3e4151215e 7f09192946
    2649494932 01017f0101 3f4040403f 1f2040201f 7f2018207f 6314081463
    0304780403 6151494543 3e4549513e 00427f4000 6251494946 2241494936
    1814127f10 2745454539 3e49494932 0161190503 3649494936 264949493e
    0000000000 0060600000 0040300000 0036360000 0201590906 08083e0808 0808080808
    """
FONT = dict(
    zip(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:?+-",
        map(bytes.fromhex, GLYPHS.split()),
        strict=True,
    )
)


def boxes(buttons: tuple[str, ...]) -> Iterator[tuple[str, int, int, int, int]]:
    for i, label in enumerate(buttons):
        if label == "WI-FI":
            yield label, 32, 334, 1040, 72
            continue
        x = 32 + i * 264
        if label in ("YES, RESTART", "SETUP REPORT", "MODEL CHECK"):
            # Keep confirmation clear of every preceding target, including Cancel.
            x = 32 + 3 * 264
        wide = i == len(buttons) - 1 or label == "RESTART TO FASTBOOT"
        width = max(248, len(label) * 18 + 32) if wide else 248
        yield label, x, 420, width, 128


def frame(panel: Panel | None = None) -> tuple[int, int, bytearray]:
    w, h = (WIDTH, HEIGHT) if panel else (256, 256)
    image = bytearray(b"\x10\x1b\x29\xff" * (w * h))

    def rect(x: int, y: int, width: int, height: int, rgba: bytes) -> None:
        row = rgba * width
        for j in range(y, y + height):
            at = (j * w + x) * 4
            image[at : at + len(row)] = row

    def text(
        x: int, y: int, label: str, scale: int, extra: dict[str, bytes] | None = None
    ) -> None:
        assert x + len(label) * 6 * scale <= w and y + 7 * scale <= h
        for char in label if extra else label.upper():
            glyph = extra[char] if extra and char in extra else FONT[char]
            for i, column in enumerate(glyph):
                for j in range(7):
                    if column & (1 << j):
                        rect(x + i * scale, y + j * scale, scale, scale, b"\xff" * 4)
            x += 6 * scale

    if not panel:
        text(34, 68, "PICO", 8)
        text(34, 152, "CONTROLS", 4)
    elif getattr(panel, "wifi_targets", None) and callable(
        draw := getattr(panel, "draw_wifi", None)
    ):
        draw(rect, text)
    else:
        text(40, 52, panel.title, 6)
        # Dense report pages keep the same font and clear the buttons at y=420.
        top, pitch = (150, 38) if len(panel.lines) > 4 else (176, 62)
        for i, line in enumerate(panel.lines):
            text(40, top + i * pitch, line, 3)
        for label, x, y, width, height in boxes(panel.buttons):
            rect(x, y, width, height, b"\x16\x66\x76\xff")
            text(x + (width - len(label) * 18) // 2, y + (height - 22) // 2, label, 3)
    return w, h, image


def receipt(stage: str) -> None:
    if OBSERVE_INIT:
        try:
            os.write(2, f"PICO_INIT_V1 {stage}\n".encode("ascii"))
        except OSError:
            pass


class Overlay:
    """Linux OpenVR function tables. Slots from the pinned openvr_capi.h."""

    def __init__(self, api: c.CDLL) -> None:
        self.api = api
        error = c.c_int()
        api.VR_GetGenericInterface.restype = c.POINTER(c.c_void_p)
        table = api.VR_GetGenericInterface(b"FnTable:IVROverlay_028", c.byref(error))
        if error.value or not table:
            raise RuntimeError("SteamVR overlay unavailable")

        system = api.VR_GetGenericInterface(b"FnTable:IVRSystem_023", c.byref(error))
        if error.value or not system or not system[29] or not system[44]:
            raise RuntimeError("SteamVR system events unavailable")
        self.poll_system = c.CFUNCTYPE(c.c_bool, c.c_void_p, c.c_uint32)(system[29])
        self.acknowledge = c.CFUNCTYPE(None)(system[44])

        def bind(
            index: int,
            result: type[c.c_bool | c.c_uint32],
            *types: type[c.c_uint64 | c.c_uint32 | c.c_void_p | c.c_float | c.c_char_p],
        ) -> Callable[..., int]:
            return c.CFUNCTYPE(result, *types)(table[index])

        handle, integer, ptr = c.c_uint64, c.c_uint32, c.c_void_p
        self.main, self.icon = handle(), handle()
        self.destroy = bind(3, integer, handle)
        self.poll = bind(48, c.c_bool, handle, ptr, integer)
        self.visible = bind(45, c.c_bool, handle)
        self.active = bind(69, c.c_bool, handle)
        create = bind(67, integer, c.c_char_p, c.c_char_p, ptr, ptr)
        if create(
            b"org.frico.phoenix.controls",
            b"PICO Controls",
            c.byref(self.main),
            c.byref(self.icon),
        ):
            raise RuntimeError("cannot create PICO dashboard tab")
        scale = (c.c_float * 2)(WIDTH, HEIGHT)
        if (
            bind(22, integer, handle, c.c_float)(self.main, 1.5)
            or bind(50, integer, handle, integer)(self.main, 1)
            or bind(52, integer, handle, ptr)(self.main, scale)
        ):
            raise RuntimeError("cannot configure dashboard mouse")
        compositor = api.VR_GetGenericInterface(
            b"FnTable:IVRCompositor_028", c.byref(error)
        )
        if error.value or not compositor:
            receipt("compositor=unavailable")
            raise RuntimeError("missing SteamVR Vulkan interface")
        methods = bool(compositor[40] and compositor[41])
        receipt("compositor=ready" if methods else "compositor=missing-method")
        if not methods or not table[60]:
            raise RuntimeError("missing SteamVR Vulkan interface")
        self.gpu = c.CDLL(str(Path(__file__).with_name("libpico_panel.so")))
        self.gpu.panel_open.argtypes = [ptr, ptr, ptr]
        self.gpu.panel_open.restype = ptr
        self.gpu.panel_show.argtypes = [ptr, handle, c.c_bool, ptr, c.c_size_t]
        self.gpu.panel_show.restype = c.c_bool
        self.gpu.panel_close.argtypes = [ptr]
        self.gpu.panel_close.restype = None
        args = (compositor[40], compositor[41], table[60])
        observed = (
            getattr(self.gpu, "panel_open_observed_v1", None) if OBSERVE_INIT else None
        )
        if observed is None:
            receipt("observation=unavailable")
            self.context = self.gpu.panel_open(*args)
        else:
            observed.argtypes = [ptr, ptr, ptr, ptr]
            observed.restype = ptr
            self.context = observed(*args, system[8])
        if not self.context:
            raise RuntimeError("Vulkan initialization failed")

    def paint(self, panel: Panel | None = None) -> None:
        _, _, pixels = frame(panel)
        if not self.gpu.panel_show(
            self.context,
            self.main if panel else self.icon,
            panel is None,
            (c.c_ubyte * len(pixels)).from_buffer(pixels),
            len(pixels),
        ):
            raise RuntimeError("cannot submit dashboard image")

    def events(self) -> Iterator[MouseEvent]:
        # Linux packs VREvent_t to four bytes: 12 byte header + 48 byte union.
        event = c.create_string_buffer(60)
        while self.poll_system(event, len(event)):
            if struct.unpack_from("<I", event)[0] == 700:
                yield (700, 0, 0, 0, 0, 0, 0)
                return
        while self.poll(self.main, event, len(event)):
            yield cast(MouseEvent, struct.unpack_from("<IIfffII", event))


def interact(vr: Overlay, panel: Panel, stopped: Callable[[], bool]) -> None:
    vr.paint()
    vr.paint(panel)
    pressed = None
    shown = False
    ready = 0
    while not stopped():
        active = vr.visible(vr.main) and vr.active(vr.main)
        dirty = panel.tick()
        if shown and not active:
            panel.hide()
            dirty = True
        if active != shown or dirty:
            pressed = None
            ready = time.monotonic() + 0.4
        shown = active
        for kind, device, age, x, y, button, cursor in vr.events():
            if kind == 700:  # Quit
                panel.stopping.set()
                vr.acknowledge()
                return
            if kind in (303, 304):  # FocusEnter, FocusLeave
                pressed = None
                continue
            if kind in (501, 503):  # OverlayHidden, DashboardDeactivated
                panel.hide()
                pressed = None
                dirty = True
            if kind not in (301, 302) or button != 1:
                continue
            if (
                not active
                or dirty
                or not 0 <= age <= 0.5
                or time.monotonic() - age < ready
            ):
                pressed = None
                continue
            # OpenVR mouse coordinates have their origin at bottom left.
            hit = next(
                (
                    label
                    for label, bx, by, w, h in (
                        getattr(panel, "wifi_targets", None) or boxes(panel.buttons)
                    )
                    if bx <= x < bx + w and by <= HEIGHT - y < by + h
                ),
                None,
            )
            if kind == 301:
                pressed = (device, cursor, hit)
            else:
                if (
                    hit
                    and pressed == (device, cursor, hit)
                    and vr.active(vr.main)
                    and vr.visible(vr.main)
                ):
                    panel.click(hit)
                    dirty = True
                pressed = None
        # Text-only refreshes leave button positions and in-flight presses intact.
        refreshed = False
        if panel.models:
            report = panel.models.update(vr.api, bool(active))
            if report and report != (panel.title, panel.lines):
                panel.title, panel.lines = report
                refreshed = True
        if dirty or refreshed:
            vr.paint(panel)
        if dirty:
            ready = time.monotonic() + 0.4
        time.sleep(0.04 if active else 0.25)


def session(api: c.CDLL, panel: Panel) -> None:
    receipt("begin")
    error = c.c_int()
    # Background clients attach to the existing server without starting one.
    if not api.VR_InitInternal2(c.byref(error), 3, None) or error.value:
        receipt("end=init-failed")
        raise RuntimeError("SteamVR unavailable")
    vr = None
    try:
        try:
            vr = Overlay(api)
        finally:
            receipt("end=opened" if vr is not None else "end=open-failed")
        try:
            interact(vr, panel, panel.stopping.is_set)
        finally:
            panel.stopping.set()
            panel.hide()
            vr.destroy(vr.main)
            vr.destroy(vr.icon)
    finally:
        api.VR_ShutdownInternal()
        if vr is not None:
            vr.gpu.panel_close(vr.context)


def run(api: c.CDLL, stopping: Event) -> None:
    # A confirmed tool may still be waiting for a final hardware reply.
    # Release both graphics APIs before joining it, keeping the panel lock.
    with ThreadPoolExecutor(1) as pool:
        panel = Panel(pool)
        panel.stopping = stopping
        session(api, panel)


def main() -> None:
    if os.getuid() != 1000 or os.geteuid() != 1000:
        raise SystemExit("requires steamos")
    stop = Event()

    def terminate(_signal: int, _frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, terminate)
    with open("/run/user/1000/frico-controls.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        api = c.CDLL("/opt/steamvr/bin/linuxarm64/libopenvr_api.so")
        run(api, stop)


if __name__ == "__main__":
    main()
