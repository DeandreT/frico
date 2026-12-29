# SPDX-License-Identifier: MIT
"""Passive X11 probe in a disposable process so a stalled X reply is bounded."""

import ctypes as c
import sys
from typing import cast


class Pending(Exception):
    """A normal startup state. All other failures stop the observation."""


def expect(ok: object) -> None:
    if not ok:
        raise ValueError("unexpected X identity or geometry")


class Spec(c.Structure):
    _fields_ = [("client", c.c_ulong), ("mask", c.c_uint)]


class Value(c.Structure):
    _fields_ = [("spec", Spec), ("length", c.c_long), ("value", c.c_void_p)]


class Display:
    def __init__(self, index: int) -> None:
        self.x = c.CDLL("libX11.so.6")
        self.res = c.CDLL("libXRes.so.1")
        self.x.XOpenDisplay.restype = c.c_void_p
        for name in ("XDefaultRootWindow", "XInternAtom", "XGetSelectionOwner"):
            getattr(self.x, name).restype = c.c_ulong
        self.d = c.c_void_p(self.x.XOpenDisplay(f":{index}".encode()))
        if not self.d:
            raise Pending
        self.root = self.x.XDefaultRootWindow(self.d)

    def atom(self, name: bytes) -> int:
        atom = cast(int, self.x.XInternAtom(self.d, name, 1))  # only_if_exists
        if not atom:
            raise Pending
        return atom

    def property32(self, window: int, name: bytes, kind: int) -> int:
        actual, count, left = c.c_ulong(), c.c_ulong(), c.c_ulong()
        fmt = c.c_int()
        data = c.POINTER(c.c_ulong)()
        expect(
            self.x.XGetWindowProperty(
                self.d,
                c.c_ulong(window),
                c.c_ulong(self.atom(name)),
                c.c_long(0),
                c.c_long(1),
                0,
                c.c_ulong(kind),
                c.byref(actual),
                c.byref(fmt),
                c.byref(count),
                c.byref(left),
                c.byref(data),
            )
            == 0
        )
        try:
            if not actual.value:
                raise Pending
            expect(
                (actual.value, fmt.value, count.value, left.value) == (kind, 32, 1, 0)
            )
            return cast(int, data[0])
        finally:
            if data:
                self.x.XFree(data)

    def owner(self, window: int) -> int:
        values = c.POINTER(Value)()
        count = c.c_long()
        expect(
            self.res.XResQueryClientIds(
                self.d,
                c.c_long(1),
                c.byref(Spec(window, 2)),
                c.byref(count),
                c.byref(values),
            )
            == 0
        )
        try:
            expect(count.value == 1 and values[0].spec.mask == 2)
            return cast(int, self.res.XResGetClientPid(values))
        finally:
            self.res.XResClientIdsDestroy(count, values)

    def attributes(self, window: int) -> list[int]:
        # LP64 XWindowAttributes: class at 40, map_state at 92, all_event_masks at 96.
        attr = (c.c_long * 32)()
        expect(self.x.XGetWindowAttributes(self.d, c.c_ulong(window), attr))
        return cast(list[int], c.cast(attr, c.POINTER(c.c_int))[:25])

    def selection(self) -> int:
        atom = c.c_ulong(self.atom(b"_NET_WM_CM_S0"))
        return cast(int, self.x.XGetSelectionOwner(self.d, atom))

    def children(self) -> list[int]:
        ids = c.POINTER(c.c_ulong)()
        n, root, parent = c.c_uint(), c.c_ulong(), c.c_ulong()
        expect(
            self.x.XQueryTree(
                self.d,
                c.c_ulong(self.root),
                c.byref(root),
                c.byref(parent),
                c.byref(ids),
                c.byref(n),
            )
        )
        try:
            return cast(list[int], ids[: n.value]) if n.value else []
        finally:
            if ids:
                self.x.XFree(ids)


def manager(x: Display, index: int, game: int) -> None:
    check = b"_NET_SUPPORTING_WM_CHECK"
    wm = x.property32(x.root, check, 33)  # XA_WINDOW
    expect(wm and x.property32(wm, check, 33) == wm)
    selection = x.selection()
    if not selection:
        raise Pending
    expect(selection == wm and x.owner(wm) == game)
    expect(x.property32(x.root, b"GAMESCOPE_PID", 6) == game)  # XA_CARDINAL
    expect(x.property32(x.root, b"GAMESCOPE_XWAYLAND_SERVER_ID", 6) == index)
    if not x.attributes(x.root)[24] & (1 << 20):  # SubstructureRedirectMask
        raise Pending


def mapped(x: Display, window: int, pid: int) -> None:
    expect(x.owner(window) == pid)
    children = x.children()
    expect(window in children)
    for child in children:
        attr = x.attributes(child)
        if child == window:
            expect(attr[10] == 1)
            if attr[23] in (0, 1):
                raise Pending
            expect(attr[23] == 2 and attr[:5] == [0, 0, 1024, 768, 0])
        else:
            expect(
                not (
                    attr[10] == 1
                    and attr[23] == 2
                    and attr[2] >= 1024
                    and attr[3] >= 768
                )
            )


def probe(game: int, window: int, pid: int) -> None:
    for index in (1, 0):
        x = Display(index)
        try:
            manager(x, index, game)
            if index == 0 and window:
                mapped(x, window, pid)
        finally:
            x.x.XCloseDisplay(x.d)


if __name__ == "__main__":
    try:
        probe(*map(int, sys.argv[1:]))
    except Pending:
        sys.exit(75)
