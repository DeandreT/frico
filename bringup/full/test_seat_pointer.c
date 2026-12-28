// SPDX-License-Identifier: MIT
// Exercise the relative preflight without a display or input device.
#include <assert.h>
#define main guest_main
#include "seat_pointer.c"
#undef main

static Window focused = 2, hit = 2, nested;
static int x = 640, y = 400, local_offset;
static unsigned state;

int XGetInputFocus(Display *display, Window *focus, int *revert) {
    *focus = focused;
    *revert = 0;
    return 1;
}

Bool XQueryPointer(Display *display, Window w, Window *r, Window *child, int *rx, int *ry, int *wx,
                   int *wy, unsigned *mask) {
    *r = root;
    *child = w == root ? hit : nested;
    *rx = x;
    *wx = x + (w == target ? local_offset : 0);
    *ry = *wy = y;
    *mask = state;
    return True;
}

int main(void) {
    root = 1;
    target = 2;
    assert(pointer("center"));
    focused = PointerRoot;
    assert(!pointer("focus"));
    focused = target;
    hit = 3;
    assert(!pointer("child"));
    hit = target;
    nested = 3;
    assert(!pointer("nested"));
    nested = None;
    state = ShiftMask;
    assert(!pointer("mask"));
    state = 0;
    x++;
    assert(!pointer("offset"));
    x--;
    local_offset = 1;
    assert(!pointer("local"));
}
