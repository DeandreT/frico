// SPDX-License-Identifier: MIT
// Frame graphical fixture ABI for seat_selection.rs. No input injection.
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/Xcomposite.h>
#include <linux/input.h>
#include <png.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

enum { W = 1280, H = 800, SIDE = 48 };
static Display *d;
static Window root, target;
static int pad;
extern bool selection(void);

static bool focused(void) {
    Window focus, r, parent, child, *children;
    int revert, x, y, wx, wy;
    unsigned count, mask;
    XEvent event;
    XWindowAttributes a;
    XSync(d, False);
    if (XCheckTypedWindowEvent(d, target, FocusOut, &event) ||
        XCheckTypedWindowEvent(d, target, UnmapNotify, &event) ||
        !XGetInputFocus(d, &focus, &revert) || focus != target ||
        !XGetWindowAttributes(d, target, &a) || a.map_state != IsViewable ||
        a.x || a.y || a.border_width || a.width != W || a.height != H ||
        !XQueryTree(d, root, &r, &parent, &children, &count))
        return false;
    int seen = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (children[i] == target)
            ++seen;
        else if (!XGetWindowAttributes(d, children[i], &a) || a.map_state == IsViewable)
            return false;
    }
    XFree(children);
    return seen == 1 && XQueryPointer(d, root, &r, &child, &x, &y, &wx, &wy, &mask) &&
           r == root && child == target && x == W / 2 && y == H / 2 && !mask &&
           XQueryPointer(d, target, &r, &child, &x, &y, &wx, &wy, &mask) &&
           r == root && child == None && x == W / 2 && y == H / 2 &&
           wx == x && wy == y && !mask;
}

static void colors(unsigned *out, bool right, bool held) {
    out[0] = 0xffff00; // invariant
    out[1] = right ? 0x0000ff : 0x00ff00;
    out[2] = right ? 0x00ff00 : 0x0000ff;
    out[3] = !right ? 0xff0000 : held ? 0xff00ff : 0x00ffff; // frame witness
}

static bool pixels(Drawable drawable, const unsigned char *rgb, const unsigned *expected) {
    for (int i = 0; i < 4; ++i) {
        int x = 160 + 320 * i - SIDE / 2, y = H / 2 - SIDE / 2;
        XImage *im = rgb ? NULL : XGetImage(d, drawable, x, y, SIDE, SIDE, AllPlanes, ZPixmap);
        if (!rgb && !im)
            return false;
        unsigned matched = 0;
        for (int j = 0; j < SIDE * SIDE; ++j) {
            int dx = j % SIDE, dy = j / SIDE;
            unsigned v;
            if (rgb) {
                const unsigned char *p = rgb + 3 * ((y + dy) * W + x + dx);
                v = (p[0] << 16) | (p[1] << 8) | p[2];
            } else {
                v = XGetPixel(im, dx, dy) & 0xffffff;
            }
            matched += v == expected[i];
        }
        if (im)
            XDestroyImage(im);
        printf(" %06x:%u", expected[i], matched);
        if (matched != SIDE * SIDE)
            return false;
    }
    puts("");
    return true;
}

static bool surfaces(const unsigned *expected) {
    printf("window");
    if (!pixels(target, NULL, expected))
        return false;
    Pixmap p = XCompositeNameWindowPixmap(d, target);
    printf("pixmap");
    bool ok = p && pixels(p, NULL, expected);
    XFreePixmap(d, p);
    return ok;
}

static bool stable(bool held) {
    struct input_absinfo axis;
    unsigned char keys[KEY_MAX / 8 + 1] = {0};
    struct pollfd fd = {pad, POLLIN, 0};
    for (int i = 0; i < 2; i++)
        if (ioctl(pad, EVIOCGABS(i), &axis) < 0 || axis.minimum != -127 ||
            axis.maximum != 127 || axis.value != (!i && held ? 127 : 0))
            return false;
    if (ioctl(pad, EVIOCGKEY(sizeof(keys)), keys) < 0)
        return false;
    for (unsigned i = 0; i < sizeof(keys); ++i)
        if (keys[i])
            return false;
    return focused() && poll(&fd, 1, 0) == 0;
}

bool sample(uint16_t *kind, uint16_t *code, int32_t *value) {
    struct input_event ev;
    struct pollfd fd = {pad, POLLIN, 0};
    if (poll(&fd, 1, 20000) != 1 || fd.revents != POLLIN ||
        read(pad, &ev, sizeof ev) != sizeof ev)
        return false;
    *kind = ev.type;
    *code = ev.code;
    *value = ev.value;
    printf("evdev type=%u code=%u value=%d\n", *kind, *code, *value);
    return true;
}

bool checkpoint(bool right, bool held, bool redraw) {
    unsigned expected[4];
    colors(expected, right, held);
    if (!stable(held))
        return false;
    printf("axis x=%d y=0 range=-127..127 buttons=0 focus=%lu\n", held ? 127 : 0, target);
    GC gc = DefaultGC(d, DefaultScreen(d));
    for (int i = redraw ? 0 : 3; i < 4; ++i) {
        XSetForeground(d, gc, expected[i]);
        XFillRectangle(d, target, gc, 80 + 320 * i, 320, 160, 160);
    }
    XSync(d, False);
    printf("selection=%d changes=%d redraw=%d\n", right, right, redraw);
    if (!surfaces(expected))
        return false;
    puts(!right ? "BASE" : held ? "HELD" : "NEUTRAL");
    if (getchar() != 'v' || !surfaces(expected) || !stable(held))
        return false;
    puts("VERIFIED");
    return true;
}

static int composition(char phase) {
    png_image image = {.version = PNG_IMAGE_VERSION};
    static unsigned char buf[6000000], rgb[W * H * 3];
    size_t len = fread(buf, 1, sizeof buf, stdin);
    if (len == sizeof buf || !png_image_begin_read_from_memory(&image, buf, len) ||
        image.width != W || image.height != H)
        return 2;
    image.format = PNG_FORMAT_RGB;
    if (!png_image_finish_read(&image, NULL, rgb, 0, NULL))
        return 3;
    unsigned expected[4];
    colors(expected, phase != 'B', phase == 'H');
    return !pixels(None, rgb, expected);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (getuid() != 1000 || access("/run/frico-pointer-only", F_OK) || argc != 2)
        return 1;
    if (!strcmp(argv[1], "BASE") || !strcmp(argv[1], "HELD") || !strcmp(argv[1], "NEUTRAL"))
        return composition(argv[1][0]);
    pad = atoi(argv[1]);
    if (pad < 3 || !(d = XOpenDisplay(":1")))
        return 4;
    int screen = DefaultScreen(d), major, minor;
    if (DisplayWidth(d, screen) != W || DisplayHeight(d, screen) != H ||
        !XCompositeQueryVersion(d, &major, &minor) || (!major && minor < 2))
        return 5;
    root = RootWindow(d, screen);
    target = XCreateSimpleWindow(d, root, 0, 0, W, H, 0, 0, 0);
    XStoreName(d, target, "Frico selection control");
    XSelectInput(d, target, ExposureMask | FocusChangeMask | StructureNotifyMask);
    XMapWindow(d, target);
    XEvent e;
    XWindowEvent(d, target, ExposureMask, &e);
    sleep(4);
    bool ok = selection();
    XDestroyWindow(d, target);
    XCloseDisplay(d);
    return ok ? 0 : 6;
}
