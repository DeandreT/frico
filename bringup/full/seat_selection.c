// SPDX-License-Identifier: MIT
// Frame graphical fixture ABI for seat_selection.rs. No input injection.
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/Xcomposite.h>
#include <errno.h>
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

// Emit before calls that can block or terminate in Xlib. stdout is unbuffered.
static void stage(const char *name) {
    printf("STAGE %s\n", name);
}

// The pointer path can leave this window immediately before the keyboard
// acquires it (X11 FocusIn/FocusOut, PointerRoot -> window). Track the
// ordered transition; neither the departure nor the arrival proves focus.
struct history {
    bool mapped, exposed, entered, pointer_in, pointer_out, direct, locked;
    Window before;
    unsigned sequence;
};
static struct history history;

static bool transition(struct history *h, const XEvent *e) {
    if (e->xany.send_event)
        return false;
    if (e->xany.window == root) {
        // Only structure metadata. Even a transient competing map invalidates
        // ownership. The target has its own StructureNotify subscription.
        if (e->type == MapNotify)
            return e->xmap.window == target;
        return e->type != ReparentNotify && e->type != UnmapNotify;
    }
    if (e->xany.window != target)
        return false;
    switch (e->type) {
    case MapNotify:
        if (h->mapped || e->xmap.window != target)
            return false;
        h->mapped = true;
        return true;
    case Expose:
        if (!h->mapped || h->locked)
            return false;
        h->exposed = e->xexpose.count == 0;
        return true;
    case EnterNotify:
        if (h->locked || h->entered || e->xcrossing.mode != NotifyNormal ||
            e->xcrossing.state || e->xcrossing.x_root != W / 2 || e->xcrossing.y_root != H / 2)
            return false;
        h->entered = true;
        return true;
    case FocusOut:
        if (!h->mapped || h->locked || h->direct || h->pointer_out || h->before != PointerRoot ||
            e->xfocus.mode != NotifyNormal || e->xfocus.detail != NotifyPointer)
            return false;
        h->pointer_out = true;
        return true;
    case FocusIn:
        if (!h->mapped || h->locked || h->direct || e->xfocus.mode != NotifyNormal)
            return false;
        if (e->xfocus.detail == NotifyPointer) {
            if (h->pointer_in || h->pointer_out || h->before != PointerRoot)
                return false;
            h->pointer_in = true;
            return true;
        }
        if (h->before == PointerRoot && !h->pointer_out)
            return false;
        if (e->xfocus.detail != (h->before == root ? NotifyAncestor : NotifyNonlinear))
            return false;
        h->direct = true;
        return true;
    case VisibilityNotify:
        return !h->locked && e->xvisibility.state == VisibilityUnobscured;
    case ConfigureNotify:
        return !h->locked && !e->xconfigure.x && !e->xconfigure.y &&
               e->xconfigure.width == W && e->xconfigure.height == H && !e->xconfigure.border_width;
    default:
        // Includes LeaveNotify, MotionNotify, UnmapNotify, reparent and destroy.
        return false;
    }
}

static bool recorded(void) {
    XEvent e;
    XNextEvent(d, &e);
    printf("event %u type=%d own=%d sent=%d locked=%d", ++history.sequence,
           e.type, e.xany.window == target, e.xany.send_event, history.locked);
    if (e.type == FocusIn || e.type == FocusOut)
        printf(" focus=%s mode=%d detail=%d", e.type == FocusIn ? "in" : "out",
               e.xfocus.mode, e.xfocus.detail);
    if (e.type == EnterNotify || e.type == LeaveNotify)
        printf(" crossing=%s mode=%d detail=%d xy=%d,%d", e.type == EnterNotify ? "in" : "out",
               e.xcrossing.mode, e.xcrossing.detail, e.xcrossing.x_root, e.xcrossing.y_root);
    if (e.type == MapNotify)
        printf(" map-target=%d", e.xmap.window == target);
    if (e.type == Expose)
        printf(" expose-left=%d", e.xexpose.count);
    puts("");
    return transition(&history, &e);
}

static bool drain(void) {
    XSync(d, False);
    while (XPending(d))
        if (!recorded())
            return false;
    return true;
}

static bool acquired(const struct history *h, Window focus) {
    return h->mapped && h->exposed && h->entered && h->direct && focus == target;
}

static bool focused(void) {
    Window focus, r, parent, child, *children;
    int revert, x, y, wx, wy;
    unsigned count, mask;
    XWindowAttributes a;
    stage("focus-history");
    if (!drain())
        return false;
    stage("natural-focus");
    if (!XGetInputFocus(d, &focus, &revert))
        return false;
    printf("query target=%d direct=%d pointer-out=%d locked=%d\n",
           focus == target, history.direct, history.pointer_out, history.locked);
    if (!acquired(&history, focus))
        return false;
    stage("geometry");
    if (!XGetWindowAttributes(d, target, &a) || a.map_state != IsViewable ||
        a.x || a.y || a.border_width || a.width != W || a.height != H)
        return false;
    stage("root-children");
    if (!XQueryTree(d, root, &r, &parent, &children, &count))
        return false;
    int seen = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (children[i] == target)
            ++seen;
        else if (!XGetWindowAttributes(d, children[i], &a) || a.map_state == IsViewable)
            return false;
    }
    XFree(children);
    if (seen != 1)
        return false;
    stage("root-pointer");
    if (!XQueryPointer(d, root, &r, &child, &x, &y, &wx, &wy, &mask) ||
        r != root || child != target || x != W / 2 || y != H / 2 || mask)
        return false;
    stage("local-pointer");
    return XQueryPointer(d, target, &r, &child, &x, &y, &wx, &wy, &mask) &&
           r == root && child == None && x == W / 2 && y == H / 2 &&
           wx == x && wy == y && !mask && drain();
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
    stage("drawable");
    printf("window");
    if (!pixels(target, NULL, expected))
        return false;
    stage("named-pixmap");
    Pixmap p = XCompositeNameWindowPixmap(d, target);
    printf("pixmap");
    bool ok = p && pixels(p, NULL, expected);
    XFreePixmap(d, p);
    return ok;
}

static bool joystick(bool held) {
    struct input_absinfo axis;
    unsigned char keys[KEY_MAX / 8 + 1] = {0};
    for (int i = 0; i < 2; i++) {
        stage(i ? "axis-y" : "axis-x");
        if (ioctl(pad, EVIOCGABS(i), &axis) < 0) {
            printf("axis ioctl errno=%d\n", errno);
            return false;
        }
        printf("abs%d=%d range=%d..%d\n", i, axis.value, axis.minimum, axis.maximum);
        if (axis.minimum != -127 || axis.maximum != 127 || axis.value != (!i && held ? 127 : 0))
            return false;
    }
    stage("button-state");
    if (ioctl(pad, EVIOCGKEY(sizeof(keys)), keys) < 0) {
        printf("keys ioctl errno=%d\n", errno);
        return false;
    }
    for (unsigned i = 0; i < sizeof(keys); ++i)
        if (keys[i])
            return false;
    return true;
}

static bool stable(bool held) {
    struct pollfd fd = {pad, POLLIN, 0};
    if (!joystick(held) || !focused())
        return false;
    stage("empty-queue");
    return poll(&fd, 1, 0) == 0;
}

bool sample(uint16_t *kind, uint16_t *code, int32_t *value) {
    struct input_event ev;
    struct pollfd fd = {pad, POLLIN, 0};
    stage("evdev-report");
    if (poll(&fd, 1, 20000) != 1 || fd.revents != POLLIN ||
        read(pad, &ev, sizeof ev) != sizeof ev)
        return false;
    *kind = ev.type;
    *code = ev.code;
    *value = ev.value;
    printf("evdev type=%u code=%u value=%d\n", *kind, *code, *value);
    return true;
}

static void paint(const unsigned *expected, bool redraw) {
    GC gc = DefaultGC(d, DefaultScreen(d));
    for (int i = redraw ? 0 : 3; i < 4; ++i) {
        XSetForeground(d, gc, expected[i]);
        XFillRectangle(d, target, gc, 80 + 320 * i, 320, 160, 160);
    }
    XSync(d, False);
}

bool checkpoint(bool right, bool held, bool redraw) {
    unsigned expected[4], prior[4];
    colors(expected, right, held);
    if (!stable(held))
        return false;
    colors(prior, right && !held, right && !held);
    if (!right)
        prior[3] = 0xffffff;
    if (!surfaces(prior))
        return false;
    printf("axis x=%d y=0 range=-127..127 buttons=0 focus=%lu\n", held ? 127 : 0, target);
    stage("draw");
    paint(expected, redraw);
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
    if (getuid() != 1000 || access("/run/frico-pointer-only", F_OK) || argc != 2) {
        stage("guest-marker");
        return 1;
    }
    if (!strcmp(argv[1], "BASE") || !strcmp(argv[1], "HELD") || !strcmp(argv[1], "NEUTRAL"))
        return composition(argv[1][0]);
    stage("descriptor");
    pad = atoi(argv[1]);
    if (pad < 3)
        return 4;
    stage("display-open");
    if (!(d = XOpenDisplay(":1")))
        return 4;
    int screen = DefaultScreen(d), major, minor;
    stage("display-size");
    if (DisplayWidth(d, screen) != W || DisplayHeight(d, screen) != H)
        return 5;
    stage("composite-version");
    if (!XCompositeQueryVersion(d, &major, &minor) || (!major && minor < 2))
        return 5;
    stage("create-window");
    root = RootWindow(d, screen);
    target = XCreateSimpleWindow(d, root, 0, 0, W, H, 0, 0, 0);
    XStoreName(d, target, "Frico selection control");
    XSelectInput(d, root, SubstructureNotifyMask);
    XSelectInput(d, target, ExposureMask | FocusChangeMask | StructureNotifyMask |
                 EnterWindowMask | LeaveWindowMask | VisibilityChangeMask | PointerMotionMask);
    int revert;
    stage("before-map");
    if (!XGetInputFocus(d, &history.before, &revert))
        return 6;
    printf("before pointer-root=%d root=%d none=%d\n", history.before == PointerRoot,
           history.before == root, history.before == None);
    if (history.before != PointerRoot && history.before != root && history.before != None)
        return 6;
    Window r, child;
    int x, y, wx, wy;
    unsigned mask;
    stage("initial-pointer");
    if (!XQueryPointer(d, root, &r, &child, &x, &y, &wx, &wy, &mask) ||
        r != root || child != None || x != W / 2 || y != H / 2 || mask)
        return 6;
    XMapWindow(d, target);
    stage("exposure");
    while (!history.exposed)
        if (!recorded())
            return 6;
    // Present inert content before waiting for the compositor to assign focus.
    // This is not baseline evidence. Keep focus/unmap history from before map.
    stage("initial-paint");
    unsigned initial[4];
    colors(initial, false, false);
    initial[3] = 0xffffff; // A stale startup frame cannot satisfy BASE.
    paint(initial, true);
    stage("settle");
    sleep(4);
    if (!stable(false))
        return 6;
    history.locked = true;
    stage("ownership-interval");
    sleep(1);
    bool ok = selection();
    if (ok)
        stage("close-window");
    XDestroyWindow(d, target);
    XCloseDisplay(d);
    return ok ? 0 : 6;
}
