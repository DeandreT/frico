// SPDX-License-Identifier: MIT
// Disposable #751 guest only. No physical device reader or focus requests.
#define _GNU_SOURCE
#include <X11/XF86keysym.h>
#include <X11/XKBlib.h>
#include <X11/keysym.h>
#include <libei.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const struct {
    unsigned code;
    KeySym sym;
    const char *name;
} keys[] = {
    {KEY_A, XK_a, "A"},
    {KEY_VOLUMEUP, XF86XK_AudioRaiseVolume, "Raise"},
    {KEY_VOLUMEDOWN, XF86XK_AudioLowerVolume, "Lower"},
};

struct trial {
    unsigned stage, index;
    bool pressed;
    long sent, quiet;
};

static bool advance(struct trial *t, enum ei_event_type type)
{
    static const enum ei_event_type order[] = {
        EI_EVENT_CONNECT, EI_EVENT_SEAT_ADDED, EI_EVENT_DEVICE_ADDED, EI_EVENT_DEVICE_RESUMED
    };
    if (t->stage >= 4 || type != order[t->stage])
        return false;
    t->stage++;
    return true;
}

static bool ready(const struct trial *t, long now)
{
    return t->stage == 4 && t->index < 3 && !t->sent && now - t->quiet >= 1000;
}

static bool isolated(Window own, Window focus, unsigned visible, unsigned state, bool map)
{
    return focus == own && visible == 1 && !state && map;
}

static bool accept_key(struct trial *t, const XKeyEvent *e, Window own, KeySym sym, long now)
{
    if (!t->sent || t->index >= 3 || now - t->sent > 2000 ||
        e->window != own || e->send_event || e->state ||
        e->type != (t->pressed ? KeyRelease : KeyPress) ||
        e->keycode != keys[t->index].code + 8 || sym != keys[t->index].sym)
        return false;
    t->pressed = !t->pressed;
    if (!t->pressed) {
        t->index++;
        t->sent = 0;
        t->quiet = now;
    }
    return true;
}

static long ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        exit(2);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool check(Display *d, Window w)
{
    Window root, parent, *children, focus;
    unsigned count, visible = 0;
    int revert;
    XkbStateRec state;
    char down[32];
    if (!XQueryTree(d, DefaultRootWindow(d), &root, &parent, &children, &count))
        return false;
    bool own = false;
    for (unsigned i = 0; i < count; i++) {
        XWindowAttributes a;
        if (!XGetWindowAttributes(d, children[i], &a)) {
            XFree(children);
            return false;
        }
        if (a.map_state == IsViewable) {
            visible++;
            if (children[i] == w)
                own = a.x == 0 && a.y == 0 && a.width == 1280 && a.height == 800;
        }
    }
    XFree(children);
    if (!own || !XGetInputFocus(d, &focus, &revert) ||
        XkbGetState(d, XkbUseCoreKbd, &state) != Success ||
        !XQueryKeymap(d, down) || memcmp(down, (char[32]){0}, sizeof down))
        return false;
    bool map = true;
    for (unsigned i = 0; i < 3; i++)
        map &= XkbKeycodeToKeysym(d, keys[i].code + 8, 0, 0) == keys[i].sym &&
               XKeysymToKeycode(d, keys[i].sym) == keys[i].code + 8;
    return isolated(w, focus, visible, state.mods | state.group | state.ptr_buttons, map);
}

static bool dispatch(struct ei *ei, struct trial *t, struct ei_device **kbd)
{
    ei_dispatch(ei);
    struct ei_event *ev;
    while ((ev = ei_get_event(ei))) {
        enum ei_event_type type = ei_event_get_type(ev);
        if (type == EI_EVENT_SYNC) {
            ei_event_unref(ev);
            continue;
        }
        if (!advance(t, type))
            return false;
        if (type == EI_EVENT_CONNECT)
            puts("EIS connected");
        if (type == EI_EVENT_SEAT_ADDED) {
            struct ei_seat *seat = ei_event_get_seat(ev);
            if (!ei_seat_has_capability(seat, EI_DEVICE_CAP_KEYBOARD))
                return false;
            ei_seat_bind_capabilities(seat, EI_DEVICE_CAP_KEYBOARD, NULL);
        }
        if (type == EI_EVENT_DEVICE_ADDED) {
            *kbd = ei_device_ref(ei_event_get_device(ev));
            if (!ei_device_has_capability(*kbd, EI_DEVICE_CAP_KEYBOARD))
                return false;
        }
        if (type == EI_EVENT_DEVICE_RESUMED) {
            if (ei_event_get_device(ev) != *kbd)
                return false;
            puts("EIS keyboard resumed");
            t->quiet = ms();
        }
        ei_event_unref(ev);
    }
    return true;
}

static void submit(struct ei *ei, struct ei_device *kbd, unsigned index)
{
    unsigned code = keys[index].code;
    ei_device_start_emulating(kbd, index + 1);
    ei_device_keyboard_key(kbd, code, true);
    ei_device_frame(kbd, ei_now(ei));
    ei_device_keyboard_key(kbd, code, false);
    ei_device_frame(kbd, ei_now(ei));
    ei_device_stop_emulating(kbd);
}

int main(int argc, char **argv)
{
    struct stat marker;
    if (argc != 2 || getuid() != 1000 ||
        lstat("/run/frico-keyboard-only", &marker) || marker.st_uid ||
        marker.st_mode != (S_IFREG | 0444) ||
        strncmp(argv[1], "gamescope-", 10) || !strspn(argv[1]+10, "0123456789") ||
        strcmp(argv[1]+10+strspn(argv[1]+10, "0123456789"), "-ei"))
        return 2;
    setbuf(stdout, NULL);
    Display *d = XOpenDisplay(":0");
    if (!d || DisplayWidth(d, 0) != 1280 || DisplayHeight(d, 0) != 800)
        return 3;
    Window root = DefaultRootWindow(d);
    Window w = XCreateSimpleWindow(d, root, 0, 0, 1280, 800, 0, 0, 0);
    XSelectInput(d, w, KeyPressMask | KeyReleaseMask | FocusChangeMask | StructureNotifyMask);
    XSelectInput(d, root, SubstructureNotifyMask);
    XMapWindow(d, w);
    XSync(d, False);
    long limit = ms() + 10000;
    bool focused = false;
    while (!focused && ms() < limit) {
        while (XPending(d)) {
            XEvent e;
            XNextEvent(d, &e);
            if (e.type == KeyPress || e.type == KeyRelease || e.type == FocusOut)
                return 4;
            if (e.type == FocusIn && !e.xfocus.send_event && e.xfocus.mode == NotifyNormal &&
                e.xfocus.window == w)
                focused = true;
        }
        if (!focused)
            usleep(20000);
    }
    if (!focused || !check(d, w))
        return 5;
    puts("X0 isolated focus and map");
    struct ei *ei = ei_new_sender(NULL);
    struct ei_device *kbd = NULL;
    struct trial t = {0};
    if (!ei || ei_setup_backend_socket(ei, argv[1]))
        return 6;
    limit = ms() + 25000;
    while (ms() < limit) {
        struct pollfd fds[] = {{ConnectionNumber(d), POLLIN, 0}, {ei_get_fd(ei), POLLIN, 0}};
        if (poll(fds, 2, 25) < 0 || !dispatch(ei, &t, &kbd))
            return 7;
        if (!t.sent && !check(d, w))
            return 8;
        XSync(d, False);
        while (XPending(d)) {
            XEvent e;
            XNextEvent(d, &e);
            if (e.type != KeyPress && e.type != KeyRelease)
                return 9;
            KeySym sym;
            unsigned mods;
            unsigned i = t.index;
            if (!XkbLookupKeySym(d, e.xkey.keycode, e.xkey.state, &mods, &sym) ||
                !accept_key(&t, &e.xkey, w, sym, ms()))
                return 10;
            printf("X0 %s %s %ld\n", keys[i].name, t.pressed ? "press" : "release", ms());
        }
        long now = ms();
        if (t.sent && now - t.sent > 2000)
            return 11;
        if (ready(&t, now)) {
            t.sent = now;
            submit(ei, kbd, t.index);
            printf("EIS submitted %s %ld quiet=%ld\n", keys[t.index].name, now, now-t.quiet);
        } else if (t.index == 3 && now - t.quiet >= 1000) {
            printf("X0 complete quiet=%ld\n", now-t.quiet);
            ei_device_unref(kbd);
            ei_unref(ei);
            XCloseDisplay(d);
            return 0;
        }
    }
    return 12;
}
