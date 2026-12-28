// SPDX-License-Identifier: MIT
// Guest-only motion diagnostic. No input grabs, focus requests or buttons.
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XTest.h>
#include <png.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { WIDTH = 1280, HEIGHT = 800, X = 636, Y = 738 };
static Display *d;
static Window root, target;
static int screen;

static int isolate(void) {
    char model[64] = {0};
    FILE *f = fopen("/sys/firmware/devicetree/base/compatible", "rb");
    if (!f)
        return 0;
    size_t n = fread(model, 1, sizeof(model) - 1, f);
    fclose(f);
    return n && !strcmp(model, "linux,dummy-virt") && getuid() == 1000 &&
           !access("/run/frico-pointer-only", F_OK);
}

static int placement(int relative) {
    XWindowAttributes a;
    Window parent, r, *children, child;
    unsigned count;
    int x, y;
    if (!XGetWindowAttributes(d, target, &a) ||
        !XTranslateCoordinates(d, target, root, 0, 0, &x, &y, &child) ||
        !XQueryTree(d, root, &r, &parent, &children, &count))
        return 0;
    int seen = 0, other = 0;
    for (unsigned i = 0; i < count; i++) {
        XWindowAttributes attr;
        if (children[i] == target)
            seen++;
        else if (!XGetWindowAttributes(d, children[i], &attr) ||
                 (attr.map_state == IsViewable &&
                  (relative || (attr.x <= X && attr.y <= Y && attr.x + attr.width > X &&
                                attr.y + attr.height > Y))))
            other++;
    }
    if (children)
        XFree(children);
    printf("geometry root=%lu window=%lu map=%d at=%d,%d size=%dx%d competitors=%d\n", root, target,
           a.map_state, x, y, a.width, a.height, other);
    return seen == 1 && !other && a.map_state == IsViewable && !x && !y && a.width == WIDTH &&
           a.height == HEIGHT && a.visual->green_mask == 0xff00;
}

static int pointer(const char *phase) {
    Window focus, r = 0, child = 0;
    int revert, rx = -1, ry = -1, wx = -1, wy = -1;
    unsigned mask = 0;
    if (!XGetInputFocus(d, &focus, &revert))
        return 0;
    Bool ok = XQueryPointer(d, root, &r, &child, &rx, &ry, &wx, &wy, &mask);
    printf("%s focus=%lu revert=%d query=%d root=%lu child=%lu rootXY=%d,%d "
           "mask=%#x old_gate=%d\n",
           phase, focus, revert, ok, r, child, rx, ry, mask,
           ok && child == target && rx == X && ry == Y && !mask);
    int centered = ok && focus == target && r == root && child == target && !mask &&
                   rx == WIDTH / 2 && ry == HEIGHT / 2;
    ok = XQueryPointer(d, target, &r, &child, &rx, &ry, &wx, &wy, &mask);
    printf("local query=%d child=%lu xy=%d,%d mask=%#x\n", ok, child, wx, wy, mask);
    return centered && ok && r == root && child == None && !mask && rx == WIDTH / 2 &&
           ry == HEIGHT / 2 && wx == rx && wy == ry;
}

// Read separated patches so that neither a cursor nor one stale patch passes.
static int pixels(const unsigned char *rgb) {
    int baseline = 1;
    for (int i = 0; i < 2; i++) {
        int x = i ? 936 : 296, y = 376;
        XImage *im = rgb ? NULL : XGetImage(d, target, x, y, 48, 48, AllPlanes, ZPixmap);
        if (!rgb && !im)
            exit(12);
        unsigned first = 0, equal = 0;
        for (int j = 0; j < 48 * 48; j++) {
            unsigned v;
            if (rgb) {
                const unsigned char *p = rgb + 3 * ((y + j / 48) * WIDTH + x + j % 48);
                v = (p[0] << 16) | (p[1] << 8) | p[2];
            } else
                v = XGetPixel(im, j % 48, j / 48) & 0xffffff;
            if (!j)
                first = v;
            equal += v == first;
        }
        if (im)
            XDestroyImage(im);
        printf(" %06x:%u", first, equal);
        baseline &= first == (i ? 0x0000ff : 0xffff00) && equal == 48 * 48;
    }
    puts("");
    return baseline;
}

static void draw(int second, int moved) {
    GC gc = DefaultGC(d, screen);
    XSetForeground(d, gc, second ? 0xffff00 : 0xff0000);
    XFillRectangle(d, target, gc, 240, 320, 160, 160);
    XSetForeground(d, gc, moved ? 0x00ff00 : 0x0000ff);
    XFillRectangle(d, target, gc, 880, 320, 160, 160);
    XSync(d, False);
    printf("window moved=%d", moved);
    pixels(NULL);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (!isolate() || argc != 2)
        return 1;
    if (!strcmp(argv[1], "png")) {
        png_image image = {.version = PNG_IMAGE_VERSION};
        unsigned char *bytes = malloc(6000000), *rgb = malloc(WIDTH * HEIGHT * 3);
        if (!bytes || !rgb)
            return 2;
        size_t len = fread(bytes, 1, 6000000, stdin);
        if (len == 6000000 || !png_image_begin_read_from_memory(&image, bytes, len) ||
            image.width != WIDTH || image.height != HEIGHT)
            return 3;
        image.format = PNG_FORMAT_RGB;
        if (!png_image_finish_read(&image, NULL, rgb, 0, NULL))
            return 4;
        pixels(rgb);
        return 0;
    }
    int relative = !strcmp(argv[1], "relative");
    int second = relative || !strcmp(argv[1], ":1");
    if (!second && strcmp(argv[1], ":0"))
        return 5;
    d = XOpenDisplay(second ? ":1" : ":0");
    if (!d)
        return 6;
    screen = DefaultScreen(d);
    root = RootWindow(d, screen);
    if (DisplayWidth(d, screen) != WIDTH || DisplayHeight(d, screen) != HEIGHT)
        return 7;
    int event, error, major, minor;
    if (!XTestQueryExtension(d, &event, &error, &major, &minor))
        return 8;
    printf("XTEST %d.%d\n", major, minor);
    target = XCreateSimpleWindow(d, root, 0, 0, WIDTH, HEIGHT, 0, 0, 0);
    XStoreName(d, target, "Frico pointer control");
    XSelectInput(d, target, ExposureMask | PointerMotionMask);
    XMapWindow(d, target);
    XEvent e;
    XWindowEvent(d, target, ExposureMask, &e);
    if (!placement(relative))
        return 9;
    draw(second, 0);
    pointer("mapped");
    puts("READY");
    if (getchar() != 'm' || !placement(relative))
        return 10;
    if (relative) {
        printf("window preflight");
        if (!pixels(NULL))
            return 13;
    }
    XSync(d, False);
    while (XCheckWindowEvent(d, target, PointerMotionMask, &e)) {
    }
    if (!pointer("before") && relative)
        return 14;
    int rc = relative ? XTestFakeRelativeMotionEvent(d, X - WIDTH / 2, Y - HEIGHT / 2, CurrentTime)
                      : XTestFakeMotionEvent(d, screen, X, Y, CurrentTime);
    XSync(d, False);
    printf("motion request=%d destination=%d,%d\n", rc, X, Y);
    pointer("sync");
    int moved = 0, count = 0;
    for (int i = 0; i < 100; i++) {
        usleep(50000);
        while (XCheckWindowEvent(d, target, PointerMotionMask, &e)) {
            XMotionEvent *m = &e.xmotion;
            printf("event window=%lu xy=%d,%d rootXY=%d,%d mask=%#x sent=%d\n", m->window, m->x,
                   m->y, m->x_root, m->y_root, m->state, m->send_event);
            count++;
            if (rc && (!relative || (!m->state && m->same_screen && m->subwindow == None)) &&
                !m->send_event && m->window == target && m->root == root && m->x == X &&
                m->y == Y && m->x_root == X && m->y_root == Y)
                moved = 1;
        }
    }
    pointer("settled");
    printf("events=%d\n", count);
    draw(second, moved);
    puts("DONE");
    if (getchar() != 'q')
        return 11;
    XDestroyWindow(d, target);
    XCloseDisplay(d);
    return 0;
}
