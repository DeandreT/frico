// SPDX-License-Identifier: MIT
// Synthetic Xwayland clients for the isolated ARM64 guest only.
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/Xcomposite.h>
#include <X11/extensions/Xrender.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

enum { W = 320, H = 240 };
static const unsigned long patches[] = {0xffff0000, 0xff00ff00};

static void check(int ok, const char *why) {
    if (!ok) {
        fprintf(stderr, "overlay: %s\n", why);
        exit(1);
    }
}

static unsigned long cardinal(Display *d, Window w, const char *name) {
    Atom type;
    int format;
    unsigned long n, rest, value = 0;
    unsigned char *data = NULL;
    check(XGetWindowProperty(d, w, XInternAtom(d, name, False), 0, 1, False,
                             XA_CARDINAL, &type, &format, &n, &rest, &data) == Success,
          "property");
    if (type != None) {
        check(type == XA_CARDINAL && format == 32 && n == 1 && !rest, name);
        value = *(unsigned long *)data;
    }
    XFree(data);
    return value;
}

static void verify(Display *d, Window w, int layer, unsigned long patch) {
    XWindowAttributes a;
    check(XGetWindowAttributes(d, w, &a) && a.map_state == IsViewable &&
              a.width == W && a.height == H && a.depth == (layer ? 32 : 24),
          "window geometry");
    check(cardinal(d, w, "GAMESCOPE_EXTERNAL_OVERLAY") == (unsigned)layer,
          "external attribution");
    Pixmap p = XCompositeNameWindowPixmap(d, w);
    XImage *im = XGetImage(d, p, 0, 0, W, H, AllPlanes, ZPixmap);
    check(im != NULL, "named pixmap");
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++) {
            int inside = x >= 40 && x < 120 && y >= 60 && y < 180;
            unsigned long expected = layer ? (inside ? patch : 0)
                                           : (x < W / 2 ? 0x0000ff : 0xffff00);
            unsigned long pixel = XGetPixel(im, x, y);
            if (pixel != expected) {
                fprintf(stderr, "layer=%d x=%d y=%d expected=%lx actual=%lx\n",
                        layer, x, y, expected, pixel);
                exit(1);
            }
        }
    XDestroyImage(im);
    XFreePixmap(d, p);
}

int main(void) {
    check(getuid() == 12345 && access("/run/gfx/runtime/gamescope-0", F_OK) == 0,
          "private guest");
    Display *d = XOpenDisplay(":0"), *o = XOpenDisplay(":0");
    check(d && o, "display");
    Window root = DefaultRootWindow(d);
    Window base = XCreateSimpleWindow(d, root, 0, 0, W, H, 0, 0, 0x0000ff);
    XStoreName(d, base, "Frico blue/yellow base");
    // The WM redirects MapWindow. Paint backing pixmaps before mapping:
    // drawing directly into an unmapped window can be discarded.
    Pixmap backdrop = XCreatePixmap(d, root, W, H, 24);
    GC bg = XCreateGC(d, backdrop, 0, NULL);
    XSetForeground(d, bg, 0x0000ff);
    XFillRectangle(d, backdrop, bg, 0, 0, W / 2, H);
    XSetForeground(d, bg, 0xffff00);
    XFillRectangle(d, backdrop, bg, W / 2, 0, W / 2, H);
    XSetWindowBackgroundPixmap(d, base, backdrop);
    XMapWindow(d, base);
    XSync(d, False);
    sleep(2);
    XVisualInfo v;
    check(XMatchVisualInfo(o, DefaultScreen(o), 32, TrueColor, &v), "visual");
    XRenderPictFormat *f = XRenderFindVisualFormat(o, v.visual);
    check(f && f->type == PictTypeDirect && f->direct.alpha == 24 &&
              f->direct.alphaMask == 255 && v.red_mask == 0xff0000 &&
              v.green_mask == 0xff00 && v.blue_mask == 0xff, "ARGB");
    XSetWindowAttributes attrs = {.colormap = XCreateColormap(o, root, v.visual, AllocNone)};
    Window overlay = XCreateWindow(o, root, 0, 0, W, H, 0, 32, InputOutput, v.visual,
                                   CWColormap | CWBackPixel | CWBorderPixel, &attrs);
    XStoreName(o, overlay, "Frico external patch");
    unsigned long one = 1;
    XChangeProperty(o, overlay, XInternAtom(o, "GAMESCOPE_EXTERNAL_OVERLAY", False),
                    XA_CARDINAL, 32, PropModeReplace, (unsigned char *)&one, 1);
    Pixmap foreground = XCreatePixmap(o, root, W, H, 32);
    GC gc = XCreateGC(o, foreground, 0, NULL);
    XSetForeground(o, gc, 0);
    XFillRectangle(o, foreground, gc, 0, 0, W, H);
    for (int i = 0; i < 2; i++) {
        XSetForeground(o, gc, patches[i]);
        XFillRectangle(o, foreground, gc, 40, 60, 80, 120);
        XSetWindowBackgroundPixmap(o, overlay, foreground);
        if (!i)
            XMapRaised(o, overlay);
        else
            XClearArea(o, overlay, 40, 60, 80, 120, False);
        XSync(o, False);
        sleep(4);
        for (int j = 0; j < 2; j++) {
            verify(d, base, 0, 0);
            verify(o, overlay, 1, patches[i]);
            Window focus;
            int revert;
            XGetInputFocus(d, &focus, &revert);
            Window selected = cardinal(d, root, "GAMESCOPE_FOCUSED_WINDOW");
            printf("%d %d base=%lx overlay=%lx patch=%lx selected=%lx xfocus=%lx\n",
                   i, j, base, overlay, patches[i], selected, focus);
            fflush(stdout);
            check(selected == base && base != overlay, "base selection");
            if (!j)
                check(getchar() == 'c', "capture acknowledgement");
        }
    }
    XCloseDisplay(o);
    XCloseDisplay(d);
    return 0;
}
