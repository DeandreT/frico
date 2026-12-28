// SPDX-License-Identifier: MIT
// Standalone x86-64 client. Run in a fresh private directory shared with
// the guest observer. No Steam identity, focus request or input injection.
#include <X11/Xlib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int acknowledged(const char *name, const char *challenge) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start))
        return 0;
    for (;;) {
        FILE *file = fopen(name, "r");
        if (file) {
            char token[34] = {0};
            size_t n = fread(token, 1, sizeof(token), file);
            fclose(file);
            return n == 32 && !memcmp(token, challenge, 32);
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec - start.tv_sec >= 120)
            return 0;
        usleep(100000);
    }
}

int main(int argc, char **argv) {
    if (argc != 2 || strlen(argv[1]) != 32 ||
        strspn(argv[1], "0123456789abcdef") != 32 || getuid() != 1000)
        return 1;
    Display *d = XOpenDisplay(NULL);
    if (!d)
        return 2;
    int s = DefaultScreen(d);
    Visual *v = DefaultVisual(d, s);
    if (DisplayWidth(d, s) != 1280 || DisplayHeight(d, s) != 800 ||
        v->red_mask != 0xff0000 || v->green_mask != 0xff00 || v->blue_mask != 0xff)
        return 3;
    Window w = XCreateSimpleWindow(d, RootWindow(d, s), 0, 0, 1280, 800, 0, 0, 0);
    XSelectInput(d, w, ExposureMask);
    XMapWindow(d, w);
    XEvent event;
    XWindowEvent(d, w, ExposureMask, &event);
    unsigned left, right;
    if (sscanf(argv[1], "%6x%6x", &left, &right) != 2)
        return 4;
    GC gc = DefaultGC(d, s);
    for (int phase = 0; phase < 2; phase++) {
        unsigned color = right ^ (phase ? 0xffffff : 0);
        if (!phase) {
            XSetForeground(d, gc, left);
            XFillRectangle(d, w, gc, 240, 320, 160, 160);
        }
        XSetForeground(d, gc, color);
        XFillRectangle(d, w, gc, 880, 320, 160, 160);
        XSync(d, False);
        FILE *out = fopen("phase.tmp", "wx");
        if (!out)
            return 5;
        fprintf(out, "%s %d %lu %06x %06x\n", argv[1], phase, w, left, color);
        if (fclose(out) || rename("phase.tmp", phase ? "phase1" : "phase0") ||
            !acknowledged(phase ? "ack1" : "ack0", argv[1]))
            return 6;
    }
    XDestroyWindow(d, w);
    XCloseDisplay(d);
    FILE *done = fopen("done", "wx");
    if (!done)
        return 7;
    fputs(argv[1], done);
    return fclose(done) ? 8 : 0;
}
