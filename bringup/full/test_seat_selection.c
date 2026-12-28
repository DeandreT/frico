// SPDX-License-Identifier: MIT
// No display or devices. Link with function sections and --gc-sections.
#include <assert.h>
#include <stdarg.h>
#define ioctl fake_ioctl
#define main guest_main
#include "seat_selection.c"
#undef main
#undef ioctl

static struct input_absinfo axes[2];
static unsigned char button;

int fake_ioctl(int fd, unsigned long request, ...) {
    va_list args;
    va_start(args, request);
    if (request == EVIOCGABS(0) || request == EVIOCGABS(1))
        *va_arg(args, struct input_absinfo *) = axes[request == EVIOCGABS(1)];
    else {
        assert(request == EVIOCGKEY(KEY_MAX / 8 + 1));
        *va_arg(args, unsigned char *) = button;
    }
    va_end(args);
    return 0;
}

int main(void) {
    axes[0] = axes[1] = (struct input_absinfo){.minimum = -127, .maximum = 127};
    assert(joystick(false));
    axes[0].value = 127;
    assert(!joystick(false) && joystick(true));
    axes[0].value = 0;
    axes[1].value = 1;
    assert(!joystick(false));
    axes[1].value = 0;
    axes[0].minimum = -128;
    assert(!joystick(false));
    axes[0].minimum = -127;
    button = 1;
    assert(!joystick(false));
    static unsigned char rgb[W * H * 3];
    unsigned base[4], held[4], neutral[4];
    colors(base, false, false);
    colors(held, true, true);
    colors(neutral, true, false);
    for (int i = 0; i < 4; ++i)
        for (int y = 376; y < 424; ++y)
            for (int x = 136 + i * 320; x < 184 + i * 320; ++x) {
                unsigned char *p = rgb + 3 * (y * W + x);
                p[0] = held[i] >> 16;
                p[1] = held[i] >> 8;
                p[2] = held[i];
            }
    assert(pixels(None, rgb, held));
    assert(!pixels(None, rgb, base));
    assert(!pixels(None, rgb, neutral));
    rgb[3 * (376 * W + 136)] ^= 1;
    assert(!pixels(None, rgb, held));
}
