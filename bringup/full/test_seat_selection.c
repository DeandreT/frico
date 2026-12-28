// SPDX-License-Identifier: MIT
// No display or devices. Link with function sections and --gc-sections.
#include <assert.h>
#define main guest_main
#include "seat_selection.c"
#undef main

int main(void) {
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
