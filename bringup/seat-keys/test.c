// SPDX-License-Identifier: MIT
// No device, libinput, login or bus calls.
#include "control.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    assert(isolated((struct holders){3,1,1}, true));
    assert(isolated((struct holders){2,1,1}, false));
    assert(!isolated((struct holders){3,1,1}, false));
    assert(!isolated((struct holders){2,2,1}, false));
    assert(!isolated((struct holders){2,1,2}, false));
    assert(!isolated((struct holders){2,1,0}, false));
    const unsigned codes[] = {115, 114};
    const struct input_id ids[] = {{0}, {BUS_HOST, 1, 1, 256}};
    const char *names[] = {"pm8941_resin", "gpio-keys"};
    for (int i = 0; i < NODES; i++) {
        unsigned char bits[KEY_MAX / 8 + 1] = {0};
        bits[codes[i] / 8] = 1u << (codes[i] % 8);
        assert(identity(i, names[i], ids[i], bits));
        assert(!identity(i, names[i], ids[!i], bits));
        assert(!identity(i, names[!i], ids[i], bits));
        if (i == DOWN)
            assert(!identity(i, names[i], (struct input_id){.bustype = BUS_HOST}, bits));
        bits[0] |= 2;
        assert(!identity(i, names[i], ids[i], bits));
    }
    assert(tags("1", "1", NULL, NULL, NULL));
    assert(tags("1", "1", NULL, "seat0", "0"));
    assert(!tags(NULL, "1", NULL, NULL, NULL));
    assert(!tags("1", NULL, NULL, NULL, NULL));
    assert(!tags("1", "1", "1", NULL, NULL));
    assert(!tags("1", "1", NULL, "seat1", NULL));
    assert(!tags("1", "1", NULL, NULL, "1"));
    struct stat st = {.st_mode = S_IFCHR, .st_rdev = 17};
    assert(allowed("up", "up", &st, 17, true, -1));
    assert(!allowed("foreign", "up", &st, 17, true, -1));
    assert(!allowed("up", "up", &st, 18, true, -1));
    assert(!allowed("up", "up", &st, 17, false, -1));
    assert(!allowed("up", "up", &st, 17, true, 3));
    st.st_mode = S_IFLNK;
    assert(!allowed("up", "up", &st, 17, true, -1));

    const unsigned expected[] = {3,3,3,3,4,1,3,3,3,3};
    const int nodes[] = {0,0,1,1,0,0,0,0,1,1};
    assert(STEPS == 10);
    for (unsigned i = 0; i < STEPS; i++) {
        struct sample s = {.edge = script[i], .start = 100};
        int n = nodes[i], v = !(i % 2);
        unsigned c = codes[n], src = i == 4 ? GRAB : RAW;
        assert(outcome(&s, 100 + EDGE_US) == MISSING);
        assert(!receipt(&s, src, !n, c, v, 100, 101));
        assert(!receipt(&s, src, n, codes[!n], v, 100, 101));
        assert(!receipt(&s, src, n, c, !v, 100, 101));
        assert(!receipt(&s, src, n, c, v, 99, 101));
        assert(!receipt(&s, src, n, c, v, 101, 100 + EDGE_US));
        assert(receipt(&s, src, n, c, v, 101, 102));
        assert(!receipt(&s, src, n, c, v, 101, 103));
        if (i == 4 || i == 5)
            assert(!receipt(&s, LIB, n, c, v, 101, 102));
        else {
            assert(outcome(&s, 102 + QUIET_US) == PENDING);
            assert(receipt(&s, LIB, n, c, v, 101, 102));
        }
        assert(s.seen == expected[i] && outcome(&s, 101 + QUIET_US) == PENDING);
        assert(outcome(&s, 102 + QUIET_US) == QUIET);
        assert(outcome(&s, 100 + EDGE_US + QUIET_US) == MISSING);
    }
    puts("generated device, classification, attribution, filtering and deadline controls passed");
}
