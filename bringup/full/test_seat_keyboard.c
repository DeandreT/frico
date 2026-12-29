// SPDX-License-Identifier: MIT
// Generated events only. No X server, socket, input device or user session.
#include <assert.h>
#define main guest_only
#include "seat_keyboard.c"
#undef main

static unsigned step, pair;

void ei_device_start_emulating(struct ei_device *d, uint32_t sequence)
{
    assert(!d && sequence == pair + 1 && step == 0);
    step++;
}

void ei_device_keyboard_key(struct ei_device *d, uint32_t code, bool press)
{
    const unsigned expected[] = {30, 115, 114};
    assert(!d && code == expected[pair] && step == (press ? 1u : 3u));
    step++;
}

uint64_t ei_now(struct ei *ei)
{
    assert(!ei);
    return 100 + step;
}

void ei_device_frame(struct ei_device *d, uint64_t time)
{
    assert(!d && (step == 2 || step == 4) && time == 100 + step);
    step++;
}

void ei_device_stop_emulating(struct ei_device *d)
{
    assert(!d && step == 5);
    step = 0;
    pair++;
}

int main(void)
{
    struct trial t = {0};
    assert(decide(&t, 3000, 25000, OWN_SURFACE) == WAIT);
    assert(!advance(&t, EI_EVENT_DEVICE_RESUMED));
    assert(advance(&t, EI_EVENT_CONNECT));
    assert(advance(&t, EI_EVENT_SEAT_ADDED));
    assert(advance(&t, EI_EVENT_DEVICE_ADDED));
    assert(decide(&t, 3000, 25000, OWN_SURFACE) == WAIT);
    assert(advance(&t, EI_EVENT_DEVICE_RESUMED));
    assert(!advance(&t, EI_EVENT_DEVICE_PAUSED));
    assert(!advance(&t, EI_EVENT_DEVICE_REMOVED));
    assert(!advance(&t, EI_EVENT_DISCONNECT));
    assert(!advance(&t, EI_EVENT_DEVICE_ADDED));
    assert(!isolated(7, 8, 1, 0, true));
    assert(!isolated(7, 7, 2, 0, true)); // #751 competing child
    assert(!isolated(7, 7, 1, 1, true));
    assert(!isolated(7, 7, 1, 0, false));
    assert(isolated(7, 7, 1, 0, true));

    struct view v = {.complete = true, .focus = PointerRoot};
    XWindowAttributes a = {.map_state = IsViewable, .width = 1280, .height = 800};
    observe_child(&v, true, &a);
    assert(v.placed && !refuse("focus-timeout", &v, 7, 8));
    a = (XWindowAttributes){.map_state = IsViewable, .class = InputOnly,
                            .override_redirect = True, .width = 42, .height = 16, .x = -3};
    observe_child(&v, false, &a);
    a.width = 77;
    observe_child(&v, false, &a);
    a.map_state = IsUnmapped;
    observe_child(&v, false, &a);
    v.focus = 7;
    assert(!refuse("competitor", &v, 7, 8));

    const unsigned codes[] = {38, 123, 122};
    const KeySym syms[] = {XK_a, XF86XK_AudioRaiseVolume, XF86XK_AudioLowerVolume};
    for (unsigned i = 0; i < 3; i++) {
        long start = 3000 * (i + 1);
        XKeyEvent e = {.window = 7, .keycode = codes[i], .type = KeyPress};
        assert(!accept_key(&t, &e, 7, syms[i], start));
        assert(decide(&t, start, 25000, UNVERIFIED) == WITHHOLD);
        assert(decide(&t, start, 25000, OTHER_DISPLAY) == WITHHOLD);
        assert(decide(&t, start, start, OWN_SURFACE) == EXPIRED);
        assert(decide(&t, start + 1, start, OWN_SURFACE) == EXPIRED);
        assert(decide(&t, start, 25000, OWN_SURFACE) == SEND);
        submit(NULL, NULL, t.index);
        assert(pair == i + 1);
        t.sent = start;
        assert(decide(&t, start + 2000, 25000, OWN_SURFACE) == WAIT);
        assert(!accept_key(&t, &e, 8, syms[i], start));
        assert(!accept_key(&t, &e, 7, NoSymbol, start));
        e.send_event = True;
        assert(!accept_key(&t, &e, 7, syms[i], start));
        e.send_event = False;
        e.state = ShiftMask;
        assert(!accept_key(&t, &e, 7, syms[i], start));
        e.state = 0;
        e.type = KeyRelease;
        assert(!accept_key(&t, &e, 7, syms[i], start));
        e.type = KeyPress;
        assert(accept_key(&t, &e, 7, syms[i], start));
        assert(!accept_key(&t, &e, 7, syms[i], start));
        e.type = KeyRelease;
        assert(!accept_key(&t, &e, 7, syms[i], start + 2000));
        assert(!accept_key(&t, &e, 7, syms[i], start + 2001));
        assert(accept_key(&t, &e, 7, syms[i], start + 20));
        assert(decide(&t, start + 1019, 25000, OWN_SURFACE) == WAIT);
    }
    assert(t.index == 3 && decide(&t, 20000, 25000, OWN_SURFACE) == COMPLETE);
    assert(decide(&t, 25000, 25000, OWN_SURFACE) == EXPIRED);
    assert(decide(&t, 25001, 25000, OWN_SURFACE) == EXPIRED);
    puts("generated handshake, isolation, quiet and six key edges passed");
}
