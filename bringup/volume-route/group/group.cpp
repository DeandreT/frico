// SPDX-License-Identifier: MIT
// In-process keyboard signals only. No display, session, seat or input backend.
#undef NDEBUG
#define WLR_USE_UNSTABLE
#define HAVE_SESSION 0
#include <cassert>
#include <cstdio>
#include <map>
#include <string>
#include <utility>
extern "C" {
#include <wlr/interfaces/wlr_keyboard.h>
#include <wlr/types/wlr_keyboard_group.h>
#include <xkbcommon/xkbcommon-keysyms.h>
}

namespace fixture {
// None of these identities are Wayland resources. Only the fields inspected
// by the upstream accessor are present.
struct wlr_surface { char id; };
static wlr_surface prior{'P'}, first{'A'}, second{'B'}, decoy{'X'};
struct Window {
    struct { wlr_surface *main_surface; } surface;
    Window &xwayland() { return *this; }
};
struct Context { struct { Window *inputFocusWindow; } focus; };
struct gamescope_xwayland_server_t { Context *ctx; };
static Window window, other{{&decoy}};
static Context context, other_context{{&other}};
static gamescope_xwayland_server_t zero, one{&other_context};
static gamescope_xwayland_server_t *servers[] = {&zero, &one};
struct SeatToken {};
static struct {
    wlr_keyboard_group *keyboard_group;
    wlr_surface *kb_focus_surface;
    struct { SeatToken seat; } wlr;
    std::map<std::pair<wlr_keyboard *, xkb_keycode_t>, xkb_keysym_t> mapPressedHotkeyKeys;
} wlserver;

static wlr_keyboard members[2];
static wl_listener sources[2], grouped;
static unsigned member, edges, notifications, tick = 100;
static wlr_keyboard_key_event input;
static bool consume;
static std::string trace;
static wlr_keyboard *keyboard() { return &wlserver.keyboard_group->keyboard; }

static gamescope_xwayland_server_t *wlserver_get_xwayland_server(size_t index) {
    assert(index == 0);
    trace += '0';
    return servers[index];
}

// Call boundaries only. In particular, a request to restore null is recorded
// without invoking the real seat's non-null notify_enter API.
static void wlserver_keyboardfocus(wlr_surface *surface, bool constrain) {
    assert(!constrain);
    trace += surface ? surface->id : '-';
    wlserver.kb_focus_surface = surface;
}

static void wlr_seat_set_keyboard(SeatToken, wlr_keyboard *kb) {
    assert(kb == keyboard());
    trace += 'K';
}

static void wlr_seat_keyboard_notify_key(SeatToken, uint32_t time, uint32_t code,
                                         wl_keyboard_key_state state) {
    assert(time == input.time_msec && code == input.keycode && state == input.state);
    trace += 'N';
    trace += wlserver.kb_focus_surface ? wlserver.kb_focus_surface->id : '-';
    ++notifications;
}

static bool wlserver_process_hotkeys(wlr_keyboard *kb, uint32_t code, bool pressed) {
    assert(kb == keyboard() && code == input.keycode);
    assert(pressed == (input.state == WL_KEYBOARD_KEY_STATE_PRESSED));
    trace += 'H';
    return consume;
}

static void bump_input_counter() { trace += 'C'; }

// Unchanged upstream functions, verified and selected by check.sh.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include <routing.inc>
#pragma GCC diagnostic pop

static void source_event(wl_listener *listener, void *data) {
    assert(listener == &sources[member] && data == &input && trace.empty());
    trace += 'M';
}

static void group_event(wl_listener *listener, void *data) {
    assert(listener == &grouped && data == &input && trace == "M");
    trace += 'G';
    ++edges;
    auto *kb = keyboard();
    auto sym = xkb_state_key_get_one_sym(kb->xkb_state, input.keycode + 8);
    assert(sym == (member == 0 ? XKB_KEY_XF86AudioRaiseVolume : XKB_KEY_XF86AudioLowerVolume));
    if (edges == 1 || edges == 3) {
        char name[64];
        assert(xkb_keysym_get_name(sym, name, sizeof(name)) > 0);
        printf("%s code=%u xkb=%u sym=%s\n", members[member].base.name,
               input.keycode, input.keycode + 8, name);
    }
    wlserver_handle_key(listener, data);
}

enum class Target { A, B, NoServer, NoContext, NoWindow, NoSurface };

static void edge(unsigned device, bool pressed, Target target, const char *expected,
                 bool swallowed = false, wlr_surface *old = &prior) {
    member = device;
    input = {tick++, device == 0 ? 115u : 114u, true,
             pressed ? WL_KEYBOARD_KEY_STATE_PRESSED : WL_KEYBOARD_KEY_STATE_RELEASED};
    servers[0] = target == Target::NoServer ? nullptr : &zero;
    zero.ctx = target == Target::NoContext ? nullptr : &context;
    context.focus.inputFocusWindow = target == Target::NoWindow ? nullptr : &window;
    window.surface.main_surface = target == Target::NoSurface ? nullptr :
                                  target == Target::B ? &second : &first;
    wlserver.kb_focus_surface = old;
    consume = swallowed;
    trace.clear();
    const auto before = edges;
    wlr_keyboard_notify_key(&members[device], &input);
    assert(edges == before + 1 && trace == expected);
    assert(wlserver.kb_focus_surface == old);
    assert(members[device].num_keycodes == unsigned(pressed));
    assert(keyboard()->num_keycodes == unsigned(pressed));
    assert(wlserver.mapPressedHotkeyKeys.empty());
}

static void ordinary() {
    for (unsigned i : {0u, 1u}) {
        edge(i, true, Target::A, "MG0AKNAP");
        edge(i, false, Target::A, "MG0AKNAP");
    }
}

static void clean() {
    assert(!members[0].num_keycodes && !members[1].num_keycodes);
    assert(!keyboard()->num_keycodes && wl_list_empty(&wlserver.keyboard_group->keys));
    assert(wlserver.mapPressedHotkeyKeys.empty());
}

static void modeled_sequence() {
    // Model the observed reader split, not an ioctl. Only the libinput
    // column feeds a member. Never replay a raw release into that path.
    enum Reader { LibinputAndRaw, GrabOnly, RawOnly };
    struct Observation { unsigned device; bool pressed; Reader reader; };
    constexpr Observation steps[] = {
        {0, true, LibinputAndRaw}, {0, false, LibinputAndRaw},
        {1, true, LibinputAndRaw}, {1, false, LibinputAndRaw},
        {0, true, GrabOnly}, // exclusive Up press
        {0, false, RawOnly}, // release after ungrab while held
        {0, true, LibinputAndRaw}, {0, false, LibinputAndRaw},
        {1, true, LibinputAndRaw}, {1, false, LibinputAndRaw},
    };
    for (auto step : steps) {
        if (step.reader == LibinputAndRaw) {
            edge(step.device, step.pressed, Target::A, "MG0AKNAP");
        } else {
            ++tick;
            assert(edges == 4 && notifications == 4);
            clean();
        }
    }
    clean();
    assert(tick == 110 && edges == 8 && notifications == 8);
    puts("modeled #1083: ordinary=4 grab-only=1 raw-only=1 recovery=4");
}

static void exercise() {
    modeled_sequence();
    // Separate counterfactual: a release supplied directly to an idle member.
    edge(0, false, Target::A, "MG0AKNAP");
    clean();
    assert(notifications == 9);
    ordinary();
    clean();
    puts("supplied orphan: group=1 notify-request=1 recovery=4");

    edge(0, true, Target::A, "MG0AKNAP");
    edge(0, false, Target::B, "MG0BKNBP");
    edge(1, true, Target::NoServer, "MG0HKNPC");
    edge(1, false, Target::NoContext, "MG0HKNPC");
    edge(0, true, Target::NoWindow, "MG0HC", true);
    edge(0, false, Target::NoSurface, "MG0HKNPC");
    edge(1, true, Target::NoSurface, "MG0HKNPC");
    // Stand in for the press recorded by the external hotkey processor.
    wlserver.mapPressedHotkeyKeys[{keyboard(), 122}] = XKB_KEY_XF86AudioLowerVolume;
    edge(1, false, Target::A, "MG0AKNAP");
    edge(0, true, Target::B, "MG0BKNB-", false, nullptr);
    edge(0, false, Target::B, "MG0BKNB-", false, nullptr);
    clean();
    assert(edges == 23 && notifications == 22);
    printf("group=%u notify-requests=%u changed=A/B fallback=5 consumed=1 null-restore-requests=2\n",
           edges, notifications);
}

int main_test() {
    auto *ctx = xkb_context_new(xkb_context_flags(
        XKB_CONTEXT_NO_DEFAULT_INCLUDES | XKB_CONTEXT_NO_ENVIRONMENT_NAMES));
    assert(ctx && xkb_context_include_path_append(ctx, "/usr/share/X11/xkb") == 1);
    xkb_rule_names names{"evdev", "pc105", "us", "", ""};
    auto *map = xkb_keymap_new_from_names(ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
    assert(map);
    auto *group = wlserver.keyboard_group = wlr_keyboard_group_create();
    assert(group && wlr_keyboard_set_keymap(keyboard(), map));
    wlr_keyboard_set_repeat_info(keyboard(), 25, 600);
    grouped.notify = group_event;
    wl_signal_add(&keyboard()->events.key, &grouped);
    static const wlr_keyboard_impl impl{"generated", nullptr};
    for (unsigned i : {0u, 1u}) {
        auto *kb = &members[i];
        wlr_keyboard_init(kb, &impl, i ? "gpio-keys" : "pm8941_resin");
        assert(wlr_keyboard_set_keymap(kb, map));
        sources[i].notify = source_event;
        wl_signal_add(&kb->events.key, &sources[i]);
        assert(wlr_keyboard_group_add_keyboard(group, kb));
    }
    clean();
    exercise();
    wl_list_remove(&grouped.link);
    for (unsigned i : {0u, 1u}) {
        wl_list_remove(&sources[i].link);
        wlr_keyboard_group_remove_keyboard(group, &members[i]);
        wlr_keyboard_finish(&members[i]);
    }
    wlr_keyboard_group_destroy(group);
    xkb_keymap_unref(map);
    xkb_context_unref(ctx);
    return 0;
}
} // namespace fixture

int main() { return fixture::main_test(); }
