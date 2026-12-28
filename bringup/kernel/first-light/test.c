// SPDX-License-Identifier: GPL-2.0-only
#include "host.h"
// Kernel loops compare signed indexes with ARRAY_SIZE.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "pinned.h"
#pragma GCC diagnostic pop

static char trace[1024];

static void event(const char *label)
{
    assert(strlen(trace) + strlen(label) + 2 <= sizeof(trace));
    if (*trace)
        strcat(trace, " ");
    strcat(trace, label);
}

static void expect(const char *phase, const char *events)
{
    printf("  %s: %s\n", phase, *trace ? trace : "(none)");
    if (strcmp(trace, events)) {
        fprintf(stderr, "%s: expected [%s], got [%s]\n", phase, events, trace);
        exit(1);
    }
    trace[0] = 0;
}

// Synthetic one-byte markers in the driver's length-prefixed format.
static const u8 on[] = {0, 0, 0, 0, 0, 0, 1, 'A'};
static const u8 off[] = {0, 0, 0, 0, 0, 0, 1, 'B'};

static ssize_t transfer(struct host *host, struct mipi_dsi_msg *msg)
{
    assert(msg->tx_len == 1);
    if (msg->tx_buf == on + 7) {
        assert(msg->flags == MIPI_DSI_MSG_USE_LPM);
        event(host->link ? "on1" : "on0");
    } else {
        assert(msg->tx_buf == off + 7 && !msg->flags);
        event(host->link ? "off1" : "off0");
    }
    return 1;
}

// Record entry without changing the callback selected by the driver table.
#define TRACE_PANEL(name)                                      \
    static int trace_##name(struct drm_panel *panel)           \
    {                                                         \
        event(#name);                                         \
        return pico4_panel_funcs.name(panel);                  \
    }
TRACE_PANEL(prepare)
TRACE_PANEL(enable)
TRACE_PANEL(disable)
TRACE_PANEL(unprepare)

static const struct drm_panel_funcs traced = {
    .prepare = trace_prepare, .enable = trace_enable,
    .disable = trace_disable, .unprepare = trace_unprepare,
};

static void host_up(struct drm_bridge *b)
{
    assert(!b->prev);
    event("host+");
}

static void host_down(struct drm_bridge *b)
{
    assert(!b->prev);
    event("host-");
}

static void advance(struct delayed_work *w, unsigned ms)
{
    now += ms;
    if (w->pending && now >= w->due) {
        w->pending = false;
        event("worker");
        w->work.run(&w->work);
    }
}

static void blank(struct backlight_device *bl, bool value)
{
    bl->props.power = value ? BACKLIGHT_POWER_OFF : BACKLIGHT_POWER_ON;
    int ret = backlight_update_status(bl);
    assert(ret == 0);
}

#define PREPARE "host+ prepare supply+ vio+ reset- reset+ reset- on0 on1 power0 power1 crtc+ enable "
#define OFF " line- crtc- unprepare off0 off1 reset+ vio- supply- host-"

enum scenario { UNINTERRUPTED, EARLY, COMPLETED };

static void run(enum scenario scenario)
{
    const struct host_ops ops = { .transfer = transfer };
    struct host hosts[] = {{&ops, 0}, {&ops, 1}};
    struct mipi_dsi_device links[] = {{&hosts[0]}, {&hosts[1]}};
    struct gpio_desc line = {{"line-", "line+"}}, vio = {{"vio-", "vio+"}};
    struct gpio_desc reset = {{"reset-", "reset+"}};
    struct backlight_device bl = {.ops = &pico4_bl_ops};
    struct pico4_panel ctx = {
        .panel = {.funcs = &traced, .prepare_prev_first = true},
        .dsi = {&links[0], &links[1]}, .bl = &bl,
        .backlight = &line, .reset = &reset, .vio = &vio,
        .on_cmds = on, .on_len = sizeof(on), .off_cmds = off, .off_len = sizeof(off),
        .first_light.work.run = pico4_first_light,
    };
    bl.data = &ctx;
    const struct drm_bridge_funcs msm = {.pre_enable = host_up, .post_disable = host_down};
    struct drm_encoder encoder = {0};
    struct drm_bridge host = {.funcs = &msm, .encoder = &encoder};
    struct panel_bridge end = {
        .panel = &ctx.panel,
        .bridge = {.funcs = &panel_bridge_bridge_funcs, .encoder = &encoder,
                   .prev = &host, .pre_enable_prev_first = ctx.panel.prepare_prev_first},
    };
    host.next = encoder.bridge_chain = &end.bridge;
    struct drm_device dev = {&host};
    struct drm_crtc crtc = {0};
    struct drm_atomic_commit enable = {.new = &crtc}, disable = {.old = &crtc};
    struct delayed_work *w = &ctx.first_light;

    now = 0;
    drm_atomic_helper_commit_modeset_enables(&dev, &enable);
    expect("first enable", PREPARE "line- queue");
    assert(ctx.panel.prepared && ctx.panel.enabled && ctx.enabled && ctx.lit);
    advance(w, 299);
    assert(w->pending && !*trace);
    if (scenario != EARLY) {
        advance(w, 1);
        expect("deadline", "worker line- on0 on1 line+");
        assert(!w->pending);
        if (scenario == UNINTERRUPTED)
            return;
    }

    disable_outputs(&dev, &disable);
    expect("full disable", scenario == EARLY ? "disable cancel-pending" OFF : "disable cancel-idle" OFF);
    assert(!ctx.panel.enabled && !ctx.panel.prepared && !ctx.enabled);
    assert(ctx.lit && !w->pending);
    advance(w, 301);
    expect("while off", "");

    drm_atomic_helper_commit_modeset_enables(&dev, &enable);
    expect("same-instance enable", PREPARE "line+");
    assert(ctx.panel.enabled && ctx.panel.prepared && ctx.enabled && !w->pending);
    advance(w, 301);
    expect("after another deadline", "");
    if (scenario == EARLY) {
        blank(&bl, true);
        expect("blank", "line-");
        blank(&bl, false);
        expect("unblank", "on0 on1 read0 read0 read0 read0 read0 "
                          "read1 read1 read1 read1 read1 line+");
        assert(!w->pending);
    }
}

int main(void)
{
    puts("Uninterrupted");
    run(UNINTERRUPTED);
    puts("Disable before first light");
    run(EARLY);
    puts("Disable after first light");
    run(COMPLETED);
}
