// SPDX-License-Identifier: GPL-2.0-only
// Single-threaded kernel interfaces for the pinned callback bodies.
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define EXPORT_SYMBOL(name)
static void ignore_log(const char *fmt, ...) { (void)fmt; }
#define dev_info(dev, ...) ignore_log(__VA_ARGS__)
#define dev_dbg(dev, ...) ignore_log(__VA_ARGS__)
#define dev_warn(...) abort()
#define dev_err(...) abort()
#define DRM_DEV_INFO(...) abort()

static void event(const char *label);
static unsigned now;
static void msleep(unsigned ms) { now += ms; }
#define msecs_to_jiffies(ms) (ms)
#define mutex_lock(m) do { assert(!*(m)); *(m) = true; } while (0)
#define mutex_unlock(m) do { assert(*(m)); *(m) = false; } while (0)

struct work_struct { void (*run)(struct work_struct *); };
struct delayed_work {
    struct work_struct work;
    bool pending;
    unsigned due;
};
#define to_delayed_work(w) container_of(w, struct delayed_work, work)

static void schedule_delayed_work(struct delayed_work *w, unsigned delay)
{
    assert(!w->pending && delay == 300);
    w->pending = true;
    w->due = now + delay;
    event("queue");
}

static bool cancel_delayed_work_sync(struct delayed_work *w)
{
    bool pending = w->pending;
    event(pending ? "cancel-pending" : "cancel-idle");
    w->pending = false;
    return pending;
}

struct backlight_device {
    void *data;
    const struct backlight_ops *ops;
    struct { int power, state; } props;
    bool update_lock;
};
struct backlight_ops { int (*update_status)(struct backlight_device *); };
#define bl_get_data(bl) ((bl)->data)

struct gpio_desc { const char *level[2]; };
static void gpiod_set_value_cansleep(struct gpio_desc *gpio, int value)
{
    event(gpio->level[value]);
}
#define gpiod_direction_output gpiod_set_value_cansleep
struct regulator_bulk_data { int consumer; };
#define regulator_enable(c) ((void)(c), event("supply+"), 0)
#define regulator_disable(c) ((void)(c), event("supply-"))
struct drm_dsc_config { int unused; };
struct mipi_dsi_msg { u8 type, flags; size_t tx_len; const u8 *tx_buf; };
struct host;
struct host_ops { ssize_t (*transfer)(struct host *, struct mipi_dsi_msg *); };
struct host { const struct host_ops *ops; int link; };
struct mipi_dsi_device { struct host *host; };
#define MIPI_DSI_MSG_USE_LPM 2
#define get_unaligned_be16(p) (((p)[0] << 8) | (p)[1])
#define mipi_dsi_dcs_enter_sleep_mode(d) abort()
static int mipi_dsi_dcs_get_power_mode(struct mipi_dsi_device *d, u8 *mode)
{
    event(d->host->link ? "power1" : "power0");
    *mode = 0x1c;
    return 0;
}

static ssize_t mipi_dsi_dcs_read(struct mipi_dsi_device *d, u8 reg, u8 *value, size_t n)
{
    assert(n == 1);
    event(d->host->link ? "read1" : "read0");
    *value = reg == 0x0a ? 0x1c : reg == 0x03 ? 1 : 0;
    return 1;
}

struct drm_panel;
typedef int (*panel_fn)(struct drm_panel *);
struct drm_panel_funcs { panel_fn prepare, enable, disable, unprepare; };
struct drm_panel_follower;
typedef int (*follow_fn)(struct drm_panel_follower *);
struct follower_ops { follow_fn panel_prepared, panel_enabled, panel_disabling, panel_unpreparing; };
struct drm_panel_follower { struct follower_ops *funcs; };
struct drm_panel {
    const struct drm_panel_funcs *funcs;
    struct backlight_device *backlight;
    struct drm_panel_follower *followers;
    struct device *dev;
    bool prepared, enabled, follower_lock, prepare_prev_first;
};
#define list_for_each_entry(it, head, member) for (it = *(head); it; it = NULL)

struct drm_connector { int unused; };
struct drm_crtc { int unused; };
struct drm_crtc_state { bool self_refresh_active; };
struct drm_atomic_commit {
    struct drm_crtc *old, *new;
    struct drm_crtc_state before, after;
};
#define drm_atomic_get_new_crtc_for_encoder(s, e) ((void)(e), (s)->new)
#define drm_atomic_get_old_crtc_for_encoder(s, e) ((void)(e), (s)->old)
#define drm_atomic_get_new_crtc_state(s, c) (&(s)->after)
#define drm_atomic_get_old_crtc_state(s, c) (&(s)->before)

struct drm_bridge;
typedef void (*atomic_fn)(struct drm_bridge *, struct drm_atomic_commit *);
typedef void (*bridge_fn)(struct drm_bridge *);
struct drm_bridge_funcs {
    atomic_fn atomic_pre_enable, atomic_enable, atomic_disable, atomic_post_disable;
    bridge_fn pre_enable, enable, disable, post_disable;
};
struct drm_encoder { struct drm_bridge *bridge_chain; bool bridge_chain_mutex; };
struct drm_bridge {
    const struct drm_bridge_funcs *funcs;
    struct drm_encoder *encoder;
    bool pre_enable_prev_first;
    int chain_node;
    struct drm_bridge *prev, *next;
};
// Two linked entries, with NULL in place of the kernel list sentinel.
#define list_for_each_entry_from(it, head, member) for (; it; it = it->next)
#define list_for_each_entry_from_reverse(it, head, member) for (; it; it = it->prev)
#define list_for_each_entry_reverse(it, head, member) for (it = *(head); it; it = it->prev)
#define list_next_entry(it, member) ((it)->next)
#define list_prev_entry(it, member) ((it)->prev)
#define list_is_last(node, head) (container_of(node, struct drm_bridge, chain_node) == *(head))
#define drm_for_each_bridge_in_chain_from(first, it) \
    for (struct drm_bridge *it = (first); it; it = it->next)

// A full modeset has already selected one encoder. Dispatch each selected
// phase to the real chain; no other CRTC, writeback or self-refresh.
struct drm_device { struct drm_bridge *first; };
#define drm_atomic_helper_commit_encoder_bridge_pre_enable(d, s) drm_atomic_bridge_chain_pre_enable((d)->first, s)
#define drm_atomic_helper_commit_encoder_bridge_enable(d, s) drm_atomic_bridge_chain_enable((d)->first, s)
#define drm_atomic_helper_commit_encoder_bridge_disable(d, s) drm_atomic_bridge_chain_disable((d)->first, s)
#define drm_atomic_helper_commit_encoder_bridge_post_disable(d, s) drm_atomic_bridge_chain_post_disable((d)->first, s)
#define drm_atomic_helper_commit_crtc_enable(d, s) event("crtc+")
#define drm_atomic_helper_commit_crtc_disable(d, s) event("crtc-")
#define drm_atomic_helper_commit_writebacks(d, s) ((void)0)
