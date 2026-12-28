// SPDX-License-Identifier: MIT
// One typed request. The supervising reader owns the FIFO and delivery deadline.
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "gamescope-control-client-protocol.h"

static struct gamescope_control *control;
static uint32_t global_id;
static const char *pending;
static bool complete, invalid;

static void feature(void *data, struct gamescope_control *obj,
                    uint32_t feature, uint32_t version, uint32_t flags) {}

static void display_info(void *data, struct gamescope_control *obj, const char *name,
                         const char *make, const char *model, uint32_t flags,
                         struct wl_array *rates) {}

static void taken(void *data, struct gamescope_control *obj, const char *path)
{
    // Gamescope broadcasts successful completions to all control bindings.
    if (pending && !strcmp(path, pending))
        complete = true;
}

static const struct gamescope_control_listener events = {
    .feature_support = feature,
    .active_display_info = display_info,
    .screenshot_taken = taken,
};

static void global(void *data, struct wl_registry *registry, uint32_t id,
                   const char *name, uint32_t version)
{
    if (strcmp(name, gamescope_control_interface.name))
        return;
    if (control || version < GAMESCOPE_CONTROL_TAKE_SCREENSHOT_SINCE_VERSION) {
        invalid = true;
        return;
    }
    global_id = id;
    control = wl_registry_bind(registry, id, &gamescope_control_interface,
                               GAMESCOPE_CONTROL_TAKE_SCREENSHOT_SINCE_VERSION);
    if (!control || gamescope_control_add_listener(control, &events, NULL))
        invalid = true;
}

static void removed(void *data, struct wl_registry *registry, uint32_t id)
{
    if (control && id == global_id)
        invalid = true;
}

int main(int argc, char **argv)
{
    const char *socket = getenv("GAMESCOPE_WAYLAND_DISPLAY");
    struct stat st;
    if (argc != 2 || !socket || !*socket || getenv("WAYLAND_SOCKET") ||
        argv[1][0] != '/' || strlen(argv[1]) < 5 ||
        strcmp(argv[1] + strlen(argv[1]) - 4, ".png") ||
        lstat(argv[1], &st) || !S_ISFIFO(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0600)
        return 1;

    alarm(8);
    struct wl_display *display = wl_display_connect(socket);
    if (!display)
        return 1;
    struct wl_registry *registry = wl_display_get_registry(display);
    const struct wl_registry_listener globals = {global, removed};
    if (!registry || wl_registry_add_listener(registry, &globals, NULL) ||
        wl_display_roundtrip(display) < 0 || !control || invalid ||
        wl_display_roundtrip(display) < 0 || invalid)
        return 1;

    pending = argv[1];
    gamescope_control_take_screenshot(control, pending,
                                      GAMESCOPE_CONTROL_SCREENSHOT_TYPE_FULL_COMPOSITION, 0);
    if (wl_display_roundtrip(display) < 0)
        return 1;
    alarm(38); // Backstop if the supervising reader itself is terminated.
    while (!complete && !invalid)
        if (wl_display_dispatch(display) < 0)
            return 1;
    wl_display_disconnect(display);
    return invalid ? 1 : 0;
}
