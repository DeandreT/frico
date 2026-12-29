// SPDX-License-Identifier: MIT
// One typed request. The supervisor retains the anonymous output and deadline.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "gamescope-control-client-protocol.h"

static struct gamescope_control *control;
static uint32_t global_id;
static const char *pending;
static bool complete, invalid;
static bool progress;

// At most six small records on the diagnostic pipe. Never mix these with the
// completion stamp: screenshot_taken may run inside the final roundtrip.
static void mark(char stage)
{
    struct timespec now;
    if (progress && !clock_gettime(CLOCK_MONOTONIC, &now))
        (void)dprintf(STDERR_FILENO, "%c %lld%09ld\n", stage,
                      (long long)now.tv_sec, now.tv_nsec);
}

static void feature(void *data, struct gamescope_control *obj,
                    uint32_t feature, uint32_t version, uint32_t flags) {}

static void display_info(void *data, struct gamescope_control *obj, const char *name,
                         const char *make, const char *model, uint32_t flags,
                         struct wl_array *rates) {}

static void taken(void *data, struct gamescope_control *obj, const char *path)
{
    // Gamescope broadcasts successful completions to all control bindings.
    if (!complete && pending && !strcmp(path, pending)) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) ||
            dprintf(STDOUT_FILENO, "%lld%09ld\n", (long long)now.tv_sec, now.tv_nsec) < 0)
            invalid = true;
        else
            complete = true;
    }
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
    if (argc == 3 && !strcmp(argv[2], "--progress")) {
        // Only the late observer supplies its PID. Close the race where the
        // worker died before we armed the kernel's parent-death signal.
        const char *owner = getenv("SEAT_LATE_OWNER");
        if (owner && (prctl(PR_SET_PDEATHSIG, SIGKILL) ||
                      getppid() != strtol(owner, NULL, 10)))
            return 1;
        int flags = fcntl(STDERR_FILENO, F_GETFL);
        progress = flags >= 0 && fcntl(STDERR_FILENO, F_SETFL, flags | O_NONBLOCK) == 0;
        argc--;
    }
    mark('E');
    const char *socket = getenv("GAMESCOPE_WAYLAND_DISPLAY");
    struct stat st;
    if (argc != 2 || !socket || !*socket || getenv("WAYLAND_SOCKET") ||
        argv[1][0] != '/' || strlen(argv[1]) < 5 ||
        strcmp(argv[1] + strlen(argv[1]) - 4, ".png") ||
        fstat(STDIN_FILENO, &st) || !S_ISREG(st.st_mode) || st.st_nlink || st.st_size ||
        fcntl(STDIN_FILENO, F_GET_SEALS) < 0 ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0600)
        return 1;

    alarm(8);
    mark('V');
    struct wl_display *display = wl_display_connect(socket);
    if (!display)
        return 1;
    struct wl_registry *registry = wl_display_get_registry(display);
    const struct wl_registry_listener globals = {global, removed};
    if (!registry || wl_registry_add_listener(registry, &globals, NULL) ||
        wl_display_roundtrip(display) < 0 || !control || invalid ||
        wl_display_roundtrip(display) < 0 || invalid)
        return 1;
    mark('B');

    // Keep this descriptor dedicated until exit. A detached compositor writer
    // which already opened it can finish without a pipe reader or SIGPIPE.
    char target[64];
    snprintf(target, sizeof target, "/proc/%ld/fd/0", (long)getpid());
    if (symlink(target, argv[1]))
        return 1;
    mark('P');
    pending = argv[1];
    gamescope_control_take_screenshot(control, pending,
                                      GAMESCOPE_CONTROL_SCREENSHOT_TYPE_FULL_COMPOSITION, 0);
    mark('S');
    if (wl_display_roundtrip(display) < 0)
        return 1;
    alarm(38); // Backstop if the supervising reader itself is terminated.
    mark('R');
    while (!complete && !invalid)
        if (wl_display_dispatch(display) < 0)
            return 1;
    wl_display_disconnect(display);
    return invalid ? 1 : 0;
}
