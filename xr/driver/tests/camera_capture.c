// SPDX-License-Identifier: MIT
// Only sensor transport and the station's physical camera operations.
#include "pico4_cam.h"
#include "pico4_ssc.h"
#include "pico4_station.h"
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static uint64_t ticks(void) {
    uint64_t t;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(t));
    return t;
}

static atomic_uint_fast64_t epoch;
static uint64_t next_sample, start;
static unsigned views;
static uint32_t scanlines[24][4];
static int fd;
static bool moving;
static atomic_bool done;
bool capture_done(void) { return atomic_load(&done); }

// Keep the same 1024 Hz gravity-only stream in both cases. The driver
// decimates it for Basalt and handles the conversion to headset axes.
int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *out, int count) {
    if (!next_sample) {
        start = next_sample = ticks();
        atomic_store(&epoch, next_sample + 19200000 / 4);
    }
    usleep(3500);
    uint64_t now = start + (ticks() - start) / 4;
    int n = 0;
    while (next_sample <= now && n + 2 <= count) {
        out[n++] = (struct pico4_ssc_sample){.suid = {1, 0}, .ticks = next_sample,
                                           .values = {9.81f, 0, 0}, .count = 3};
        out[n++] = (struct pico4_ssc_sample){.suid = {2, 0}, .ticks = next_sample, .count = 3};
        next_sample += 19200000 / 1024;
    }
    return n;
}

int pico4_cam_open(struct pico4_cam **out, const struct pico4_cam_config *cfg) {
    if (cfg->slots != 15) return -ENODEV;
    fd = open("/views", O_RDONLY);
    if (fd < 0) return -errno;
    moving = access("/moving", F_OK) == 0;
    *out = (struct pico4_cam *)&fd;
    return 0;
}
int pico4_cam_start(struct pico4_cam *cam) { return 0; }
int pico4_cam_release(struct pico4_cam *cam, const struct pico4_cam_frame *frame) { return 0; }
void pico4_cam_close(struct pico4_cam *cam) {
    if (!cam) return;
    if (close(fd)) abort();
    printf("CAPTURE closed sets=%u\n", views / 4);
    for (unsigned i = 0; i < views / 4; ++i)
        printf("SCAN %u %u %u %u %u\n", i, scanlines[i][0], scanlines[i][1],
               scanlines[i][2], scanlines[i][3]);
}

int pico4_cam_next(struct pico4_cam *cam, struct pico4_cam_frame *out, int timeout_ms) {
    static const unsigned factory[] = {0, 2, 1, 3};
    static uint16_t raw[481 * 640];
    static uint8_t image[480 * 640];
    unsigned set = views / 4, slot = views % 4;
    uint64_t first = atomic_load(&epoch);
    if (!first || set >= 24) {
        usleep(20000);
        return -EINTR;
    }
    // Deliver every third scene pulse, at quarter speed under TCG.
    uint64_t sof = first + set * 2304000ULL;
    while (start + (ticks() - start) / 4 < sof) usleep(1000);
    off_t offset = ((moving ? set * 4 : 0) + factory[slot]) * sizeof(image);
    if (pread(fd, image, sizeof(image), offset) != sizeof(image)) abort();
    raw[4] = 16 << 2;
    raw[7] = 200 << 2;
    raw[82] = PICO4_CAM_PHASE_SCENE << 2;
    for (size_t i = 0; i < sizeof(image); ++i) raw[640 + i] = 16 + 2 * image[i];
    // Report the actual outgoing RAW10 center row for independent host checks.
    for (unsigned x = 0; x < 640; ++x)
        scanlines[set][slot] += (x + 1) * raw[640 * (1 + 240) + x];
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t mono = ts.tv_sec * 1000000000LL + ts.tv_nsec - (ticks() - sof) * 10000 / 192;
    *out = (struct pico4_cam_frame){
        .slot = slot, .frame_id = set * 6, .sof_qtimer_ns = sof * 10000 / 192,
        .sof_monotonic_ns = mono, .sof_boottime_ns = mono, .width = 640, .height = 480,
        .lines = 481, .stride = 1280, .meta = raw, .data = raw + 640, .size = sizeof(raw)};
    if (++views == 24 * 4) atomic_store(&done, true);
    return 0;
}

int pico4_station_camera_start(struct pico4_station *s) { return 0; }
int pico4_station_camera_stop(struct pico4_station *s) { return 0; }
int pico4_station_camera_set_exposure(struct pico4_station *s, unsigned lines, unsigned gain) { return 0; }
int pico4_station_camera_set_each(struct pico4_station *s, const struct pico4_station_exposure scene[4]) {
    return 0;
}
int pico4_station_camera_otp(struct pico4_station *s, uint8_t out[4]) { return -ENODATA; }
