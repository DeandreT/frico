// SPDX-License-Identifier: MIT
// Instrument only the guest fixture's sensor functions. No driver or clock changes.
#undef NDEBUG
#include "pico4_cam.h"
#include "pico4_ssc.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>

static int64_t now(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int fixture_read(struct pico4_ssc *, int, struct pico4_ssc_sample *, int);
int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *out, int count) {
    static FILE *log;
    int n = fixture_read(s, timeout, out, count);
    if (n > 0) {
        uint64_t ticks;
        int64_t before = now();
        __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(ticks));
        int64_t after = now();
        if (!log) log = fopen("/run/user/1000/imu.txt", "wx");
        assert(log);
        fprintf(log, "%ld %lu %ld %lu\n", before, ticks, after, out[n-1].ticks);
        fflush(log);
#ifdef MEASUREMENT_INPUT
        static unsigned pairs;
        assert(!(n % 2));
        if (pairs < 200 && pairs + n/2 >= 200) {
            FILE *warm = fopen("/run/user/1000/warmup.txt", "wx");
            assert(warm);
            fprintf(warm, "%lu %ld\n", out[2*(200-pairs)-1].ticks, now());
            fclose(warm);
        }
        pairs += n/2;
#endif
    }
    return n;
}

#ifdef ALIGNED
int fixture_next(struct pico4_cam *, struct pico4_cam_frame *, int);
int pico4_cam_next(struct pico4_cam *cam, struct pico4_cam_frame *out, int timeout) {
    static FILE *log;
    int r = fixture_next(cam, out, timeout);
    if (r == 0) {
        if (!log) log = fopen("/run/user/1000/frames.txt", "wx");
        assert(log && out->width == 640 && out->height == 480 && out->stride == 1280);
        const uint16_t *row = (const uint16_t *)out->data + 640 * 240;
        uint32_t sum = 0;
        for (unsigned i = 0; i < 640; i++) sum += (i + 1) * row[i];
        fprintf(log, "%lu %d %ld %u\n", out->frame_id, out->slot, out->sof_qtimer_ns, sum);
        fflush(log);
    }
    return r;
}
#endif
