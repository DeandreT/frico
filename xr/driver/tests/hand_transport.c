// SPDX-License-Identifier: MIT
// Guest SSC and station boundary only. The client supplies a start tick.
#undef NDEBUG
#include "pico4_ssc.h"
#include "pico4_station.h"
#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef FRICO_WAKE_WRITER_CONTROL
#define RUN ""
#else
#define RUN "/run/user/1000/"
#endif
#define HZ 19200000LL
#ifdef FRICO_WAKE
#include "wake_schedule.h"
#endif

#ifdef FRICO_HAND_SEAL
#include "hand_seal.h"
#endif

// The station token has no motor, lock or transport. Retain only a capped count.
static atomic_uint motor_calls;

int pico4_station_motor(struct pico4_station *s, enum pico4_station_hand hand,
                        unsigned level, unsigned duration_ms) {
    unsigned n = atomic_load(&motor_calls);
    while (n < 65535 && !atomic_compare_exchange_strong(&motor_calls, &n, n + 1)) {}
    return -ENODEV;
}

#ifdef FRICO_HAND_CLOSE
void hand_base_close(struct pico4_station *);
void pico4_station_close(struct pico4_station *s) {
    fprintf(stderr, "FIXTURE motor calls %u\n", atomic_load(&motor_calls));
    hand_base_close(s);
}
#endif

#ifndef FRICO_WAKE_WRITER_CONTROL
static int64_t ticks(void) {
    int64_t t;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t));
    return t;
}
#endif

static int64_t epoch(void) {
    static _Thread_local int64_t start;
    if (!start) {
        FILE *f = fopen(RUN "start.tick", "r");
        if (f) {
            assert(fscanf(f, "%ld", &start) == 1);
            fclose(f);
        }
    }
    return start;
}

void pico4_station_get_controller(struct pico4_station *s, enum pico4_station_hand hand,
                                  struct pico4_station_controller *out) {
    static FILE *log;
    int64_t start = epoch(), t = ticks();
    bool on = start && t >= start + 2 * HZ && t < start + 16 * HZ;
    *out = (struct pico4_station_controller){
        .connected = on, .paired = true, .connects = start && t >= start + 2 * HZ};
#ifdef FRICO_WAKE
    int phase = start && t >= start ? (int)((t - start) / (HZ / 2)) : 0;
    out->connected = wake_link(phase);
    out->connects = (phase >= 1) + (phase >= 17) + (phase >= 19) + (phase >= 35);
#endif
#ifdef FRICO_HAND_SEAL
    seal_window(&log, RUN "radio.tmp", RUN "radio.closed", start, t);
#endif
    if (!start || t < start || t >= start + 18 * HZ)
        return;
    if (!log)
        log = fopen(RUN "radio", "wx");
    assert(log);
    fprintf(log, "%ld %d %d\n", t, hand, out->connected);
    fflush(log);
}

// Little-endian ARM64. Record time is 1 ms before its SSC event.
static void record(uint8_t *p, int hand, int sample, int z) {
    p[0] = 21;
    p[1] = 0;
    p[2] = 0x80 | hand;
    int16_t data[] = {1000, 0, 0, z, 0, 0, -1024, 0, sample};
    memcpy(p + 3, data, sizeof(data));
}

int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *out, int count) {
    static int sample;
    static FILE *log;
    assert(count >= 3);
    usleep(3000);
    int64_t start = epoch(), t = ticks();
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    int64_t end = ticks();
    out[0] =
        (struct pico4_ssc_sample){.suid = {1, 0}, .ticks = t, .values = {9.81f, 0, 0}, .count = 3};
    out[1] = (struct pico4_ssc_sample){.suid = {2, 0}, .ticks = t, .count = 3};
#ifdef FRICO_HAND_SEAL
    seal_window(&log, RUN "transport.tmp", RUN "transport.closed", start, t);
#endif
    if (!start || t < start || t >= start + 18 * HZ)
        return 2;
    if (!log)
        log = fopen(RUN "transport", "wx");
    assert(log);
    fprintf(log, "%ld %ld %ld", t, ts.tv_sec * 1000000000L + ts.tv_nsec, end);
    int n = 2;
#ifdef FRICO_WAKE
    while (sample < 4500 && n < count) {
        int64_t event = start + sample * (HZ / 250) + HZ / 1000;
#else
    while (sample < 2500 && n < count) {
        int64_t event = start + 4 * HZ + sample * (HZ / 250) + HZ / 1000;
#endif
        if (event > t)
            break;
        struct pico4_ssc_sample *v = &out[n++];
        *v = (struct pico4_ssc_sample){.suid = {3, 0}, .ticks = event, .count = 3, .raw_len = 200};
        uint8_t *p = v->raw;
#ifdef FRICO_WAKE
        wake_packet(p, sample, event, record);
        if (!p[12]) {
            n--;
            sample++;
            continue;
        }
#else
        p[0] = 0x5a;
        p[1] = 1;
        uint64_t us = event * 10 / 192;
        memcpy(p + 4, &us, sizeof(us));
        if (sample < 2000) {
            record(p + 13, 1, sample, sample / 500 == 1 ? -256 : sample / 500 == 3 ? 256 : 0);
            p[12] += 21;
        }
        record(p + 13 + p[12], 2, sample, sample / 500 == 2 ? 256 : sample / 500 == 3 ? -256 : 0);
        p[12] += 21;
#endif
        fprintf(log, " %ld:", event);
        for (int i = 0; i < 13 + p[12]; i++)
            fprintf(log, "%02x", p[i]);
        sample++;
    }
    fputc('\n', log);
    fflush(log);
    return n;
}
