// SPDX-License-Identifier: MIT
// Generated time only. Exercise the guest's actual packet, radio and log writers.
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

static int64_t elapsed;
static const int64_t base = 349012347, origin = 18178259001;
static int64_t ticks(void) { return base + elapsed * 12 / 625; }
static int sample_time(clockid_t id, struct timespec *out) {
    assert(id == CLOCK_MONOTONIC);
    int64_t ns = origin + elapsed;
    *out = (struct timespec){ns / 1000000000, ns % 1000000000};
    elapsed += 250;
    return 0;
}

#define FRICO_WAKE
#define FRICO_WAKE_WRITER_CONTROL
#define clock_gettime sample_time
#define usleep(us) ((void)(us))
#include "hand_transport.c"

int main(int argc, char **argv) {
    assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "gap")));
    FILE *sync_file = fopen("start.tick", "wx");
    assert(sync_file);
    fprintf(sync_file, "%ld\n", base);
    assert(!fclose(sync_file));
    struct pico4_ssc_sample samples[8];
    int previous[] = {-1, -1}, counts[] = {0, 0};
    for (long us = -3100; us <= 18005000; us += 3100) {
        elapsed = us * 1000;
        int n = pico4_ssc_read(NULL, 0, samples, 8);
        assert(n >= 2 && n <= 8);
        for (int i = 2; i < n; i++) {
            const uint8_t *p = samples[i].raw;
            for (int j = 13; j < 13 + p[12]; j += p[j]) {
                assert(p[j] == 9 || p[j] == 21);
                if (p[j] == 9) continue;
                int hand = p[j + 2] - 0x81;
                int counter = p[j + 19] | (p[j + 20] << 8);
                assert(hand == 0 || hand == 1);
                assert(counter > previous[hand]);
                assert(samples[i].ticks == (uint64_t)(base + counter * (HZ / 250) + HZ / 1000));
                previous[hand] = counter;
                counts[hand]++;
            }
        }
        if (us % 9300 || (argc == 2 && us >= 17948000 && us < 18000000)) continue;
        for (int hand = 1; hand <= 2; hand++) {
            struct pico4_station_controller state;
            pico4_station_get_controller(NULL, hand, &state);
            assert(state.paired);
            assert(state.connects == (us >= 500000) + (us >= 8500000) +
                                     (us >= 9500000) + (us >= 17500000));
            elapsed += 5000;
        }
    }
    assert(counts[0] == 3000 && counts[1] == 3000);
    assert(previous[0] == 4249 && previous[1] == 4249);
    return 0;
}
