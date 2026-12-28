// SPDX-License-Identifier: MIT
// Check elapsed time without assuming a shared counter origin.
#include <stdio.h>
#include <time.h>
#include <unistd.h>

struct sample {
    long before, tick, after;
};

static int agrees(long hz, long cpus, struct sample a, struct sample b) {
    if (hz != 19200000 || cpus != 4 || b.tick <= a.tick || b.before <= a.after ||
        a.before > a.after || b.before > b.after ||
        a.after - a.before > 2000000 || b.after - b.before > 2000000)
        return 0;
    // 625/12 ns per tick. Allow 1 ns for monotonic rounding.
    long elapsed = (b.tick - a.tick) * 625;
    return (b.before - a.after - 1) * 12 <= elapsed &&
           elapsed <= (b.after - a.before + 1) * 12;
}

#ifdef CONTROL
int main(void) {
    struct sample a = {0, 1, 100}, b = {10000000, 192001, 10000100};
    return !agrees(19200000, 4, a, b) || agrees(24000000, 4, a, b) ||
           agrees(19200000, 2, a, b) || agrees(19200000, 4, b, a) ||
           agrees(19200000, 4, a, (struct sample){10000000, 192004, 10000100}) ||
           agrees(19200000, 4, a, (struct sample){10000000, 191998, 10000100}) ||
           agrees(19200000, 4, a, (struct sample){10000000, 192001, 12000001});
}
#else
static long now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        _exit(2);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

static struct sample read_clock(void) {
    struct sample s;
    s.before = now();
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(s.tick) :: "memory");
    s.after = now();
    return s;
}

int main(void) {
    long hz, cpus = sysconf(_SC_NPROCESSORS_ONLN);
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    struct sample a = read_clock();
    if (usleep(10000))
        return 2;
    struct sample b = read_clock();
    printf("PROFILE %ld %ld ticks %ld bounds-ns %ld %ld\n", hz, cpus, b.tick - a.tick,
           b.before - a.after, b.after - a.before);
    return !agrees(hz, cpus, a, b);
}
#endif
