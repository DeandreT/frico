/* SPDX-License-Identifier: MIT
 * Generated dispatch. Reuse the v2 callbacks, clock and thread controls.
 */
#ifdef TEST_CROSSING
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

/* Interpose only in this fixture. Stop the foreign caller just after
 * its first prefix load, before the value reaches the admission test. */
static pthread_barrier_t crossing;
static _Thread_local _Atomic uint64_t *pause_on;

static void rendezvous(void)
{
    int r = pthread_barrier_wait(&crossing);
    assert(!r || r == PTHREAD_BARRIER_SERIAL_THREAD);
}

static uint64_t fixture_load(_Atomic uint64_t *slot)
{
    uint64_t value = atomic_load(slot);
    if (slot == pause_on) {
        pause_on = NULL;
        rendezvous();
        rendezvous();
    }
    return value;
}

#undef atomic_load
#define atomic_load(slot) fixture_load(slot)
#endif
#define main original_controls
#include "poll_control.c"
#undef main

static summary tail;
#define TAIL(mask) ((atomic_load(&tail) & (mask)) == (mask))
#define POLL90 (UINT64_C(7) << 30)

static void prefix(void)
{
    for (unsigned i = 0; i < 256; i++)
        poll_once(i);
    assert(!HAS(CLOSED) && waits == 256 && downstream == 256);
    assert(atomic_load(&tail) == VERSION);
}

static uint64_t handoff(void)
{
    prefix();
    poll_once(256);
    assert(HAS(CLOSED | WAIT_CAP) && downstream == 257);
    assert(TAIL(ENTER_WAIT | RETURN_WAIT | ZERO_WAIT | FIRST_TIMEOUT | SEEN_POLL));
    assert(waits == 1 && window.length == 1 && !reads);
    return atomic_load(record);
}

static void sustained_tail(void)
{
    uint64_t frozen = handoff();
    uint64_t start = cpu_ns();
    do {
        for (unsigned i = 0; i < 512; i++)
            poll_once(i);
        assert(!TAIL(CLOSED));
    } while (cpu_ns() - start < 105000000);
    assert(TAIL(POLL90 | SAMPLE_OTHER) && !(atomic_load(&tail) & RT_WINDOWS));
    assert(atomic_load(record) == frozen && downstream == waits + 256);
}

static void switched(void)
{
    handoff();
    pause_thread();
    for (unsigned i = 1; i < 8; i++)
        poll_once(i);
    assert(TAIL(SWITCHED) && !window.length && !(atomic_load(&tail) & WINDOWS));
}

static void changed(void)
{
    read_tick(chain);
    handoff();
    tick++;
    read_tick(chain);
    assert(!TAIL(CHANGED)); /* Prefix reads are not a baseline. */
    tick++;
    assert(observed_wait(device, chain, 1, 0) == VK_SUCCESS);
    read_tick(chain);
    assert(TAIL(CHANGED) && !window.length);
    read_tick(chain);
    assert(TAIL(SEEN_EQUAL) && window.length == 1);
}

static void discontinuities(void)
{
    handoff();
    read_tick(chain);
    fail_read = true;
    read_tick(chain);
    fail_read = false;
    tick++;
    read_tick(chain);
    assert(TAIL(BROKEN) && !TAIL(CHANGED));
    tick++;
    read_tick((VkSwapchainKHR)&tick);
    assert(!TAIL(CHANGED));
    block_wait = true;
    assert(observed_wait(device, chain, 2, 12345678) == VK_TIMEOUT);
    tick++;
    read_tick(chain);
    assert(!TAIL(CHANGED) && !window.length);
}

#ifdef TEST_CROSSING
static void *crossing_caller(void *unused)
{
    pause_on = record;
    return other_caller(unused);
}

static void across_handoff(void)
{
    prefix();
    pthread_t t;
    assert(!pthread_barrier_init(&crossing, NULL, 2));
    assert(!pthread_create(&t, NULL, crossing_caller, NULL));
    rendezvous();
    poll_once(256);
    uint64_t frozen = atomic_load(record);
    assert(HAS(CLOSED | WAIT_CAP) && TAIL(RETURN_WAIT | SEEN_POLL));
    publish(POLL90);
    assert(TAIL(POLL90));
    rendezvous();
    assert(!pthread_join(t, NULL));
    assert(!pthread_barrier_destroy(&crossing));
    assert(TAIL(OVERLAP | CLOSED) && !(atomic_load(&tail) & WINDOWS));
    assert(atomic_load(record) == frozen);
}
#endif

static void rejected(void)
{
    uint64_t frozen = handoff();
    publish(POLL90);
    foreign_call();
    assert(TAIL(OVERLAP | CLOSED) && !(atomic_load(&tail) & WINDOWS));
    assert(atomic_load(record) == frozen);
}

static void expired_tail(void)
{
    handoff();
    publish(POLL90);
    deadline = now_ns();
    foreign_call();
    assert(TAIL(CLOSED | TIME_CAP | POLL90) && !TAIL(OVERLAP));
}

static void limits(void)
{
    handoff();
    waits = TAIL_LIMIT - 1;
    poll_once(0);
    assert(!TAIL(CLOSED));
    poll_once(1);
    assert(TAIL(CLOSED | WAIT_CAP) && downstream == 259);
    poll_once(2);
    assert(downstream == 260 && waits == TAIL_LIMIT + 1);
}

static void missing(void)
{
    tail_record = NULL;
    prefix();
    poll_once(256);
    poll_once(257);
    assert(HAS(CLOSED | WAIT_CAP) && downstream == 258 && waits == 257);
    assert(atomic_load(&tail) == VERSION);
}

static void before(void)
{
    prefix();
    foreign_call();
    poll_once(256);
    assert(HAS(CLOSED | OVERLAP) && atomic_load(&tail) == VERSION);
}

static void paths(void)
{
    const char *name = NULL;
    assert(!mkdir("prefix", 0700) && !mkdir("tail", 0700));
    assert(reserve_named("prefix", &name) && !strcmp(name, "first"));
    assert(reserve_named("tail", &name));
    assert(!reserve_named("tail", &name)); /* No fallback on collision. */
    name = NULL;
    assert(reserve_named("prefix", &name) && !strcmp(name, "replacement"));
    assert(reserve_named("tail", &name));
}

int main(void)
{
    assert(sched_getscheduler(0) == SCHED_OTHER);
    void (*cases[])(void) = {paths, missing, before, sustained_tail, switched, changed,
                             discontinuities, rejected, expired_tail, limits};
#ifdef TEST_CROSSING
    setup();
    tail_record = &tail;
    atomic_init(&tail, VERSION);
    across_handoff();
    puts("crossing control passed");
    return 0;
#endif
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            setup();
            tail_record = &tail;
            atomic_init(&tail, VERSION);
            cases[i]();
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    puts("post-cap controls passed");
}
