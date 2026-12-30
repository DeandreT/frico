/* SPDX-License-Identifier: MIT
 * Generated Vulkan dispatch only. Real monotonic time, thread CPU and switches.
 */
#include <assert.h>
#include <sys/wait.h>
#include "layer.c"

static VkDevice device;
static VkSwapchainKHR chain;
static uint64_t tick = 42;
static bool fail_read, abandon, block_wait;
static unsigned downstream;
static summary local;

static void pause_thread(void)
{
    assert(!nanosleep(&(struct timespec){.tv_nsec = 500000}, NULL));
}

static VkResult counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *v)
{
    assert(d == device && s && kind == SURFACE_COUNTER_TIMESTAMP_VALVE);
    if (fail_read)
        return VK_ERROR_OUT_OF_DATE_KHR;
    v[0] = tick;
    /* Keep prediction before the next generated tick even under preemption. */
    v[1] = now_ns() + UINT64_C(10000000000);
    errno = EBUSY;
    return VK_SUCCESS;
}

static VkResult wait1(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    assert(d == device && s == chain && id == 1);
    downstream++;
    if (abandon)
        _exit(0);
    if (timeout) {
        assert(timeout == 12345678 && block_wait);
        pause_thread();
        return VK_SUCCESS;
    }
    errno = EAGAIN;
    return VK_TIMEOUT;
}

static VkResult wait2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    return wait1(d, s, info->presentId, info->timeout);
}

static void synthetic_start(void)
{
    record = &local;
    atomic_store(record, VERSION);
    deadline = now_ns() + UINT64_C(5000000000);
}

static void read_tick(VkSwapchainKHR s)
{
    uint64_t v[2] = {0};
    VkResult r = observed_counter(device, s, SURFACE_COUNTER_TIMESTAMP_VALVE, v);
    if (fail_read)
        assert(r == VK_ERROR_OUT_OF_DATE_KHR && !v[0]);
    else
        assert(r == VK_SUCCESS && v[0] == tick && errno == EBUSY);
}

static void poll_once(unsigned i)
{
    VkPresentWait2InfoKHR info = {.presentId = 2};
    VkResult r = i % 2 ? observed_wait(device, chain, 2, 0) :
                         observed_wait2(device, chain, &info);
    assert(r == VK_TIMEOUT && info.presentId == 2 && !info.timeout && errno == EAGAIN);
}

static void bench(void)
{
    const unsigned count = 1000000;
    uint64_t start = cpu_ns();
    for (unsigned i = 0; i < count; i++)
        read_tick(chain);
    uint64_t mid = cpu_ns();
    for (unsigned i = 0; i < 256; i++)
        poll_once(i);
    uint64_t end = cpu_ns();
    assert(!(atomic_load(record) & CLOSED) && downstream == 256);
    printf("v%u caller CPU: %.1f ns/equal read, %.1f us/256 zero polls\n",
           (unsigned)(VERSION >> 56) - 160, (mid - start) / (double)count, (end - mid) / 1000.);
}

#ifdef FRICO_PRESENT_POLL_V2
#define HAS(mask) ((atomic_load(record) & (mask)) == (mask))
#define EQUAL90 (UINT64_C(4) << 24)
#define POLL10 (UINT64_C(1) << 30)
#define RT_WINDOWS (UINT64_C(0x38e38) << 24)

static long switches(void)
{
    struct rusage u;
    assert(!getrusage(RUSAGE_THREAD, &u));
    return u.ru_nvcsw;
}

static void sustained(bool block, bool mapped)
{
    long before = switches(), last = before;
    uint64_t start = cpu_ns(), elapsed;
    uint64_t clean = start, longest = 0;
    do {
        for (unsigned i = 0; i < 4096; ++i)
            read_tick(chain);
        if (block)
            pause_thread();
        uint64_t now = cpu_ns();
        long current = switches();
        if (current != last)
            clean = now;
        if (now - clean > longest)
            longest = now - clean;
        last = current;
        elapsed = now - start;
        assert(!HAS(CLOSED));
    } while (elapsed < 105000000);
    printf("%s: %.2f ms CPU, %u reads, voluntary=%ld, clean batches=%.2f ms max, "
           "switch=%d, equal10/50/90=%d/%d/%d\n",
           block ? "sleep" : mapped ? "mapped" : "tight", elapsed / 1e6, reads,
           last - before, longest / 1e6, HAS(SWITCHED), HAS(EQUAL90 >> 2),
           HAS(EQUAL90 >> 1), HAS(EQUAL90));
    assert(HAS(SEEN_EQUAL | SAMPLE_OTHER) && !(atomic_load(record) & RT_WINDOWS));
    if (block)
        assert(last > before && HAS(SWITCHED) && !(atomic_load(record) & WINDOWS));
    else {
        if (longest >= 95000000 || last == before)
            assert(HAS(EQUAL90));
        if (!mapped)
            assert(HAS(EQUAL90));
        else
            assert(HAS(EQUAL90 >> 2));
    }
}

static void tight(void) { sustained(false, false); }
static void sleeping(void) { sustained(true, false); }

static void poll_group(bool block)
{
    uint64_t begin = cpu_ns();
    for (unsigned i = 0; i < 256; ++i) {
        poll_once(i);
        /* Deliberate caller work BETWEEN polls, not time inside Vulkan. */
        uint64_t start = cpu_ns();
        while (cpu_ns() - start < 60000) {}
        if (block && i % 32 == 0)
            pause_thread();
    }
    printf("zero polls%s: %.2f ms CPU, switch=%d, poll10=%d\n",
           block ? " with sleep" : "", (cpu_ns() - begin) / 1e6, HAS(SWITCHED), HAS(POLL10));
    assert(HAS(ENTER_WAIT | RETURN_WAIT | ZERO_WAIT | FIRST_TIMEOUT | SEEN_POLL));
    assert(block ? HAS(SWITCHED) && !(atomic_load(record) & WINDOWS) : HAS(POLL10));
    assert(!HAS(CLOSED) && !(atomic_load(record) & RT_WINDOWS));
    poll_once(256);
    assert(HAS(CLOSED | WAIT_CAP) && downstream == 257 && waits == 257);
}

static void zero_polls(void) { poll_group(false); }
static void interrupted_polls(void) { poll_group(true); }

static void blocked_wait(void)
{
    block_wait = true;
    assert(observed_wait(device, chain, 2, 12345678) == VK_SUCCESS);
    assert(downstream == 2 && HAS(ENTER_WAIT | RETURN_WAIT | FIRST_SWITCH));
    assert(!(atomic_load(record) & (ZERO_WAIT | FIRST_TIMEOUT | FIRST_ERROR | WINDOWS)));
}

static void boundaries(void)
{
    VkSwapchainKHR other = (VkSwapchainKHR)&other;
    for (unsigned i = 0; i < 200000; ++i) {
        ++tick;
        read_tick(chain);
    }
    assert(HAS(CHANGED) && !window.length);
    read_tick(chain);
    assert(window.length == 1);
    read_tick(other);
    assert(!window.length);
    read_tick(other);
    fail_read = true;
    read_tick(other);
    assert(!window.length && !window.baseline && HAS(BROKEN));
    assert(!(atomic_load(record) & WINDOWS));
    fail_read = false;
    while (reads < 4194303) {
        ++tick;
        read_tick(chain);
        assert(!HAS(CLOSED));
    }
    read_tick(chain);
    assert(!HAS(CLOSED) && !(atomic_load(record) & WINDOWS));
    read_tick(chain);
    assert(HAS(CLOSED | READ_CAP));
}

static void mixed(void)
{
    read_tick(chain);
    read_tick(chain);
    poll_once(0);
    assert(window.kinds == 2 && window.length == 1);
    read_tick(chain);
    assert(window.kinds == 3 && window.length == 2);
    tick++;
    read_tick(chain);
    assert(!window.length);
    poll_once(1);
    assert(window.kinds == 2 && window.length == 1);
    assert(observed_wait(device, chain, 2, 0) == VK_TIMEOUT);
    assert(observed_wait(device, chain, 1, 0) == VK_TIMEOUT);
    assert(window.length == 3);
    ++tick;
    assert(observed_wait(device, chain, 1, 0) == VK_SUCCESS);
    assert(!window.length && !window.baseline && !(atomic_load(record) & WINDOWS));
}

static void unavailable(void)
{
    deadline = 0;
    poll_once(0);
    assert(downstream == 1 && HAS(LOST | CLOSED) && !HAS(ENTER_WAIT));
}

static void expired(void)
{
    assert(begin_call(false, true));
    deadline = now_ns();
    finish_call(device, chain, VK_TIMEOUT, false, true, NULL);
    assert(HAS(ENTER_WAIT | CLOSED | TIME_CAP) && !HAS(RETURN_WAIT));
    poll_once(0);
    assert(downstream == 1 && waits == 1);
}

static void *other_caller(void *unused)
{
    (void)unused;
    read_tick(chain);
    return NULL;
}

static void foreign_call(void)
{
    pthread_t t;
    assert(!pthread_create(&t, NULL, other_caller, NULL));
    assert(!pthread_join(t, NULL));
}

static void late_caller(void)
{
    read_tick(chain);
    read_tick(chain);
    /* Generate a deterministic ordinary-policy checkpoint before expiry. */
    struct sample end = window.origin;
    end.cpu += 90000000;
    window.length = 8;
    publish(checkpoint(end));
    uint64_t prefix = atomic_load(record);
    assert(HAS(EQUAL90 | SEEN_EQUAL) && !(prefix & (CLOSED | OVERLAP)));
    deadline = now_ns();
    foreign_call();
    assert(atomic_load(record) == (prefix | CLOSED | TIME_CAP));
}

static void recursion(void)
{
    assert(begin_call(false, true));
    publish(POLL10);
    errno = ERANGE;
    assert(!begin_call(true, false) && errno == ERANGE);
    finish_call(device, chain, VK_TIMEOUT, false, true, NULL);
    assert(HAS(OVERLAP | CLOSED) && !(atomic_load(record) & WINDOWS));
}

static void missing_clock(void)
{
    read_tick(chain);
    publish(EQUAL90);
    deadline = 0;
    foreign_call();
    assert(HAS(LOST | CLOSED) && !(atomic_load(record) & (WINDOWS | OVERLAP | TIME_CAP)));
}

static void overlap(void)
{
    assert(begin_call(false, true));
    publish(POLL10);
    foreign_call();
    finish_call(device, chain, VK_TIMEOUT, false, true, NULL);
    assert(HAS(OVERLAP | CLOSED) && !(atomic_load(record) & WINDOWS));
}

static void generated(void)
{
    window.kinds = 3;
    window.length = 1;
    assert(checkpoint((struct sample){0, 4, RT}) == SAMPLE_RT);
    window.length = 8;
    assert(checkpoint((struct sample){90000000, 4, RT}) == (SAMPLE_RT | (UINT64_C(7) << 39)));
    assert(checkpoint((struct sample){90000000, 5, RT}) == (SAMPLE_RT | SWITCHED));
    assert(!window.length);
    window.length = 8;
    assert(checkpoint((struct sample){90000000, 4, OTHER}) == (SAMPLE_OTHER | POLICY_CHANGE));
    assert(!window.length);
    window.length = 8;
    assert(checkpoint((struct sample){UINT64_MAX, 4, RT}) == LOST);
    assert(checkpoint((struct sample){90000000, -1, RT}) == LOST);
    publish(EQUAL90);
    publish(checkpoint((struct sample){90000000, 4, POLICY_UNKNOWN}));
    assert(HAS(CLOSED | LOST) && !(atomic_load(record) & WINDOWS));
}

static int witness[2];

static void abrupt(void)
{
    record = reserve_slot(".");
    assert(record);
    sustained(false, true);
    uint64_t prefix = atomic_load(record);
    assert(write(witness[1], &prefix, sizeof(prefix)) == sizeof(prefix));
    abandon = true;
    poll_once(0);
    abort(); /* unreachable */
}

static void controls(void)
{
    assert(!pipe(witness));
    void (*cases[])(void) = {tight, sleeping, zero_polls, interrupted_polls, blocked_wait, boundaries,
                             mixed, expired, unavailable, late_caller, recursion, missing_clock,
                             overlap, generated, abrupt};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            cases[i]();
            _exit(0);
        }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    close(witness[1]);
    int fd = open("first", O_RDONLY | O_NOFOLLOW);
    uint64_t word, prefix;
    assert(read(witness[0], &prefix, sizeof(prefix)) == sizeof(prefix));
    close(witness[0]);
    assert(fd >= 0 && read(fd, &word, sizeof(word)) == sizeof(word));
    close(fd);
    assert((word >> 56) == 0xa2 && word == (prefix | ENTER_WAIT | ZERO_WAIT));
    assert(!(word & (CLOSED | RETURN_WAIT | RT_WINDOWS)));
    puts("v2 controls passed; RT classification used generated samples only");
}
#endif

static void setup(void)
{
    assert(sched_getscheduler(0) == SCHED_OTHER);
    setbuf(stdout, NULL);
    device = (VkDevice)&device;
    chain = (VkSwapchainKHR)&chain;
    devices[0] = (struct device){.handle = device, .next_wait_for_present = wait1,
        .next_wait_for_present2 = wait2, .next_get_counter = counter};
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    program_invocation_short_name = "vrcompositor";
    assert(!pthread_once(&once, synthetic_start));
    assert(get_device_proc_addr(device, "vkWaitForPresentKHR") == (PFN_vkVoidFunction)observed_wait);
    assert(get_device_proc_addr(device, "vkWaitForPresent2KHR") == (PFN_vkVoidFunction)observed_wait2);
    assert(get_device_proc_addr(device, "vkGetSwapchainCounterEXT") == (PFN_vkVoidFunction)observed_counter);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    setup();
    if (!strcmp(argv[1], "bench"))
        bench();
#ifdef FRICO_PRESENT_POLL_V2
    else
        controls();
#endif
    return 0;
}
