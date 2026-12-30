/* SPDX-License-Identifier: MIT
 * Generated display, compositor selection and policy samples only.
 * Both consecutive IDs have completed before the client reads the counter.
 */
#include <assert.h>
#include "observed.c"

static VkDevice const dev = (VkDevice)&devices[0];
static VkSwapchainKHR const chain = (VkSwapchainKHR)&devices[1];
static unsigned polls, queries;
static uint64_t tick = 42;
static summary slot;

static void synthetic_start(void)
{
    record = &slot;
    atomic_init(record, VERSION);
    deadline = now_ns() + UINT64_C(5000000000);
}

int __real_sched_getscheduler(pid_t pid);
int __wrap_sched_getscheduler(pid_t pid)
{
    assert(pid == 0);
    return SCHED_FIFO; /* Only the observer sees this value. */
}

int __real_clock_gettime(clockid_t id, struct timespec *ts);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    if (id != CLOCK_MONOTONIC)
        return __real_clock_gettime(id, ts);
    ts->tv_sec = 10;
    ts->tv_nsec = tick * 11111111;
    return 0;
}

int __wrap_nanosleep(const struct timespec *req, struct timespec *rem)
{
    (void)req;
    (void)rem;
    abort();
}

static VkResult complete(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    assert(d == dev && s == chain && !timeout && id == (polls ? 1u : 2u));
    polls++;
    return VK_SUCCESS;
}

static VkResult complete2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    return complete(d, s, info->presentId, info->timeout);
}

static VkResult counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *v)
{
    assert(d == dev && s == chain && kind == SURFACE_COUNTER_TIMESTAMP_VALVE);
    queries++;
    v[0] = tick;
    v[1] = UINT64_C(10000000000) + tick * 11111111;
    return VK_SUCCESS;
}

static void read_tick(void)
{
    uint64_t v;
    assert(observed_counter(dev, chain, VK_SURFACE_COUNTER_VBLANK_BIT_EXT, &v) == VK_SUCCESS);
    assert(v == tick);
}

int main(int argc, char **argv)
{
    assert(argc == 2 && __real_sched_getscheduler(0) == SCHED_OTHER);
    bool advancing = !strcmp(argv[1], "advance");
    assert(advancing || !strcmp(argv[1], "equal"));
    program_invocation_short_name = "vrcompositor";
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    devices[0] = (struct device){.handle = dev, .next_wait_for_present = complete,
        .next_wait_for_present2 = complete2, .next_get_counter = counter};
    assert(!pthread_once(&once, synthetic_start));
    assert(get_device_proc_addr(dev, "vkWaitForPresentKHR") == (PFN_vkVoidFunction)observed_wait);
    assert(get_device_proc_addr(dev, "vkWaitForPresent2KHR") == (PFN_vkVoidFunction)observed_wait2);
    assert(get_device_proc_addr(dev, "vkGetSwapchainCounterEXT") == (PFN_vkVoidFunction)observed_counter);
    assert(complete(dev, chain, 2, 0) == VK_SUCCESS);
    read_tick();
    VkPresentWait2InfoKHR info = {.sType = VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR,
                                  .presentId = 2, .timeout = 0};
    if (!advancing) {
        for (unsigned i = 0; i < 16; ++i) {
            VkResult r = i % 2 ? observed_wait(dev, chain, 2, 0) : observed_wait2(dev, chain, &info);
            assert(r == VK_TIMEOUT);
            for (unsigned n = 0; n < 8; n++)
                read_tick();
        }
        assert(polls == 17 && queries == 145);
        uint64_t word = atomic_load(record);
#ifdef FRICO_PRESENT_POLL_V2
        uint64_t expected = ZERO_WAIT | FIRST_TIMEOUT | ENTER_RT | RETURN_RT |
                            SEEN_EQUAL | SEEN_POLL | SAMPLE_RT;
        assert(!(word & (CHANGED | LOST | OVERLAP)));
#else
        uint64_t expected = FAILED | WAIT_TIMEOUT | RT |
            ((uint64_t)(SAME | READ8 | RT | NEXT_SAME) << AFTER);
        assert(!(word & ((uint64_t)ADVANCE << AFTER)));
#endif
        assert((word & expected) == expected);
    }
    tick++;
    assert(observed_wait(dev, chain, 2, 0) == VK_SUCCESS);
    read_tick();
    uint64_t final = atomic_load(record);
#ifdef FRICO_PRESENT_POLL_V2
    /* Success ends the v2 group. The first read after it is a baseline. */
    assert(!(final & CHANGED) && !!(final & FIRST_TIMEOUT) == !advancing);
    tick++;
    read_tick();
    assert(atomic_load(record) & CHANGED);
#else
    assert(!!(final & FAILED) == !advancing);
    assert((final >> (advancing ? 0 : AFTER)) & NEXT_ADVANCE);
#endif
    printf("v%u %s: %u layered zero polls, wait succeeds at 43; generated RT label\n",
           (unsigned)(VERSION >> 56) - 160, argv[1], polls - 1);
}
