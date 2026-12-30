/* SPDX-License-Identifier: MIT
 * A generated FIFO watermark and 90 Hz counter, independent of the layer.
 * The downstream zero probe and the blocking call can both consume time.
 */
#include <assert.h>
#include <inttypes.h>
#include "layer.c"

static VkDevice const dev = (VkDevice)&devices[0];
static VkSwapchainKHR const chain = (VkSwapchainKHR)&devices[1];
static uint64_t elapsed, probe_cost, flip_at, granted, tick, delivered;
static unsigned sleeps, probes, blocks;
static bool second, lost;
#define MS UINT64_C(1000000)
#define ORIGIN (10000 * MS)
#define PERIOD UINT64_C(11111111)

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC);
    uint64_t ns = ORIGIN + elapsed;
    ts->tv_sec = ns / 1000000000;
    ts->tv_nsec = ns % 1000000000;
    return 0;
}

int __wrap_nanosleep(const struct timespec *req, struct timespec *rem)
{
    assert(!rem && !req->tv_sec && req->tv_nsec > 0 && req->tv_nsec <= POLL_NS);
    assert(++sleeps < 200);
    elapsed += req->tv_nsec;
    return 0;
}

static VkResult counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *v)
{
    assert(d == dev && s == chain && kind == SURFACE_COUNTER_TIMESTAMP_VALVE);
    v[0] = tick + elapsed / PERIOD;
    v[1] = ORIGIN + (v[0] - tick) * PERIOD;
    return VK_SUCCESS;
}

static VkResult next(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t ns)
{
    assert(d == dev && s == chain && id == 2);
    if (!ns) {
        probes++;
        elapsed += probe_cost;
    } else {
        blocks++;
        granted = ns;
        if (lost)
            return VK_ERROR_DEVICE_LOST;
        assert(elapsed < flip_at);
        elapsed += ns < flip_at - elapsed ? ns : flip_at - elapsed;
    }
    if (elapsed >= flip_at)
        delivered = 2;
    return delivered >= id ? VK_SUCCESS : VK_TIMEOUT;
}

static VkResult next2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    assert(info->sType == VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR && !info->pNext);
    return next(d, s, info->presentId, info->timeout);
}

static VkResult wait_id(uint64_t id, uint64_t timeout)
{
    if (second) {
        VkPresentWait2InfoKHR info = {.sType = VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR,
                                      .presentId = id, .timeout = timeout};
        PFN_vkWaitForPresent2KHR fn =
            (PFN_vkWaitForPresent2KHR)get_device_proc_addr(dev, "vkWaitForPresent2KHR");
        VkResult result = fn(dev, chain, &info);
        assert(info.presentId == id && info.timeout == timeout);
        return result;
    }
    return ((PFN_vkWaitForPresentKHR)get_device_proc_addr(dev, "vkWaitForPresentKHR"))(
        dev, chain, id, timeout);
}

static uint64_t read_count(void)
{
    uint64_t v;
    assert(((PFN_vkGetSwapchainCounterEXT)get_device_proc_addr(dev, "vkGetSwapchainCounterEXT"))(
        dev, chain, VK_SURFACE_COUNTER_VBLANK_BIT_EXT, &v) == VK_SUCCESS);
    return v;
}

static void reset(void)
{
    devices[0] = (struct device){.handle = dev, .next_wait_for_present = next,
        .next_wait_for_present2 = next2, .next_get_counter = counter};
    elapsed = granted = probe_cost = sleeps = blocks = probes = 0;
    lost = false;
    tick = 42;
    delivered = 1;
    flip_at = PERIOD;
    assert(wait_id(1, 0) == VK_SUCCESS && !probes && !sleeps);
    assert(read_count() == tick);
}

static void exercise(bool fixed)
{
    reset();
    /* ID 1 delivered; 2 and 3 queued. The flip for 2 consumes most of
     * 13 ms. The next lead tick is at 17.222222 ms, outside that budget. */
    probe_cost = 100000;
    VkResult r = wait_id(3, 13 * MS);
    printf("wait%u: budget=13000000 grant=%" PRIu64 " elapsed=%" PRIu64 " result=%s\n",
           1 + second, granted, elapsed, r == VK_SUCCESS ? "success" : "timeout");
    assert(blocks == 1 && probes == 1 && delivered == 2);
    assert(granted == 13 * MS - (fixed ? probe_cost : 0));
    assert(fixed ? (r == VK_TIMEOUT && elapsed == 13 * MS) :
                   (r == VK_SUCCESS && elapsed > 17 * MS));
    reset();
    /* The client already saw the lead tick. The real flip does not
     * advance it again. Both budgets expire before the next lead tick. */
    elapsed = 7 * MS;
    assert(read_count() == 43);
    assert(wait_id(3, 5000001) == VK_TIMEOUT);
    printf("wait%u: equal budget=5000001 elapsed=%" PRIu64 "\n", 1 + second, elapsed - 7 * MS);
    assert(elapsed == (fixed ? 12000001 : PERIOD + 5200000));
    reset();
    probe_cost = 50000;
    assert(wait_id(3, 30000) == VK_TIMEOUT);
    assert(probes == 1 && blocks == !fixed && !sleeps);
    reset();
    assert(wait_id(3, 0) == VK_TIMEOUT && probes == 1 && !blocks && !sleeps);
    assert(wait_id(1, 0) == VK_TIMEOUT && probes == 1 && !sleeps);
    assert(wait_id(1, 1) == VK_TIMEOUT && elapsed == (fixed ? 1u : POLL_NS));
    reset();
    lost = true;
    assert(wait_id(3, MS) == VK_ERROR_DEVICE_LOST && !sleeps);
    for (int infinite = 0; infinite < 2; infinite++) {
        reset();
        uint64_t ns = infinite ? UINT64_MAX : 20 * MS;
        assert(wait_id(3, ns) == VK_SUCCESS && blocks == 1 && granted == ns);
        assert(elapsed >= 2 * PERIOD - 5 * MS && elapsed < 2 * PERIOD - 5 * MS + POLL_NS);
        assert(delivered == 2 && read_count() == 44);
        elapsed = 2 * PERIOD;
        delivered = 3;
        assert(read_count() == 44);
        elapsed += PERIOD;
        assert(read_count() == 45);
    }
}

int main(int argc, char **argv)
{
    assert(argc == 2 && (!strcmp(argv[1], "stock") || !strcmp(argv[1], "fixed")));
    program_invocation_short_name = "vrcompositor";
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    for (int i = 0; i < 2; i++) {
        second = i;
        exercise(!strcmp(argv[1], "fixed"));
    }
}
