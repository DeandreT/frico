/* SPDX-License-Identifier: MIT
 * Generated display dispatch. Include the original translation unit so that
 * the only layer state supplied by the fixture is a device and its callbacks.
 */
#include <assert.h>
#include <inttypes.h>
#include <pico4-swapchain-usage.c>

static VkDevice const dev = (VkDevice)&devices[0];
static VkSwapchainKHR const swap = (VkSwapchainKHR)&devices[1];
static uint64_t completed, tick, last_id;
static unsigned waits, queries;
static VkResult wait_error, counter_error;

/* Each sample is taken at the real tick, before the predicted next tick. */
static uint64_t stamp(void)
{
    return UINT64_C(10000000000) + tick * 11111111;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC);
    ts->tv_sec = stamp() / 1000000000;
    ts->tv_nsec = stamp() % 1000000000;
    return 0;
}

int __wrap_nanosleep(const struct timespec *req, struct timespec *rem)
{
    (void)req;
    (void)rem;
    abort(); /* No zero-timeout poll may sleep. */
}

static VkResult downstream(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    assert(d == dev && s == swap && id && id <= 2 && timeout == 0);
    waits++;
    last_id = id;
    if (wait_error != VK_SUCCESS)
        return wait_error;
    return id <= completed ? VK_SUCCESS : VK_TIMEOUT;
}

static VkResult downstream2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    assert(info->sType == VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR && !info->pNext);
    return downstream(d, s, info->presentId, info->timeout);
}

static VkResult sequence(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind,
                         uint64_t *value)
{
    assert(d == dev && s == swap && completed && kind == SURFACE_COUNTER_TIMESTAMP_VALVE);
    queries++;
    if (counter_error != VK_SUCCESS)
        return counter_error;
    value[0] = tick;
    value[1] = stamp();
    return VK_SUCCESS;
}

static VkResult poll_id(bool second, bool layered, uint64_t id)
{
    if (second) {
        PFN_vkWaitForPresent2KHR fn = layered
            ? (PFN_vkWaitForPresent2KHR)get_device_proc_addr(dev, "vkWaitForPresent2KHR")
            : downstream2;
        VkPresentWait2InfoKHR info = {
            .sType = VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, .presentId = id, .timeout = 0};
        assert(fn);
        VkResult result = fn(dev, swap, &info);
        assert(info.presentId == id && info.timeout == 0);
        return result;
    }
    PFN_vkWaitForPresentKHR fn = layered
        ? (PFN_vkWaitForPresentKHR)get_device_proc_addr(dev, "vkWaitForPresentKHR")
        : downstream;
    assert(fn);
    return fn(dev, swap, id, 0);
}

static void check(bool second, uint64_t id)
{
    devices[0] = (struct device){.handle = dev, .next_wait_for_present = downstream,
        .next_wait_for_present2 = downstream2, .next_get_counter = sequence};
    PFN_vkGetSwapchainCounterEXT read_count =
        (PFN_vkGetSwapchainCounterEXT)get_device_proc_addr(dev, "vkGetSwapchainCounterEXT");
    assert(read_count);
    wait_error = counter_error = VK_SUCCESS;
    /* Model accepted, consecutive submissions 1..id. No presentation has
     * completed yet. Only issue the counter query after confirming delivery. */
    completed = 0;
    waits = queries = 0;
    assert(poll_id(second, false, id) == VK_TIMEOUT);
    waits = 0;
    assert(poll_id(second, true, id) == (id == 1 ? VK_SUCCESS : VK_TIMEOUT));
    assert(waits == id - 1 && queries == 0);
    if (id == 2) {
        completed = 1;
        assert(poll_id(second, false, 2) == VK_TIMEOUT);
        waits = 0;
        assert(poll_id(second, true, 2) == VK_SUCCESS);
        assert(waits == 1 && last_id == 1 && queries == 0);
    }
    completed = id;
    tick = 42;
    assert(poll_id(second, false, id) == VK_SUCCESS && last_id == id);
    uint64_t value = 0;
    assert(read_count(dev, swap, VK_SURFACE_COUNTER_VBLANK_BIT_EXT, &value) == VK_SUCCESS);
    assert(value == tick && queries == 1);

    for (unsigned advance = 0; advance <= 1; advance++) {
        tick += advance;
        last_id = waits = queries = 0;
        VkResult result = poll_id(second, true, id);
        assert(result == (advance ? VK_SUCCESS : VK_TIMEOUT));
        assert(waits == id - 1 && last_id == id - 1 && queries == 1);
        printf("wait%u completed=%" PRIu64 " tick=%" PRIu64 " %s downstream=%u target=%"
               PRIu64 " queries=%u\n", second ? 2 : 1, id, tick,
               result == VK_SUCCESS ? "success" : "timeout", waits, last_id, queries);
    }

    if (id == 2) {
        waits = queries = 0;
        wait_error = VK_ERROR_DEVICE_LOST;
        assert(poll_id(second, true, id) == wait_error);
        assert(waits == 1 && last_id == 1 && queries == 0);
    } else {
        /* The internal pacing check and a client counter read handle the
         * same counter error differently. Do not consume failed output. */
        counter_error = VK_ERROR_OUT_OF_DATE_KHR;
        waits = queries = 0;
        assert(poll_id(second, true, id) == VK_SUCCESS);
        assert(waits == 0 && queries == 1);
        assert(read_count(dev, swap, VK_SURFACE_COUNTER_VBLANK_BIT_EXT, &value) == counter_error);
        assert(queries == 2);
    }
}

int main(void)
{
    program_invocation_short_name = "vrcompositor";
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    assert(frames_ahead() == 1 && vsync_lead_ns() == 5000000);
    for (uint64_t id = 1; id <= 2; id++) {
        check(false, id);
        check(true, id);
    }
}
