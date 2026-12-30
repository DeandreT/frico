/* SPDX-License-Identifier: MIT
 * Included after the selected layer translation unit in host fixtures.
 */
static VkDevice const dev = (VkDevice)&devices[0];
static VkSwapchainKHR const chain = (VkSwapchainKHR)&devices[1];
static uint64_t elapsed;
static unsigned sleeps;
static bool second;
#define MS UINT64_C(1000000)
#define ORIGIN (10000 * MS)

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

static VkResult wait_id(uint64_t id, uint64_t timeout)
{
    if (second) {
        VkPresentWait2InfoKHR info = {.sType = VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR,
                                      .presentId = id, .timeout = timeout};
        PFN_vkWaitForPresent2KHR fn =
            (PFN_vkWaitForPresent2KHR)get_device_proc_addr(dev, "vkWaitForPresent2KHR");
        VkResult result = fn(dev, chain, &info);
        assert(info.sType == VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR && !info.pNext);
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
