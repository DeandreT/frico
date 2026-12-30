/* SPDX-License-Identifier: MIT
 * Exercise the pinned device dispatch, including its fall-through path.
 * Accepted FIFO submissions have independent delivery and vblank schedules.
 */
#include <assert.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <pico4-swapchain-usage.c>
#include "wait_fixture.h"

#define BUDGET (15 * MS)
#define FRAMES 180
static struct submission {
    uint64_t id, at;
} fifo[FRAMES + 2];
static unsigned count, calls, queries;
static uint64_t period, requested, budget;
static bool direct, frozen;
static VkResult failure, read_error;

static void queue_id(uint64_t id, uint64_t at)
{
    assert(count < sizeof(fifo) / sizeof(*fifo));
    assert(id && (!count || (id > fifo[count - 1].id && at > fifo[count - 1].at)));
    fifo[count++] = (struct submission){id, at};
}

static VkResult downstream(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t ns)
{
    assert(d == dev && s == chain);
    if (direct) {
        assert(!calls && id == requested && ns == budget);
    } else {
        assert(calls < 2 && id == requested - 1 && ns == (calls ? budget : 0));
    }
    calls++;
    if (failure)
        return failure;
    /* A wait for a gap can be covered by a later issued ID. */
    unsigned i = 0;
    while (i < count && fifo[i].id < id)
        i++;
    assert(i < count && (!direct || fifo[i].id == id));
    uint64_t at = fifo[i].at;
    if (at > elapsed) {
        uint64_t remaining = at - elapsed;
        elapsed += ns < remaining ? ns : remaining;
    }
    return elapsed >= at ? VK_SUCCESS : VK_TIMEOUT;
}

static VkResult downstream2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    assert(second && info->sType == VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR && !info->pNext);
    return downstream(d, s, info->presentId, info->timeout);
}

static VkResult counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *v)
{
    assert(d == dev && s == chain);
    assert(kind == SURFACE_COUNTER_TIMESTAMP_VALVE ||
           (direct && kind == VK_SURFACE_COUNTER_VBLANK_BIT_EXT));
    queries++;
    if (read_error)
        return read_error;
    uint64_t n = frozen ? 1 : elapsed / period;
    v[0] = 41 + n;
    if (kind == SURFACE_COUNTER_TIMESTAMP_VALVE)
        v[1] = ORIGIN + n * period;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction lookup(VkDevice d, const char *name)
{
    assert(d == dev);
    if (!strcmp(name, "vkWaitForPresentKHR"))
        return (PFN_vkVoidFunction)downstream;
    if (!strcmp(name, "vkWaitForPresent2KHR"))
        return (PFN_vkVoidFunction)downstream2;
    if (!strcmp(name, "vkGetSwapchainCounterEXT"))
        return (PFN_vkVoidFunction)counter;
    return NULL;
}

static VkResult create(VkDevice d, const VkSwapchainCreateInfoKHR *info,
                       const VkAllocationCallbacks *alloc, VkSwapchainKHR *out)
{
    assert(d == dev && !alloc && info->presentMode == VK_PRESENT_MODE_FIFO_KHR);
    assert(info->minImageCount == (direct ? 2u : 4u));
    assert(info->imageUsage == VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT);
    *out = chain;
    return VK_SUCCESS;
}

static void reset(void)
{
    devices[0] = (struct device){.handle = dev, .next_get_device_proc_addr = lookup,
        .next_wait_for_present = downstream, .next_wait_for_present2 = downstream2,
        .next_get_counter = counter, .next_create_swapchain = create};
    assert(!setenv("PICO4_FRAMES_AHEAD", direct ? "0" : "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", direct ? "0" : "5000", 1));
    const char *names[] = {"vkWaitForPresentKHR", "vkWaitForPresent2KHR", "vkGetSwapchainCounterEXT"};
    for (unsigned i = 0; i < 3; i++) {
        PFN_vkVoidFunction fn = get_device_proc_addr(dev, names[i]);
        assert(fn && (fn == lookup(dev, names[i])) == direct);
    }
    count = elapsed = 0;
    failure = read_error = VK_SUCCESS;
    frozen = false;
}

static void create_control(bool keep_lead)
{
    reset();
    if (keep_lead)
        assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    /* The wrapper publishes the configured lead independently of dispatch.
     * Only use the fixture's fresh private directory. */
    assert(!mkdir("runtime", 0700));
    assert(!setenv("XDG_RUNTIME_DIR", "runtime", 1));
    VkSwapchainKHR out;
    VkSwapchainCreateInfoKHR info = {.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR,
        .presentMode = VK_PRESENT_MODE_FIFO_KHR, .minImageCount = 2,
        .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_STORAGE_BIT};
    PFN_vkCreateSwapchainKHR fn = (PFN_vkCreateSwapchainKHR)get_device_proc_addr(
        dev, "vkCreateSwapchainKHR");
    assert(fn && fn(dev, &info, NULL, &out) == VK_SUCCESS && out == chain);
    assert(info.minImageCount == 2 && (info.imageUsage & VK_IMAGE_USAGE_STORAGE_BIT));
    FILE *lead = fopen("runtime/pico4-display-lead-us", "r");
    if (!direct || keep_lead) {
        unsigned value;
        assert(lead && fscanf(lead, "%u", &value) == 1 && value == 5000);
        assert(!fclose(lead));
        assert(!unlink("runtime/pico4-display-lead-us"));
    } else {
        assert(!lead && errno == ENOENT);
    }
    assert(!rmdir("runtime") && !unsetenv("XDG_RUNTIME_DIR"));
    if (keep_lead) {
        /* Zero ahead alone bypasses all three entry points. */
        assert(get_device_proc_addr(dev, "vkWaitForPresentKHR") == (PFN_vkVoidFunction)downstream);
        assert(get_device_proc_addr(dev, "vkWaitForPresent2KHR") == (PFN_vkVoidFunction)downstream2);
        assert(get_device_proc_addr(dev, "vkGetSwapchainCounterEXT") == (PFN_vkVoidFunction)counter);
    }
}

static VkResult wait_for(uint64_t id, uint64_t ns)
{
    requested = id;
    budget = ns;
    calls = sleeps = queries = 0;
    uint64_t start = elapsed;
    VkResult r = wait_id(id, ns);
    if (!ns)
        assert(elapsed == start && !sleeps);
    if (direct)
        assert(calls == 1 && !queries && !sleeps && elapsed - start <= ns);
    return r;
}

static void calibrated(void)
{
    reset();
    queue_id(1, 0);
    assert(read_count() == 41);
    elapsed = period;
    assert(read_count() == 42);
}

static void boundaries(void)
{
    reset();
    queue_id(1, period);
    assert(wait_for(1, 0) == (direct ? VK_TIMEOUT : VK_SUCCESS));
    assert(wait_for(1, BUDGET) == VK_SUCCESS && elapsed == (direct ? period : 0));

    calibrated();
    queue_id(2, UINT64_MAX); /* Accepted, never completes in this window. */
    assert(wait_for(2, BUDGET) == (direct ? VK_TIMEOUT : VK_SUCCESS));
    assert(direct ? elapsed == period + BUDGET : elapsed < 2 * period);
    assert(wait_for(2, 0) == (direct ? VK_TIMEOUT : VK_SUCCESS));

    calibrated();
    queue_id(2, 2 * period);
    elapsed = 2 * period;
    assert(read_count() == 43);
    assert(wait_for(2, 0) == (direct ? VK_SUCCESS : VK_TIMEOUT));
    assert(wait_for(2, BUDGET) == VK_SUCCESS);
    assert(direct ? elapsed == 2 * period : elapsed > 2 * period);

    calibrated();
    uint64_t gap = (UINT64_C(1) << 33) + 9;
    queue_id(gap, 3 * period);
    assert(wait_for(gap, 0) == VK_TIMEOUT);
    assert(wait_for(gap, BUDGET) == VK_TIMEOUT && elapsed == period + BUDGET);
    elapsed = 3 * period;
    assert(wait_for(gap, 0) == VK_SUCCESS);

    calibrated();
    queue_id(2, 2 * period);
    frozen = true;
    elapsed = 2 * period;
    assert(read_count() == (direct ? 42 : 43)); /* Prediction can advance once. */
    assert(wait_for(2, BUDGET) == (direct ? VK_SUCCESS : VK_TIMEOUT));
    assert(elapsed == 2 * period + (direct ? 0 : BUDGET));

    for (int i = 0; i < 2; i++) {
        calibrated();
        queue_id(2, 2 * period);
        failure = i ? VK_ERROR_OUT_OF_DATE_KHR : VK_ERROR_DEVICE_LOST;
        assert(wait_for(2, i ? BUDGET : 0) == failure && !queries && elapsed == period);
    }
    calibrated();
    queue_id(2, 2 * period);
    read_error = VK_ERROR_OUT_OF_DATE_KHR;
    assert(wait_for(2, 0) == (direct ? VK_TIMEOUT : VK_SUCCESS));
    uint64_t v;
    PFN_vkGetSwapchainCounterEXT fn = (PFN_vkGetSwapchainCounterEXT)get_device_proc_addr(
        dev, "vkGetSwapchainCounterEXT");
    assert(fn(dev, chain, VK_SURFACE_COUNTER_VBLANK_BIT_EXT, &v) == read_error);
}

static void stream(unsigned hz, unsigned work)
{
    calibrated();
    uint64_t total = 0, latency = 0;
    unsigned early = 0;
    for (unsigned i = 0; i < FRAMES; i++) {
        elapsed += work * MS;
        uint64_t submit = elapsed, ready = submit + 4 * MS;
        uint64_t at = (ready / period + 1) * period;
        if (at <= fifo[count - 1].at)
            at = fifo[count - 1].at + period;
        queue_id(i + 2, at);
        assert(wait_for(i + 2, BUDGET) == VK_SUCCESS);
        total += elapsed - submit;
        latency += at - submit;
        early += elapsed < at;
        if (direct)
            assert(elapsed == at);
        read_count();
    }
    uint64_t span = fifo[count - 1].at - period;
    /* At 90 Hz the 12 ms path misses the first tick in both modes.
     * Only a serialized requested-ID wait repeats that miss each frame. */
    unsigned missed = work == 8 && hz == 90 ? (direct ? FRAMES : 1) : 0;
    assert(span == (FRAMES + missed) * period);
    assert(early == (direct ? 0 : FRAMES));
    printf("wait%u %s %uHz work=%ums wait=%.3fms delivery=%.3fms rate=%.2f/s early=%u\n",
           1 + second, direct ? "requested" : "ahead", hz, work, total / (double)(FRAMES * MS),
           latency / (double)(FRAMES * MS), FRAMES * 1e9 / span, early);
}

int main(void)
{
    program_invocation_short_name = "vrcompositor";
    assert(!unsetenv("XDG_RUNTIME_DIR")); /* Never publish into a real session. */
    for (int mode = 0; mode < 2; mode++) {
        direct = mode;
        create_control(false);
        if (direct)
            create_control(true);
        for (int api = 0; api < 2; api++) {
            second = api;
            for (unsigned hz = 72; hz <= 90; hz += 18) {
                period = (UINT64_C(1000000000) + hz / 2) / hz;
                boundaries();
                stream(hz, 3);
                stream(hz, 8);
            }
        }
    }
}
