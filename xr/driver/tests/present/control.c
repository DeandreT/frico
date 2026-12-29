/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include <sys/wait.h>
#include <time.h>

/* Freeze vblank time so descheduling the test cannot advance the prediction. */
static int synthetic_clock(clockid_t clock, struct timespec *ts)
{
    if (clock != CLOCK_MONOTONIC)
        return clock_gettime(clock, ts);
    *ts = (struct timespec){.tv_sec = 10};
    return 0;
}
#define clock_gettime synthetic_clock
#include "layer.c"

static VkDevice device;
static VkSwapchainKHR chain;
static uint64_t tick;
static unsigned calls;
static VkResult reply;

static VkResult counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *v)
{
    assert(d == device && s == chain && kind == SURFACE_COUNTER_TIMESTAMP_VALVE);
    calls++;
    if (reply == VK_SUCCESS) {
        v[0] = tick;
        v[1] = now_ns();
    }
    errno = EBUSY;
    return reply;
}

static VkResult wait1(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    assert(d == device && s == chain && id == 6);
    assert(timeout == (calls++ == 0 ? 0 : 123));
    return VK_TIMEOUT;
}

static VkResult wait2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    assert(d == device && s == chain && info->presentId == 6);
    assert(info->timeout == 0);
    calls++;
    return VK_ERROR_OUT_OF_DATE_KHR;
}

static void synthetic_start(void)
{
    record = reserve_slot(".");
    assert(record);
    deadline = UINT64_MAX;
}

static uint64_t snapshot(const char *path)
{
    int fd = open(path, O_RDONLY);
    struct stat st;
    uint64_t word;
    assert(fd >= 0 && !fstat(fd, &st) && st.st_size == 8 && (st.st_mode & 0777) == 0600);
    assert(read(fd, &word, sizeof(word)) == sizeof(word));
    close(fd);
    return word;
}

static void attempt(void)
{
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    assert(!setenv("PICO4_VSYNC_LEAD_US", "5000", 1));
    device = (VkDevice)&device;
    chain = (VkSwapchainKHR)&chain;
    devices[0] = (struct device){.handle = device, .next_wait_for_present = wait1,
        .next_wait_for_present2 = wait2, .next_get_counter = counter};
    assert(!get_device_proc_addr(device, "vkWaitForPresentKHR"));
    program_invocation_short_name = "vrcompositor";
    assert(!pthread_once(&once, synthetic_start));
    assert(get_device_proc_addr(device, "vkWaitForPresentKHR") == (PFN_vkVoidFunction)observed_wait);
    assert(get_device_proc_addr(device, "vkWaitForPresent2KHR") == (PFN_vkVoidFunction)observed_wait2);
    assert(get_device_proc_addr(device, "vkGetSwapchainCounterEXT") == (PFN_vkVoidFunction)observed_counter);
    assert(observed_wait(device, chain, 1, 0) == VK_SUCCESS && calls == 0);
    uint64_t value[2] = {0};
    tick = 42;
    assert(observed_counter(device, chain, SURFACE_COUNTER_TIMESTAMP_VALVE, value) == VK_SUCCESS);
    assert(value[0] == tick && calls == 1 && errno == EBUSY);
    for (int i = 0; i < 64; ++i)
        assert(observed_counter(device, chain, SURFACE_COUNTER_TIMESTAMP_VALVE, value) == VK_SUCCESS);
    assert(calls == 65);
    calls = 0;
    assert(observed_wait(device, chain, 7, 123) == VK_TIMEOUT && calls == 2);
    assert(observed_counter(device, chain, SURFACE_COUNTER_TIMESTAMP_VALVE, value) == VK_SUCCESS);
    tick++;
    assert(observed_counter(device, chain, SURFACE_COUNTER_TIMESTAMP_VALVE, value) == VK_SUCCESS);
    assert(value[0] == tick && calls == 4);
    VkPresentWait2InfoKHR info = {.presentId = 7, .timeout = 123};
    assert(observed_wait2(device, chain, &info) == VK_ERROR_OUT_OF_DATE_KHR);
    assert(calls == 5 && info.presentId == 7 && info.timeout == 123);
    reply = VK_ERROR_DEVICE_LOST;
    assert(observed_counter(device, chain, SURFACE_COUNTER_TIMESTAMP_VALVE, value) == reply);
    assert(value[0] == tick && calls == 6);
    _exit(0); /* No flush, destructor or normal layer shutdown. */
}

int main(void)
{
    assert(!reserve_slot("absent"));
    assert(!mkdir("unsafe", 0700) && !chmod("unsafe", 0755) && !reserve_slot("unsafe"));
    assert(!symlink(".", "alias") && !reserve_slot("alias"));
    assert(!get_device_proc_addr((VkDevice)&device, "vkGetSwapchainCounterEXT"));
    assert((streak(8, 0, 50000000, RT) & (RT_CPU50 | RT_CPU90)) == RT_CPU50);
    assert(streak(64, 0, 90000000, RT) & RT_CPU90);
    assert(!(streak(64, 0, 90000000, OTHER) & RT_CPU90));
    assert(streak(1, UINT64_MAX, 0, POLICY_UNKNOWN) & CPU_UNKNOWN);
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid)
        attempt();
    int status;
    assert(waitpid(pid, &status, 0) == pid && status == 0);
    uint64_t first = snapshot("first");
    unsigned before = WAIT_OK | WAIT_TIMEOUT | SAME | READ8 | READ64 | BASE;
    unsigned after = NEXT_SAME | SAME | ADVANCE | WAIT_ERROR | UNAVAILABLE | NEXT_UNKNOWN;
    assert((first & (VERSION | FAILED | before)) == (VERSION | FAILED | before));
    assert((first & (WAIT_ERROR | NEXT_SAME | UNAVAILABLE)) == 0);
    assert(((first >> AFTER) & after) == after && !((first >> AFTER) & READ8));
    assert(((first >> FAILURE_POLICY) & 7) != 0);
    program_invocation_short_name = "vrcompositor";
    assert(!setenv("PICO4_FRAMES_AHEAD", "1", 1));
    device = (VkDevice)&device;
    devices[0] = (struct device){.handle = device, .next_wait_for_present = wait1};
    /* Name alone is insufficient: this is not the packaged executable. */
    assert(get_device_proc_addr(device, "vkWaitForPresentKHR") == (PFN_vkVoidFunction)wait_for_present);
    assert(!record);
    synthetic_start();
    chain = (VkSwapchainKHR)&chain;
    uint64_t value = 1;
    observe(chain, VK_SUCCESS, &value);
    observe(chain, VK_SUCCESS, NULL);
    value++;
    observe(chain, VK_SUCCESS, &value);
    assert(atomic_load(record) & NEXT_ADVANCE);
    deadline = 0;
    observe(chain, VK_TIMEOUT, NULL);
    uint64_t second = snapshot("replacement");
    assert((second & CLOSED) && !(second & FAILED) && !reserve_slot("."));
    assert(first == snapshot("first"));
    puts("Presentation controls passed");
}
