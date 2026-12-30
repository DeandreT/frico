/* SPDX-License-Identifier: MIT
 * Diagnostic build only, inside the pinned layer's compositor dispatch.
 * One crash-visible little-endian word. No Vulkan or process identity on disk.
 */
#include <fcntl.h>
#include <sched.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>

typedef _Atomic uint64_t summary;
_Static_assert(sizeof(summary) == 8 && ATOMIC_LONG_LOCK_FREE == 2, "64-bit atomics required");
#ifdef FRICO_PRESENT_POLL_V2
#define VERSION (UINT64_C(0xa2) << 56)
#define PRESENT_DIR "/run/frico-present-v2"
#else
#define VERSION (UINT64_C(0xa1) << 56)
#define PRESENT_DIR "/run/frico-present-v1"
#endif
#define CLOSED (UINT64_C(1) << 55)
#define FAILED (UINT64_C(1) << 54)
#define OVERLAP (UINT64_C(1) << 53)
#define FAILURE_POLICY 48
#define AFTER 24

/* Repeat and CPU thresholds accumulate within each half. RT_CPU requires
 * both properties on the same sample of a single unchanged run. */
enum {
    WAIT_OK = 1, WAIT_TIMEOUT = 2, WAIT_ERROR = 4,
    BASE = 8, ADVANCE = 16, SAME = 32, UNAVAILABLE = 64, BACKWARD = 128,
    READ8 = 256, READ64 = 512, CPU1 = 1024, CPU10 = 2048, CPU50 = 4096,
    CPU90 = 8192, RT = 16384, OTHER = 32768, POLICY_UNKNOWN = 65536,
    CPU_UNKNOWN = 131072, RT_CPU50 = 262144, RT_CPU90 = 524288,
    NEXT_ADVANCE = 1048576, NEXT_SAME = 2097152, NEXT_UNKNOWN = 4194304
};

static summary *record;
#ifdef FRICO_PRESENT_POLL_TAIL
#ifndef FRICO_PRESENT_POLL_V2
#error "The optional poll tail requires FRICO_PRESENT_POLL_V2"
#endif
static summary *tail_record;
#endif
static pthread_once_t once = PTHREAD_ONCE_INIT;
static uint64_t deadline;
#ifdef FRICO_PRESENT_POLL_V2
/* Only the owner increments these. */
static unsigned waits, reads;
#else
static _Atomic unsigned waits, reads;
#endif

static summary *reserve_named(const char *path, const char **name)
{
    int dir = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
    if (dir < 0)
        return NULL;
    struct stat st;
    summary *slot = MAP_FAILED;
    if (!fstat(dir, &st) && st.st_uid == geteuid() && (st.st_mode & 0777) == 0700) {
        int flags = O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW;
        bool choose = !*name;
        if (choose)
            *name = "first";
        int fd = openat(dir, *name, flags, 0600);
        if (choose && fd < 0 && errno == EEXIST) {
            *name = "replacement";
            fd = openat(dir, *name, flags, 0600);
        }
        if (fd >= 0) {
            if (!posix_fallocate(fd, 0, sizeof(summary)))
                slot = mmap(NULL, sizeof(summary), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            close(fd);
        }
    }
    close(dir);
    if (slot == MAP_FAILED)
        return NULL;
    atomic_init(slot, VERSION);
    return slot;
}

static summary *reserve_slot(const char *path)
{
    const char *name = NULL;
    summary *slot = reserve_named(path, &name);
#ifdef FRICO_PRESENT_POLL_TAIL
    /* Reserve up front; never open or allocate files inside a poll. */
    if (slot)
        tail_record = reserve_named("/run/frico-present-tail", &name);
#endif
    return slot;
}

static void arm(void)
{
    static const char exe[] = "/opt/steamvr/bin/linuxarm64/vrcompositor";
    char buf[sizeof(exe)];
    if (getuid() != 1000 || geteuid() != 1000 ||
        readlink("/proc/self/exe", buf, sizeof(buf)) != (ssize_t)sizeof(exe) - 1 ||
        memcmp(buf, exe, sizeof(exe) - 1))
        return;
    record = reserve_slot(PRESENT_DIR);
#ifdef FRICO_PRESENT_POLL_V2
    struct timespec ts;
    if (!clock_gettime(CLOCK_MONOTONIC, &ts))
        deadline = (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec + UINT64_C(5000000000);
#else
    deadline = now_ns() + UINT64_C(5000000000);
#endif
}

static bool observe_start(void)
{
    int saved = errno;
    pthread_once(&once, arm);
    errno = saved;
    return record != NULL;
}

static unsigned policy(void)
{
    int p = sched_getscheduler(0);
    if (p < 0)
        return POLICY_UNKNOWN;
    p &= ~SCHED_RESET_ON_FORK;
    return p == SCHED_FIFO || p == SCHED_RR ? RT : OTHER;
}

static uint64_t cpu_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts))
        return UINT64_MAX;
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

#ifdef FRICO_PRESENT_POLL_V2
#include "poll_window.h"
#else
static unsigned streak(unsigned count, uint64_t start, uint64_t end, unsigned scheduling)
{
    unsigned bits = scheduling | (count >= 64 ? READ64 | READ8 : count >= 8 ? READ8 : 0);
    if (start == UINT64_MAX || end == UINT64_MAX || end < start)
        return bits | CPU_UNKNOWN;
    uint64_t ms = (end - start) / 1000000;
    if (ms >= 1) bits |= CPU1;
    if (ms >= 10) bits |= CPU10;
    if (ms >= 50) bits |= CPU50 | (scheduling == RT ? RT_CPU50 : 0);
    if (ms >= 90) bits |= CPU90 | (scheduling == RT ? RT_CPU90 : 0);
    return bits;
}

/* Scratch belongs to one caller only. Never join runs across waits,
 * different swapchains, failed queries or the first wait failure. */
static _Thread_local struct {
    VkSwapchainKHR chain, waited;
    uint64_t value, start;
    unsigned repeats;
    bool after;
} previous;

static unsigned counter_bits(VkSwapchainKHR chain, VkResult result, const uint64_t *value, bool after)
{
    bool next = previous.waited == chain;
    previous.waited = VK_NULL_HANDLE;
    if (result != VK_SUCCESS) {
        previous.chain = VK_NULL_HANDLE;
        return UNAVAILABLE | (next ? NEXT_UNKNOWN : 0);
    }
    unsigned bits = previous.chain != chain ? BASE :
                    *value > previous.value ? ADVANCE :
                    *value < previous.value ? BACKWARD : SAME;
    if (bits != SAME || previous.after != after)
        previous.repeats = 0;
    previous.chain = chain;
    previous.value = *value;
    previous.after = after;
    if (bits == SAME) {
        unsigned n = ++previous.repeats;
        if (n == 1)
            previous.start = cpu_ns();
        if (n == 1 || n == 8 || n == 64 || n % 256 == 0)
            bits |= streak(n, previous.start, n == 1 ? previous.start : cpu_ns(), policy());
    }
    if (next)
        bits |= bits & SAME ? NEXT_SAME : bits & ADVANCE ? NEXT_ADVANCE : NEXT_UNKNOWN;
    return bits;
}

static VkResult observe(VkSwapchainKHR chain, VkResult result, const uint64_t *value)
{
    int saved = errno;
    uint64_t old = atomic_load(record);
    if (old & CLOSED)
        return result;
    bool counter = value != NULL;
    bool after = (old & FAILED) != 0;
    unsigned n = atomic_fetch_add(counter ? &reads : &waits, 1);
    if (n >= (counter ? 4194304u : 256u) || now_ns() >= deadline) {
        atomic_fetch_or(record, CLOSED);
    } else {
        unsigned bits;
        if (counter) {
            bits = counter_bits(chain, result, value, after);
        } else {
            previous.repeats = 0;
            previous.waited = chain;
            bits = result == VK_SUCCESS ? WAIT_OK : result == VK_TIMEOUT ? WAIT_TIMEOUT : WAIT_ERROR;
            bits |= policy();
        }
        uint64_t add = (uint64_t)bits << (after ? AFTER : 0);
        if (!counter && result != VK_SUCCESS && !after)
            add |= FAILED | ((uint64_t)(bits >> 14) << FAILURE_POLICY);
        /* Drop an overlapping observation if another caller closed its phase. */
        while ((old | add) != old && !(old & CLOSED) && !!(old & FAILED) == after) {
            if (atomic_compare_exchange_strong(record, &old, old | add))
                break;
        }
        if (!!(old & FAILED) != after)
            atomic_fetch_or(record, OVERLAP);
    }
    errno = saved;
    return result;
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_wait(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    return observe(s, wait_for_present(d, s, id, timeout), NULL);
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_wait2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    return observe(s, wait_for_present2(d, s, info), NULL);
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *value)
{
    return observe(s, get_counter(d, s, kind, value), value);
}
#endif
