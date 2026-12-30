/* SPDX-License-Identifier: MIT
 * Optional v2, included by present.h. Only the first caller owns the window.
 * No thread or Vulkan identity leaves memory.
 */
#include <sys/resource.h>

enum {
    ENTER_WAIT = 1, RETURN_WAIT = 2, ZERO_WAIT = 4, FIRST_TIMEOUT = 8,
    FIRST_ERROR = 16, ENTER_RT = 32, RETURN_RT = 64, FIRST_SWITCH = 128,
    FIRST_CPU10 = 256, FIRST_CPU50 = 512, FIRST_CPU90 = 1024,
    ENTER_COUNTER = 2048, RETURN_COUNTER = 4096, CHANGED = 8192,
    BROKEN = 16384, SWITCHED = 32768, POLICY_CHANGE = 65536,
    SEEN_EQUAL = 131072, SEEN_POLL = 262144, SAMPLE_RT = 524288,
    SAMPLE_OTHER = 1048576, LOST = 2097152
};
#define WINDOWS (UINT64_C(0x3ffff) << 24)
#define TIME_CAP (UINT64_C(1) << 42)
#define WAIT_CAP (UINT64_C(1) << 43)
#define READ_CAP (UINT64_C(1) << 44)

#ifdef FRICO_PRESENT_POLL_TAIL
/* Only the original owner can close the prefix with WAIT_CAP. Use that
 * atomic publication as the handoff; neither mapping pointer changes. */
static summary *sink(void)
{
    return tail_record && (atomic_load(record) & WAIT_CAP) ? tail_record : record;
}

static bool tail_seen;
#define TAIL_LIMIT 4194304u
#else
#define sink() record
#endif

struct sample {
    uint64_t cpu;
    long voluntary;
    unsigned scheduling;
};

static struct sample sample_caller(bool start)
{
    struct rusage usage;
    struct sample s = {.cpu = start ? 0 : cpu_ns(), .scheduling = policy()};
    s.voluntary = getrusage(RUSAGE_THREAD, &usage) ? -1 : usage.ru_nvcsw;
    if (start)
        s.cpu = cpu_ns();
    return s;
}

static bool valid_sample(struct sample s)
{
    return s.cpu != UINT64_MAX && s.voluntary >= 0 && s.scheduling != POLICY_UNKNOWN;
}

static unsigned thresholds(uint64_t ns)
{
    return ns >= 90000000 ? 7 : ns >= 50000000 ? 3 : ns >= 10000000 ? 1 : 0;
}

/* Conservative invalidation: a second caller (even sequential) or recursion
 * makes the entire claim unsuitable. Never let a racing return restore it. */
static void publish_to(summary *slot, uint64_t bits)
{
    uint64_t old = atomic_load(slot);
    while (!(old & CLOSED)) {
        uint64_t next = old | bits;
        if (bits & (OVERLAP | LOST))
            next = (next & ~WINDOWS) | CLOSED;
        if (next == old || atomic_compare_exchange_strong(slot, &old, next))
            break;
    }
}

static void publish(uint64_t bits)
{
    publish_to(sink(), bits);
#ifdef FRICO_PRESENT_POLL_TAIL
    /* A rejected caller can race the handoff. If the prefix won the CAS,
     * invalidate the tail instead, including any already sampled prefix. */
    if ((bits & (OVERLAP | LOST | TIME_CAP)) && sink() == tail_record)
        publish_to(tail_record, bits);
#endif
}

static atomic_flag claimed = ATOMIC_FLAG_INIT;
static _Thread_local bool owner, busy;
static struct {
    VkDevice device;
    VkSwapchainKHR chain;
    bool baseline;
    uint64_t value;
    unsigned length, kinds;
    struct sample origin, first_wait;
} window;

/* 1: equal reads, 2: zero-timeout VK_TIMEOUT, 3: both in this prefix. */
static uint64_t checkpoint(struct sample s)
{
    if (!valid_sample(s))
        return LOST;
    unsigned seen = s.scheduling == RT ? SAMPLE_RT : SAMPLE_OTHER;
    if (window.length == 1) {
        window.origin = s;
        return seen;
    }
    struct sample start = window.origin;
    if (s.cpu < start.cpu || s.voluntary < start.voluntary)
        return LOST;
    if (s.voluntary != start.voluntary || s.scheduling != start.scheduling) {
        window.length = 0;
        return seen | (s.voluntary != start.voluntary ? SWITCHED : 0) |
               (s.scheduling != start.scheduling ? POLICY_CHANGE : 0);
    }
    unsigned shift = 24 + 6 * (window.kinds - 1) + (s.scheduling == RT ? 3 : 0);
    return seen | ((uint64_t)thresholds(s.cpu - start.cpu) << shift);
}

static uint64_t progress(unsigned kind)
{
    unsigned n = ++window.length;
    window.kinds = n == 1 ? kind : window.kinds | kind;
    uint64_t bits = kind == 1 ? SEEN_EQUAL : SEEN_POLL;
    unsigned stride = kind == 2 ? 16 : 512;
#ifdef FRICO_PRESENT_POLL_TAIL
    if (sink() == tail_record)
        stride = 512;
#endif
    if (n == 1 || n == 8 || n == 64 || !(n % stride))
        bits |= checkpoint(sample_caller(n == 1));
    return bits;
}

static bool in_time(void)
{
    struct timespec ts;
    if (!deadline || clock_gettime(CLOCK_MONOTONIC, &ts)) {
        publish(LOST);
        return false;
    }
    if ((uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec >= deadline) {
        publish(CLOSED | TIME_CAP);
        return false;
    }
    return true;
}

static bool begin_call(bool counter, bool zero)
{
    /* Select and test the prefix from one snapshot. A handoff after an
     * open snapshot still routes a rejected caller through publish(). */
    uint64_t state = atomic_load(record);
#ifdef FRICO_PRESENT_POLL_TAIL
    if (tail_record && (state & WAIT_CAP))
        state = atomic_load(tail_record);
#endif
    if (state & CLOSED)
        return false;
    if (busy || (!owner && atomic_flag_test_and_set(&claimed))) {
        int saved = errno;
        if (in_time())
            publish(OVERLAP);
        errno = saved;
        return false;
    }
    owner = busy = true;
    int saved = errno;
    unsigned n = counter ? reads++ : waits++;
    unsigned limit = counter ? 4194304u : 256u;
#ifdef FRICO_PRESENT_POLL_TAIL
    if (tail_record && !counter) {
        if (sink() == record && n == 256) {
            publish(CLOSED | WAIT_CAP);
            if (sink() != tail_record) {
                busy = false;
                errno = saved;
                return false;
            }
            /* Wait 257 is the first tail entry. No prefix CPU or previous
             * counter is carried forward. Keep the original deadline. */
            memset(&window, 0, sizeof(window));
            reads = n = 0;
            waits = 1;
        }
        if (sink() == tail_record)
            limit = TAIL_LIMIT;
    }
#endif
    if (n >= limit) {
        publish(CLOSED | (counter ? READ_CAP : WAIT_CAP));
        busy = false;
    } else if (!n) {
        /* Only first entries publish anything before dispatch. All other
         * calls use the v1 return-time clock check, including slow calls. */
        if (!in_time()) {
            busy = false;
        } else if (counter) {
            publish(ENTER_COUNTER);
        } else {
            window.first_wait = sample_caller(true);
            publish(ENTER_WAIT | (zero ? ZERO_WAIT : 0) |
                    (window.first_wait.scheduling == RT ? ENTER_RT : 0) |
                    (valid_sample(window.first_wait) ? 0 : LOST));
        }
    }
    errno = saved;
    return busy;
}

static unsigned wait_result(VkResult result)
{
    struct sample start = window.first_wait, end = sample_caller(false);
    unsigned bits = RETURN_WAIT | (result == VK_SUCCESS ? 0 :
                                  result == VK_TIMEOUT ? FIRST_TIMEOUT : FIRST_ERROR);
    if (!valid_sample(end) || end.cpu < start.cpu || end.voluntary < start.voluntary)
        return bits | LOST;
    return bits | (end.scheduling == RT ? RETURN_RT : 0) |
           (end.voluntary != start.voluntary ? FIRST_SWITCH : 0) |
           (thresholds(end.cpu - start.cpu) << 8);
}

static VkResult finish_call(VkDevice d, VkSwapchainKHR chain, VkResult result,
                            bool counter, bool zero, const uint64_t *value)
{
    int saved = errno;
    if (in_time() && !(atomic_load(sink()) & CLOSED)) {
        uint64_t bits = 0;
        if (window.device != d || window.chain != chain) {
            window.device = d;
            window.chain = chain;
            window.baseline = false;
            window.length = 0;
#ifdef FRICO_PRESENT_POLL_TAIL
            tail_seen = false;
#endif
        }
        if (counter && result == VK_SUCCESS && value) {
            bits = RETURN_COUNTER;
#ifdef FRICO_PRESENT_POLL_TAIL
            /* Compare client reads across successful zero waits for the
             * tail's change flag only. Never bridge the CPU group. */
            if (sink() == tail_record) {
                if (tail_seen && window.value != *value)
                    bits |= CHANGED;
                tail_seen = true;
            }
#endif
            if (window.baseline && window.value == *value)
                bits |= progress(1);
            else {
                if (window.baseline)
                    bits |= CHANGED;
                window.length = 0;
            }
            window.baseline = true;
            window.value = *value;
        } else {
            if (counter)
                bits = RETURN_COUNTER | BROKEN;
            else if (waits == 1) {
                /* Keep the separately sampled first wait out of any earlier
                 * read interval, even if it returns a zero-poll timeout. */
                window.length = 0;
                bits = wait_result(result);
            }
            if (!counter && zero && result == VK_TIMEOUT)
                bits |= progress(2);
            else {
                window.length = 0;
                window.baseline = false;
#ifdef FRICO_PRESENT_POLL_TAIL
                if (counter || !zero || result != VK_SUCCESS)
                    tail_seen = false;
#endif
            }
        }
        publish(bits);
    }
    busy = false;
    errno = saved;
    return result;
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_wait(VkDevice d, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    bool active = begin_call(false, !timeout);
    VkResult r = wait_for_present(d, s, id, timeout);
    return active ? finish_call(d, s, r, false, !timeout, NULL) : r;
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_wait2(VkDevice d, VkSwapchainKHR s, const VkPresentWait2InfoKHR *info)
{
    bool zero = !info->timeout;
    bool active = begin_call(false, zero);
    VkResult r = wait_for_present2(d, s, info);
    return active ? finish_call(d, s, r, false, zero, NULL) : r;
}

static VKAPI_ATTR VkResult VKAPI_CALL
observed_counter(VkDevice d, VkSwapchainKHR s, VkSurfaceCounterFlagBitsEXT kind, uint64_t *value)
{
    bool active = begin_call(true, false);
    VkResult r = get_counter(d, s, kind, value);
    return active ? finish_call(d, s, r, true, false, value) : r;
}
