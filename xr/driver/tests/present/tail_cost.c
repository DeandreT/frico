/* SPDX-License-Identifier: MIT
 * Same generated alternating zero waits past the ordinary observation cap.
 */
#define main original_controls
#include "poll_control.c"
#undef main

int main(void)
{
    setup();
#ifdef FRICO_PRESENT_POLL_TAIL
    summary tail = VERSION;
    tail_record = &tail;
    const char *label = "extended";
#else
    const char *label = "capped";
#endif
    for (unsigned i = 0; i < 257; i++)
        poll_once(i);
    assert(HAS(CLOSED | WAIT_CAP));
    const unsigned count = 1000000;
    uint64_t start = cpu_ns();
    for (unsigned i = 0; i < count; i++)
        poll_once(i);
    uint64_t end = cpu_ns();
    assert(downstream == count + 257 && end > start && end != UINT64_MAX);
#ifdef FRICO_PRESENT_POLL_TAIL
    assert(waits == count + 1 && !(atomic_load(&tail) & CLOSED));
#endif
    printf("%s: %.1f ns caller CPU per post-cap poll\n", label, (end - start) / (double)count);
}
