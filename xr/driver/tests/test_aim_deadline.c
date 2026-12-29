// SPDX-License-Identifier: MIT
// Generated monotonic timestamps only; no OpenVR implementation.
#include <assert.h>
#include "aim_deadline.h"

int main(void) {
    const long ms = 1000000L, begin = 4500 * ms, deadline = begin + 50 * ms;
    const long phase = 5800 * ms;
    assert(aim_remaining(deadline - 1, deadline, phase));
    assert(!aim_remaining(deadline, deadline, phase));
    assert(aim_finished(deadline, deadline, phase));
    assert(!aim_finished(deadline + 1, deadline, phase));
    assert(!aim_remaining(begin + 60 * ms, deadline, phase));
    assert(aim_finished(phase - 1, phase + ms, phase));
    assert(!aim_finished(phase, phase + ms, phase));
    assert(!aim_remaining(phase, phase + ms, phase));
}
