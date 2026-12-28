// SPDX-License-Identifier: MIT
#include <stdbool.h>

// The last origin may return exactly at 50 ms. Never start another
// operation with zero time remaining. Phase cutoffs are exclusive.
static inline bool aim_remaining(long stamp, long deadline, long limit) {
    return stamp < deadline && stamp < limit;
}

static inline bool aim_finished(long stamp, long deadline, long limit) {
    return stamp <= deadline && stamp < limit;
}
