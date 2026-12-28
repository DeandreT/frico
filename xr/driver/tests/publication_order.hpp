// SPDX-License-Identifier: MIT
#pragma once
#include "ctrack_observe.hpp"

namespace audit {
using namespace pico4::ctrack;
// One Runner per process. Both callbacks execute inside its original lock.
// At most one publication per consumed input or frame, plus the empty state.
struct Publication {
    const Runner *owner = nullptr;
    Hand hand{};
    int sequence = 0, samples = 0, solves = 0;
    int64_t time = 0;
    OutputPose pose;
};
inline Publication logbook[2][7351];
inline int generations[2]{}, sequence = 0;
inline void published(const Runner *self, Hand h, const OutputPose &o) {
    int j = ++generations[h];
    if (j > 7350)
        std::abort();
    logbook[h][j] = {self, h, ++sequence, observation::counts[h], observation::solved, observation::now(), o};
}
inline void selected(const Runner *self, Hand h, const OutputPose &o, int64_t at) {
    auto *q = observation::active;
    if (!q || q->stage != 1 || q->selected != h || q->request != at || q->generation != -1)
        std::abort();
    q->generation = generations[h];
    q->sequence = ++sequence;
    q->copied_at = observation::now();
    q->owner = self;
    q->copied = o;
}
} // namespace audit
