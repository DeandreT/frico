// SPDX-License-Identifier: MIT
#pragma once
#include "pico4_ctrack_imu.hpp"

namespace timing {
using namespace pico4::ctrack;
struct Before {
    int64_t sample = 0, translation = 0, rotation = 0;
    Pose pose;
    Vec3 velocity = Vec3::Zero();
};

// Each runner has a dedicated thread. Copy only at its frame publication.
inline thread_local Before latest[2];

inline void record(Hand h, int64_t t, const Vec3 &p, const Vec3 &v, const Quat &q, double tp, double tq) {
    latest[h] = {t, t + std::llround(tp * 1e9), t + std::llround(tq * 1e9), Pose(q, p), v};
}
} // namespace timing
