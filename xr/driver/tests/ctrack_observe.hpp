// SPDX-License-Identifier: MIT
#pragma once
#include "pico4_ctrack_runner.hpp"
#include <ctime>
#include <cstdlib>

namespace observation {
using namespace pico4::ctrack;
inline int64_t now() {
    timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        std::abort();
    return ts.tv_sec * 1'000'000'000L + ts.tv_nsec;
}
struct Call {
    int64_t request = 0, end = 0, copy_ns = 0;
    Hand role{}, selected{};
    int stage = 0;
    OutputPose input;
};
struct Record {
    ImuSample sample;
    OutputPose output;
    int64_t begin = 0, end = 0;
};
struct Solve {
    int64_t stamp = 0, begin = 0, end = 0;
    int before[2]{};
};
inline thread_local Call *active;
inline Record consumed[2][3500];
inline Solve solves[350];
inline int counts[2], solved;
extern "C" OutputPose observe_prediction(OutputPose, int64_t);
} // namespace observation
