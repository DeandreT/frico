// SPDX-License-Identifier: MIT
#pragma once
#include "pico4_ctrack_imu.hpp"
#include <memory>
#include <stdexcept>

namespace timing {
using namespace pico4::ctrack;
struct Before {
    int64_t sample = 0, translation = 0, rotation = 0;
    Pose pose;
    Vec3 velocity = Vec3::Zero();
};

// Each runner has a dedicated thread. Copy only at its frame publication.
inline thread_local Before latest[2];

// Each Runner owns one worker. Retain its observations after joining the
// worker, without giving the estimator access to the offline calculation.
struct Call {
    double step = .002;
    bool six = false;
    int64_t ns = 0;
    int resets = 0, channels = 0;
    bool initialized = false, rate = false, complete = false;
    double confidence = 0;
    Pose input, output;
    Vec3 v, result_v;
    std::array<double, 9> gain{}, variance{};
};
struct State {
    int64_t ns;
    bool still, tracked;
    OutputPose pose;
};
struct Log {
    int resets[2]{};
    std::vector<Call> calls[2];
    std::vector<State> right;
    std::vector<int64_t> batches;
};
inline thread_local auto logbook = std::make_shared<Log>();
inline thread_local Call *current;
inline void check(bool ok) {
    if (!ok)
        throw std::runtime_error("timing observation mismatch");
}
inline void reset(Hand h) { ++logbook->resets[h]; }
inline void begin(Hand h, int64_t ns) {
    check(!current);
    current = &logbook->calls[h].emplace_back();
    current->ns = ns;
    current->resets = logbook->resets[h];
}
inline void start(bool initialized, const Vec3 &p, const Vec3 &v, const Quat &q, double s, bool rate) {
    check(current != nullptr);
    current->initialized = initialized;
    current->input.q = q;
    current->input.t = p;
    current->v = v;
    current->confidence = s;
    current->rate = rate;
}
inline void channel(int i, double gain, double variance) {
    check(current && i == current->channels && i < 9);
    ++current->channels;
    current->gain[i] = gain;
    current->variance[i] = variance;
}
inline void finish(const Vec3 &p, const Vec3 &v, const Quat &q) {
    check(current && current->channels == 9);
    current->output.q = q;
    current->output.t = p;
    current->result_v = v;
    current->complete = true;
    current = nullptr;
}
inline void observe(Hand h, double t, bool still, bool tracked, const OutputPose &out) {
    if (h == kRight)
        logbook->right.push_back({std::llround(t * 1e9), still, tracked, out});
}

inline void record(Hand h, int64_t t, const Vec3 &p, const Vec3 &v, const Quat &q, double tp, double tq) {
    latest[h] = {t, t + std::llround(tp * 1e9), t + std::llround(tq * 1e9), Pose(q, p), v};
}
} // namespace timing
