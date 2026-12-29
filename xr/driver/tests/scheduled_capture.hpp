// SPDX-License-Identifier: MIT
#pragma once
#include "publication_order.hpp"

// Called only by #830's worker forwarders. No output, allocation or locks.
namespace audit {
using namespace pico4::ctrack;
struct State {
    bool pending, consumed, trusted, propagated, attitude_held, contiguous, had_prev, pending_after;
    bool near, rate, strike, complete;
    int64_t anchor, prior, next, previous;
    int ramp;
    double confidence;
};
struct Frame {
    bool accepted, tracked, initialized, was_tracking, body;
    int64_t source;
    double term;
};
inline State states[2][3500];
inline Frame frames[2][350];
inline bool eligible[2][16000];

inline void before(const Tracker *tracker, Hand h, int n) {
    const auto &f = tracker->hands_[h].fusion;
    auto &r = states[h][n];
    r.pending = f.optical_new_;
    r.had_prev = f.have_prev_;
    r.previous = std::llround(f.prev_.t * 1e9);
    r.prior = f.position_history_.previous;
    r.contiguous = f.have_prev_ && f.running_.t == f.prev_.t && f.running_.state == 1;
}
inline void after(const Tracker *tracker, Hand h, int n) {
    const auto &f = tracker->hands_[h].fusion;
    const auto &o = f.output();
    auto &r = states[h][n];
    r.consumed = r.pending && !f.optical_new_ && !o.is_3dof;
    r.anchor = std::llround(f.optical_.t * 1e9);
    r.trusted = f.tracked() && !f.lost_ && f.local_valid_ && f.optical_state_ == 1;
    r.propagated = f.hq_lock_ && f.yaw_pending_ && !f.ssf_.restricted && !f.strike_ && !f.hit_ &&
                   f.running_.t == f.prev_.t && f.running_.p == o.T_WM_unpredicted.t;
    r.attitude_held = n && observation::consumed[h][n - 1].output.T_WM.q.coeffs() == o.T_WM.q.coeffs();
    r.next = f.position_history_.previous;
    r.pending_after = f.optical_new_;
    r.ramp = f.ramp_;
    r.near = f.near_;
    r.rate = f.params_.rate_flag;
    r.confidence = f.orientation().confidence();
    r.strike = f.strike_;
    r.complete = f.complete_still_;
}
inline void frame_result(const Tracker *tracker, int i) {
    for (Hand h : {kLeft, kRight}) {
        const auto &o = tracker->output(h);
        const auto &s = tracker->stats(h);
        frames[h][i] = {s.accepted,       tracker->tracked(h), s.init && s.init_camera >= 0,
                        s.tracked_before, s.has_body,          o.t_unpredicted_ns,
                        o.startup_seconds};
    }
}
} // namespace audit
