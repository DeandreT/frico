// SPDX-License-Identifier: MIT
#pragma once
#include "ctrack_observe.hpp"

// Called only by #830's worker forwarders. No output, allocation or locks.
namespace audit {
using namespace pico4::ctrack;
struct State {
    bool pending, consumed, trusted, propagated, attitude_held, contiguous;
    int64_t anchor, prior, next;
    double ramp, kv;
};
struct Frame {
    bool accepted, tracked;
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
    r.ramp = std::min(f.ramp_ / 50., 1.);
    r.kv = f.params_.rate_flag ? 1.
           : f.near_           ? .5 * (1 - f.orientation().confidence()) + .05
           : f.prev_.flagbit   ? .3
                               : 3.;
}
inline void frame_result(const Tracker *tracker, int i) {
    for (Hand h : {kLeft, kRight}) {
        const auto &o = tracker->output(h);
        frames[h][i] = {tracker->stats(h).accepted, tracker->tracked(h), o.t_unpredicted_ns,
                        o.startup_seconds};
    }
}
} // namespace audit
