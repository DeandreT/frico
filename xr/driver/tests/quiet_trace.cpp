// SPDX-License-Identifier: MIT
// Forward the engine's calls. Read each decision on the runner thread, without changing #835.
#include "pico4_ctrack_imu.hpp"
#include <cstdio>
#include <vector>

using namespace pico4::ctrack;

namespace {
struct Span {
    int first, last;
    const char *reason;
};
struct Trace {
    int pairs = 0, quiet = 0, consumed = 0, propagated = 0, boundary = 0, after_loss = 0;
    int unsafe = 0, changed_attitude = 0, recovery = 0;
    int64_t accepted = 0;
    std::vector<Span> spans;

    void record(int n, const char *reason) {
        if (spans.empty() || spans.back().last != n - 1 || spans.back().reason != reason)
            spans.push_back({n, n, reason});
        else
            spans.back().last = n;
    }
} trace;
} // namespace

#define ADD "_ZN5pico46ctrack16ControllerFusion7add_imuERKNS0_9ImuSampleEPKNS0_4PoseE"
using Add = void(ControllerFusion *, const ImuSample &, const Pose *);
extern Add real_add asm("__real_" ADD);
extern Add observe_add asm("__wrap_" ADD);
void observe_add(ControllerFusion *f, const ImuSample &s, const Pose *head) {
    const bool pending = f->optical_new_;
    const auto prior = f->output().T_WM.q;
    real_add(f, s, head);
    if (f->hand_ != kRight)
        return;
    auto &a = trace;
    const int n = ++a.pairs;
    const auto &o = f->output();
    const auto anchor = std::llround(f->optical_.t * 1e9);
    bool took = pending && !f->optical_new_ && !o.is_3dof;
    if (took)
        a.accepted = f->local_valid_ && f->optical_state_ == 1 ? anchor : 0;
    if (!o.still)
        return;
    ++a.quiet;
    if (o.is_3dof) {
        a.record(n, !f->tracked()      ? "unlocked"
                    : f->lost_         ? "loss"
                    : !f->local_valid_ ? "no-accept"
                    : !f->hq_lock_     ? "quality"
                    : !f->yaw_pending_ ? "method"
                                       : "other");
        return;
    }
    a.consumed += took;
    a.propagated += !took;
    a.changed_attitude += prior.angularDistance(o.T_WM.q) > 1e-12;
    a.boundary += n > 2250 && n <= 2260;
    a.after_loss += n > 2260 && n <= 3250;
    if (!a.recovery && n > 3250)
        a.recovery = n;
    a.unsafe += !f->tracked() || f->lost_ || !f->local_valid_ || !f->hq_lock_ || !f->yaw_pending_ ||
                f->optical_state_ != 1 || anchor != a.accepted || anchor > s.t_ns ||
                s.t_ns - anchor > 40'000'000 || o.t_unpredicted_ns != s.t_ns || o.t_ns != s.t_ns ||
                f->running_.t != f->prev_.t || f->running_.p != o.T_WM_unpredicted.t;
}

// Called after the unchanged history and runner have been destroyed.
int history_main(int, char **);
int main(int argc, char **argv) {
    int result = history_main(argc, argv);
    const auto &a = trace;
    std::printf("right quiet=%d consumed=%d propagated=%d boundary=%d after-loss=%d recovery=%d "
                "unsafe=%d attitude-changes=%d\n",
                a.quiet, a.consumed, a.propagated, a.boundary, a.after_loss, a.recovery, a.unsafe,
                a.changed_attitude);
    for (auto &s : a.spans)
        std::printf("right untracked %d..%d %s\n", s.first, s.last, s.reason);
    return result || a.pairs != 3750 || !a.consumed || !a.propagated || !a.recovery || a.after_loss ||
           a.unsafe || a.changed_attitude;
}
