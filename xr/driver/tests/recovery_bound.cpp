// SPDX-License-Identifier: MIT
#include <cassert>
#include "pico4_ctrack_imu.hpp"
#include "motion.inc"
#include "stimulus.inc"

// Synthetic fit reports, not image solving. Only the generator sees the blackout.
static bool dispatch(ControllerFusion &f, int64_t t, const Pose *fit) {
    auto prior = f.begin_frame(t, Pose{});
    assert(prior.has_body);
    if (!f.tracked()) {
        if (fit) f.report_init(*fit);
        else f.report_init_failure();
        return false;
    }
    if (!fit) {
        f.report_no_optical({});
        return false;
    }
    OpticalReport r;
    r.T_WM = *fit;
    r.tracking_ok = true;
    r.residual_count = r.matched_leds = 16;
    r.residual_mean = .25;
    return f.report_optical(r).accepted;
}

static void check(int hz, int64_t phase, bool interrupt) {
    constexpr int64_t restore = origin + 4040000000, dark = origin + 1000000000;
    ControllerFusion left(kLeft), right(kRight);
    left.set_other_hand(&right);
    right.set_other_hand(&left);
    int64_t next[]{origin, origin + 250000}, anchor = 0, source = 0;
    int lock = -1, accepted = 0, peer = 0;
    // Exact rational periods; 30 Hz uses a deliberately favourable phase.
    for (int i = -4 * hz - 1; i < 17; ++i) {
        const int64_t t = restore + phase + i * 1000000000L / hz;
        for (int h : {1, 0}) {
            auto &f = h ? right : left;
            for (; next[h] < t; next[h] += tick) {
                f.add_imu(stimulus(h, next[h]).sample);
                if (!h && i >= 1 && !source) {
                    auto o = f.output();
                    if (o.recovery_ns > 0) {
                        assert(anchor && o.recovery_ns == anchor && o.t_unpredicted_ns > anchor);
                        source = o.t_unpredicted_ns;
                    } else assert(o.recovery_ns < 0);
                }
            }
            if (!h && !i) assert(!f.tracked() && !f.window_size());
            const bool lit = h || t < dark || (i >= 0 && !(interrupt && i == 1));
            auto pose = stimulus(h, t).pose;
            bool before = f.tracked();
            bool ok = dispatch(f, t, lit ? &pose : nullptr);
            if (h && t >= dark) {
                assert(ok);
                if (i >= 0) ++peer;
            }
            if (h || i < 0) continue;
            if (!before && f.tracked()) lock = i;
            if (interrupt && i == 1) assert(!f.window_size());
            if (ok && !anchor) {
                anchor = t;
                assert(f.output().recovery_ns < 0);
            }
            accepted += ok;
        }
    }
    assert(lock == (interrupt ? 4 : 2) && peer == 17);
    assert(anchor == restore + phase + (lock + 1) * 1000000000L / hz);
    assert(accepted == 16 - lock && accepted < 16);
    assert(source > anchor && anchor - restore >= 100000000);
    std::printf("%d Hz interrupt=%d lock index=%d ordinary=%d/17 peer=%d/17 "
                "anchor/source offsets ns=%ld/%ld\n",
                hz, interrupt, lock, accepted, peer, anchor - restore, source - restore);
}

int main() {
    check(25, 36000024, false);
    check(25, 36000024, true);
    check(30, 1, false);
}
