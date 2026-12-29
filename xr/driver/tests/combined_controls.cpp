// SPDX-License-Identifier: MIT
// Reuse the stationary input and hold assertions, without changing the estimator.
#include "quiet_helpers.hpp"
#ifdef FRICO_BOUNDED_LOOKUP
#include "bounded_controls.hpp"
#endif

static bool equal_pose(const Pose &a, const Pose &b) {
    return a.t == b.t && a.q.coeffs() == b.q.coeffs();
}

static bool identical(const OutputPose &a, const OutputPose &b) {
#ifdef FRICO_BOUNDED_LOOKUP
    if (a.startup_seconds != b.startup_seconds)
        return false;
#endif
    return a.valid == b.valid && a.t_ns == b.t_ns && equal_pose(a.T_WM, b.T_WM) && a.v == b.v &&
           a.a_lin == b.a_lin && a.omega == b.omega && a.ang_acc == b.ang_acc && a.status == b.status &&
           a.is_3dof == b.is_3dof && a.has_position == b.has_position && a.still == b.still &&
           a.imu_only_steps == b.imu_only_steps && a.optical_state == b.optical_state &&
           a.t_unpredicted_ns == b.t_unpredicted_ns && equal_pose(a.T_WM_unpredicted, b.T_WM_unpredicted) &&
           a.v_unpredicted == b.v_unpredicted;
}

int main() {
    ControllerFusion lit(kRight), dark(kRight);
    OpticalReport good;
    good.T_WM.t = Vec3(-.13, -.16, -.5);
    good.tracking_ok = true;
    good.residual_count = good.matched_leds = 16;
    good.residual_mean = .25;
    for (int n = 1; n <= 970; ++n) {
        for (auto f : {&lit, &dark})
            sample(*f, n);
        check(identical(lit.output(), dark.output()), "different output before divergent report");
#ifdef FRICO_BOUNDED_LOOKUP
        if (n == 50)
            bounded_controls(lit);
#endif
        if (n > 960)
            check(lit.output().still && !lit.output().is_3dof && lit.output().t_ns == time_at(n) &&
                      lit.position_history_.previous == -1,
                  "still predecessor or boundary tracking");
        if (n % 10 == 0 && n < 970) {
            for (auto f : {&lit, &dark}) {
                f->begin_frame(time_at(n), Pose{});
                if (n <= 30)
                    f->report_init(good.T_WM);
                else
                    check(f->report_optical(good).accepted, "paired acquisition");
            }
        }
        if (n == 965) {
            // Isolate a negative report while the preceding anchor is still young.
            auto absent = lit, reject = lit, ongoing = lit;
            absent.begin_frame(time_at(n), Pose{});
            absent.report_no_optical({});
            reject.begin_frame(time_at(n), Pose{});
            OpticalReport bad;
            bad.T_WM.t = Vec3(1, 1, 1);
            check(!reject.report_optical(bad).accepted, "bad optical update");
            held(absent, n + 1);
            held(reject, n + 1);
            sample(ongoing, n + 1);
            check(!ongoing.output().is_3dof, "24 ms without a new report");
        }
    }
    auto silent = dark;
    held(silent, 971);
    check(silent.tracked(), "expiry must precede reset");
    lit.begin_frame(time_at(970), Pose{});
    dark.begin_frame(time_at(970), Pose{});
    check(lit.report_optical(good).accepted, "lit report");
    dark.report_no_optical({});
    check(identical(lit.output(), dark.output()), "frame changed a published IMU record");
    sample(lit, 971);
    check(!lit.output().is_3dof, "lit continuation");
    int reset = 0;
    for (int n = 971; n <= 1370; ++n) {
        held(dark, n);
#ifdef FRICO_BOUNDED_LOOKUP
        check(!dark.output().startup_seconds, "loss retained startup term");
#endif
        if (n % 10 == 0) {
            dark.begin_frame(time_at(n), Pose{});
            if (dark.tracked())
                dark.report_no_optical({});
            else
                dark.report_init_failure();
            if (!dark.tracked() && !reset)
                reset = n;
        }
    }
    check(reset && !dark.tracked(), "ordinary loss reset");
    for (int n = 1371; n <= 1410; ++n) {
        held(dark, n);
        if (n % 10)
            continue;
        dark.begin_frame(time_at(n), Pose{});
        if (n < 1410)
            check(dark.report_init(good.T_WM) == (n == 1400), "three-frame relock");
        else
            check(dark.report_optical(good).accepted, "fresh report after relock");
    }
    sample(dark, 1411);
    check(!dark.output().is_3dof && dark.output().still && dark.position_history_.previous == -1,
          "quiet recovery");
#ifdef FRICO_BOUNDED_LOOKUP
    check(!dark.output().startup_seconds, "quiet recovery retained startup term");
#endif
    ImuSample turn;
    turn.t_ns = time_at(1412);
    turn.accel = Vec3(0, 0, -9.8065);
    turn.gyro = Vec3(0, 0, -.4);
    dark.add_imu(turn);
    check(!dark.output().still && !dark.output().is_3dof && dark.position_history_.previous == turn.t_ns &&
              PositionHistory::step(-1, turn.t_ns) == 0,
          "moving resumption");
    const auto previous = dark.position_history_.previous;
    turn.t_ns += 4'000'000;
    dark.add_imu(turn);
    check(dark.position_history_.previous == turn.t_ns &&
              std::abs(PositionHistory::step(previous, turn.t_ns) - .004) < 1e-12,
          "elapsed step");
#ifdef FRICO_BOUNDED_LOOKUP
    // After actual reset, relock and reacceptance, drive a known nonzero speed.
    auto moving = dark.prev_;
    moving.t = time_at(1414) * 1e-9;
    ControllerFusion::PoseInfo state;
    state.p = good.T_WM.t;
    state.v.x() = .2;
    dark.sample_output(moving, moving, state, true, turn.t_ns);
    check(dark.output().t_unpredicted_ns == time_at(1414) &&
              std::abs(dark.output().startup_seconds - (1 - dark.ramp_ / 50.) * .041) < 1e-12 &&
              dark.output().startup_seconds > 0, "fresh bounded lookup after reset");
#endif
    std::printf("paired prefix=970 first held=971 reset=%d relock=1400 fresh=1411; "
                "early absence/rejection, silent expiry, moving predecessor passed\n",
                reset);
}
