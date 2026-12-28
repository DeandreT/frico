// SPDX-License-Identifier: MIT
// Public fusion API only. Link the IMU object from the physical plugin build.
#include "pico4_ctrack_imu.hpp"
#include <algorithm>
#include <cstdio>
#include <cstdlib>

using namespace pico4::ctrack;
using Turn = Eigen::AngleAxisd;
constexpr int64_t ms = 1'000'000;
static int64_t stamp(int n) { return (2000 + n * 4) * ms; }
static void check(bool ok, const char *why) {
    if (!ok) {
        std::fprintf(stderr, "failed: %s\n", why);
        std::exit(1);
    }
}
static void sample(ControllerFusion &f, int n, double turn = 0) {
    ImuSample s;
    s.t_ns = stamp(n);
    s.accel = Vec3(0, 0, -9.8065);
    s.gyro.z() = -turn;
    f.add_imu(s);
}
static OpticalReport report(double y = -.16) {
    OpticalReport r;
    r.T_WM.t = Vec3(-.13, y, -.5);
    r.tracking_ok = true;
    r.matched_leds = r.residual_count = 16;
    r.residual_mean = .25;
    return r;
}
static void frame(ControllerFusion &f, int n, const OpticalReport &r) {
    f.begin_frame(stamp(n), Pose{});
    if (n <= 30)
        check(f.report_init(r.T_WM) == (n == 30), "initial acquisition");
    else
        check(f.report_optical(r).accepted, "optical acceptance");
}

// Compare the wrapper's transform convention with an independent component
// permutation. This fixture has an invented lever and no physical wrapper feed.
static const Vec3 lever(.011, -.027, .019);
static Pose aim(const Pose &p) {
    const Quat z(Turn(std::acos(-1.) / 2, Vec3::UnitZ()));
    return Pose(z, Vec3::Zero()) * p * Pose(z.conjugate(), z.conjugate() * lever);
}
static Pose reference(const Pose &p) {
    const Quat q(p.q.w(), -p.q.y(), p.q.x(), p.q.z());
    return Pose(q, Vec3(-p.t.y(), p.t.x(), p.t.z()) + q * lever);
}
static double max_replay, max_angle, frozen;
static void lookup(const OutputPose &o, const OutputPose &got, int offset, double term) {
    const double dt = (offset - 41) * .001;
    Pose expected = o.T_WM;
    expected.t += o.v * (dt + term);
    if (o.omega.norm() > .001)
        expected.q = expected.q * Turn(dt * o.omega.norm(), o.omega.normalized());
    const Pose actual = aim(got.T_WM), ref = reference(expected);
    const double mm = (actual.t - ref.t).norm() * 1000;
    const double degrees = actual.q.angularDistance(ref.q) * 180 / std::acos(-1.);
    check(got.t_ns == o.t_unpredicted_ns + offset * ms && !got.startup_seconds &&
              got.v == o.v && got.omega == o.omega && mm <= .01 && degrees <= .001, "signed replay");
    max_replay = std::max(max_replay, mm);
    max_angle = std::max(max_angle, degrees);
    expected.t = o.T_WM.t + o.v * dt;
    frozen = std::max(frozen, (actual.t - reference(expected).t).norm() * 1000);
}
static void moving() {
    ControllerFusion f(kLeft);
    int positive = 0, full = 0, queries = 0;
    double peak = 0, angle = 0;
    auto y = [](double seconds) { return -.16 + .06 * seconds; };
    for (int n = 1; n <= 510; ++n) {
        sample(f, n);
        if (n > 40) {
            const auto o = f.output();
            check(o.valid && o.has_position && !o.is_3dof && !o.still && o.optical_state == 1 &&
                      o.t_unpredicted_ns == stamp(n) && o.t_ns == stamp(n) + 41 * ms, "moving pose");
            const double ramp = std::min(1., ((n - 1) / 10) / 50.);
            const double term = (1 - ramp) * std::min(.041, 3 * o.v_unpredicted.norm());
            check(std::abs(o.startup_seconds - term) < 1e-12, "publication ramp");
            positive += term > 0;
            full += ramp == 1;
            for (int offset : {0, 2, 4, 20, 41}) {
                const auto t = stamp(n) + offset * ms;
                const auto got = f.pose_at(t);
                lookup(o, got, offset, term);
                check(got.T_WM.t == f.pose_at(t).T_WM.t && predict_output(got, t).T_WM.t == got.T_WM.t,
                      "repeat lookup");
                const auto truth = reference(report(y(n * .004 + offset * .001)).T_WM);
                const auto actual = aim(got.T_WM);
                const double error = (actual.t - truth.t).norm() * 1000;
                const double deg = actual.q.angularDistance(truth.q) * 180 / std::acos(-1.);
                check(std::isfinite(error) && std::isfinite(deg), "finite aim");
                peak = std::max(peak, error);
                angle = std::max(angle, deg);
                ++queries;
            }
            if (n == 51) {
                check(term > 0, "active startup");
                auto reset = f;
                reset.reset_tracking();
                check(!reset.tracked() && !reset.output().startup_seconds, "reset invalidation");
                auto expired = f.pose_at(o.t_ns + 1000 * ms + 1);
                check(!expired.startup_seconds && expired.T_WM.t == o.T_WM.t, "prediction expiry");
                auto rotated = o;
                rotated.omega = Vec3(.3, -.4, .2);
                for (int offset : {0, 2, 4, 20, 41, 60})
                    lookup(rotated, predict_output(rotated, stamp(n) + offset * ms), offset, term);
            }
        }
        if (n % 10 == 0)
            frame(f, n, report(y(n * .004)));
    }
    std::printf("moving queries=%d positive=%d full=%d truth_mm_deg=%.9f/%.9f "
                "replay_mm_deg=%.12f/%.12f no_term_mm=%.9f\n",
                queries, positive, full, peak, angle, max_replay, max_angle, frozen);
    check(positive && full == 10 && frozen > .01 && peak < 5 && angle < 2, "moving accuracy or sensitivity");
}
static void held(ControllerFusion &f, int n) {
    const Vec3 p = f.output().T_WM_unpredicted.t;
    sample(f, n);
    const auto &o = f.output();
    check(o.valid && o.has_position && o.still && o.is_3dof && o.t_ns == stamp(n) &&
              o.T_WM_unpredicted.t == p && !o.startup_seconds, "hold");
}
static void quiet() {
    ControllerFusion f(kRight);
    for (int n = 1; n <= 960; ++n) {
        sample(f, n);
        if (n % 10 == 0 && n < 960)
            frame(f, n, report());
    }
    const auto before = f.output();
    check(before.still && !before.is_3dof && before.t_ns == stamp(960), "40 ms quiet anchor");
    f.begin_frame(stamp(960), Pose{});
    auto corrected = f;
    auto r = report(-.161);
    r.T_WM.q = Quat(Turn(.01, Vec3::UnitX()));
    check(corrected.report_optical(r).accepted, "quiet correction");
    for (int n = 961; n <= 970; ++n) {
        sample(corrected, n);
        const auto &o = corrected.output();
        check(o.valid && o.has_position && o.still && !o.is_3dof && o.t_ns == stamp(n) &&
                  o.t_unpredicted_ns == stamp(n) && !o.startup_seconds && o.T_WM.t.y() < -.16 &&
                  o.T_WM.q.angularDistance(before.T_WM.q) < 1e-12 &&
                  o.imu_only_steps == n - 960, "anchor consumption and propagation");
    }
    held(corrected, 971);
    check(corrected.tracked(), "expiry before reset");
    check(f.report_optical(report()).accepted, "paired stationary report");
    for (int n = 961; n <= 970; ++n)
        sample(f, n);
    int reset = 0;
    for (int n = 970; n <= 1410; n += 10) {
        f.begin_frame(stamp(n), Pose{});
        if (n < 1380) {
            if (f.tracked())
                f.report_no_optical({});
            else
                f.report_init_failure();
            if (!f.tracked() && !reset)
                reset = n;
        } else if (n < 1410) {
            check(f.report_init(report().T_WM) == (n == 1400), "relock");
        } else {
            check(f.report_optical(report()).accepted, "fresh reacceptance");
            break;
        }
        for (int i = 1; i <= 10; ++i)
            held(f, n + i);
    }
    sample(f, 1411);
    check(reset == 1270 && f.output().still && !f.output().is_3dof && !f.output().startup_seconds,
          "quiet recovery");
    sample(f, 1412, .4);
    check(!f.output().still && !f.output().is_3dof && f.output().t_ns == stamp(1412) + 41 * ms, "motion");
    std::printf("quiet 40 ms, expiry 44 ms, loss hold=971 reset=%d relock=1400 fresh=1411 moving=1412 PASS\n", reset);
}
int main() {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    quiet();
    moving();
}
