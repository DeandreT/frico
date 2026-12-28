// SPDX-License-Identifier: MIT
// Model-free unit controls. Drive the same add_imu and fusion gate as the candidate.
#include "pico4_ctrack_imu.hpp"
#include <cstdio>
#include <stdexcept>

using namespace pico4::ctrack;
static constexpr int64_t time_at(int n) {
    return 2'000'000'000LL + n * 4'000'000LL;
}

static void check(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}

static void sample(ControllerFusion &f, int n) {
    ImuSample s;
    s.accel = Vec3(0, 0, -9.8065);
    s.t_ns = time_at(n);
    f.add_imu(s);
}

static void held(ControllerFusion &f, int n) {
    const auto origin = f.output().T_WM_unpredicted.t;
    sample(f, n);
    const auto &o = f.output();
    check(o.valid && o.still && o.is_3dof && o.has_position && o.t_ns == time_at(n) &&
              o.T_WM_unpredicted.t == origin,
          "expected current untracked hold");
}

int main() {
    ControllerFusion f(kRight);
    OpticalReport good;
    good.tracking_ok = true;
    good.matched_leds = good.residual_count = 16;
    good.residual_mean = .25;
    good.T_WM.t = Vec3(-.13, -.16, -.50);
    for (int n = 1; n <= 960; ++n) {
        sample(f, n);
        if (n % 10)
            continue;
        f.begin_frame(time_at(n), Pose{});
        if (n <= 30)
            f.report_init(good.T_WM);
        else if (n < 960)
            check(f.report_optical(good).accepted, "stationary acceptance");
    }
    check(f.output().still && !f.output().is_3dof && f.output().t_ns == time_at(960),
          "stationary tracking at 40 ms");

    auto missing = f;
    missing.report_no_optical({});
    held(missing, 961);
    auto lost = f;
    NoOpticalReport loss;
    loss.force_lost = true;
    lost.report_no_optical(loss);
    check(!lost.tracked(), "loss");
    held(lost, 961);
    auto rejected = f;
    OpticalReport bad;
    bad.T_WM.t = Vec3(1, 1, 1);
    check(!rejected.report_optical(bad).accepted, "rejection");
    held(rejected, 961);
    auto weak = f;
    auto few = good;
    few.residual_count = few.matched_leds = 9;
    check(weak.report_optical(few).accepted, "accepted without quality lock");
    held(weak, 961);
    auto future = f;
    future.begin_frame(time_at(962), Pose{});
    check(future.report_optical(good).accepted, "future report");
    held(future, 961);

    const auto q = f.output().T_WM.q;
    good.T_WM.t.y() -= .001;
    good.T_WM.q = Quat(Eigen::AngleAxisd(.01, Vec3::UnitX()));
    check(f.report_optical(good).accepted, "fresh correction");
    auto gap = f;
    sample(gap, 969);
    check(!gap.tracked() && gap.abnormal_resets() == 1 && gap.output().t_unpredicted_ns < time_at(969),
          "36 ms gap must not publish fresh position");
    held(gap, 970);
    auto interrupted = f;
    sample(interrupted, 968);
    check(interrupted.output().is_3dof, "32 ms propagation interruption");
    for (int n = 961; n <= 970; ++n) {
        sample(f, n);
        auto &o = f.output();
        check(o.valid && !o.is_3dof && o.still && o.t_ns == time_at(n) &&
                  o.T_WM.q.angularDistance(q) < 1e-12 && o.T_WM.t.y() < -.16,
              "fresh position with still attitude");
    }
    held(f, 971);
    std::puts(
        "stationary, missing, loss, rejection, quality, future, gap, handover, attitude and expiry passed");
}
