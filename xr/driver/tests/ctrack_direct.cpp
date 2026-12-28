// SPDX-License-Identifier: MIT
#include "pico4_ctrack_imu.hpp"

#include <cmath>
#include <cstdio>

using namespace pico4::ctrack;
constexpr int64_t tick = 4'000'000;

// z_n = v(t_n + 41 ms). Check signed output minus z_n, independently
// of the filter's absolute state. At initialization it seeds from z_0
// and advances once. Thereafter z advances 4 ms per 2 ms transition.
static bool smoother(double speed, double confidence) {
    HighFreqSmoother filter;
    const long double noise = confidence == 0 ? 0.L : 20.L;
    long double variance = 0, residual = 0;
    bool ok = true;
    std::printf("v=%.1f confidence=%.0f signed_um:", speed, confidence);
    for (int i = 0; i < 5; ++i) {
        const double z = speed * (i * tick + 41'000'000) * 1e-9;
        Vec3 p(z, 0, 0), v(speed, 0, 0);
        Quat q = Quat::Identity();
        ok &= filter.update(p, v, q, confidence, false);

        const long double prior = variance + .1L;
        const long double memory = noise / (prior + noise);
        variance = prior * memory;
        residual = memory * (residual + speed * (i == 0 ? .002L : -.002L));
        const double actual = p.x() - z;
        std::printf(" %+.6f", actual * 1e6);
        ok &= std::abs(actual - residual) < 1e-12L && p.y() == 0 && p.z() == 0 &&
              v == Vec3(speed, 0, 0) && q.coeffs() == Quat::Identity().coeffs();
        if (speed == 0 || confidence == 0)
            ok &= actual == 0;
        else
            ok &= i == 0 ? actual > 0 : actual < 0;
    }
    std::puts(ok ? " PASS" : " FAIL");
    return ok;
}

// #757 right-hand analytic input in model axes, after the inverse raw
// permutation cancels the default calibration. No optical corrections.
static bool stillness() {
    OrientationController oc(80, 100);
    using Turn = Eigen::AngleAxisd;
    const Quat rest(Turn(-.20, Vec3::UnitX()) * Turn(.38, Vec3::UnitY()) * Turn(-.23, Vec3::UnitZ()));
    const Vec3 axis = Vec3(.3, 1, -.5).normalized();
    const Vec3 delta(.035, .075, -.025);
    const double pi = std::acos(-1.);
    int accepted = 0, stationary = 0, rise = -1, fall = -1, transitions = 0;
    int64_t previous = 0;
    bool ok = !oc.still();
    for (int i = 0; i <= 1006; ++i) {
        const int64_t ns = 2'000'000'000L + i * tick;
        const double phase = pi * (ns % 2'000'000'000L) * 1e-9;
        const double scale = i < 1000 ? 0 : -.5;
        const Quat q = rest * Turn(.25 * scale * (1 - std::cos(phase)), axis);
        const Vec3 gyro = axis * (.25 * scale * pi * std::sin(phase));
        const Vec3 accel = q.conjugate() * (delta * (scale * pi * pi * std::cos(phase)) + Vec3(9.8065, 0, 0));
        // ControllerFusion::check_abnormal consumes index zero as the
        // initial timestamp, before the first call to track().
        if (i) {
            ok &= ns - previous == tick;
            const bool before = oc.still();
            accepted += oc.track(accel, gyro, double(ns) * 1e-9, 30);
            if (before != oc.still()) {
                ++transitions;
                (oc.still() ? rise : fall) = i;
            }
        }
        previous = ns;
        stationary += oc.still();
        ok &= oc.still() == (i >= 951 && i <= 1005);
    }
    ok &= accepted == 1006 && stationary == 55 && transitions == 2 && rise == 951 && fall == 1006;
    std::printf("track accepted=%d still=%d rise=%d fall=%d boundary_ms=%ld %s\n", accepted, stationary,
                rise, fall, (fall - (rise - 1)) * tick / 1'000'000, ok ? "PASS" : "FAIL");
    return ok;
}

int main() {
    bool ok = smoother(.1, 1);
    ok &= smoother(0, 1);
    ok &= smoother(.1, 0);
    ok &= stillness();
    return ok ? 0 : 1;
}
