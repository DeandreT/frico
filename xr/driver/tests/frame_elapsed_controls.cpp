// SPDX-License-Identifier: MIT
// Link the very same ARM64 IMU object as the plugin.
#define main fixed_controls
#include "ctrack_direct.cpp"
#undef main

int main() {
    if (fixed_controls() != 0)
        return 1;
    PositionHistory history;
    HighFreqSmoother filter;
    double x = 0, variance = 0, prior_v = 0;
    auto sample = [&](int ms, double speed, double expected, bool init = false) {
        const int64_t ns = int64_t(ms) * 1'000'000;
        const double dt = PositionHistory::step(history.take(), ns);
        const double z = .0001 * ms;
        if (init) {
            x = z;
            prior_v = speed;
            variance = 0;
        }
        const double pred = x + prior_v * expected;
        const double gain = (variance + .1) / (variance + .1 + 20);
        x = pred + gain * (z - pred);
        variance = (variance + .1) * (1 - gain);
        prior_v = speed;
        Vec3 p(z, 0, 0), v(speed, 0, 0);
        Quat q = Quat::Identity();
        if ((!init && dt != expected) || !filter.update(p, v, q, 1, false, dt))
            return false;
        history.previous = ns;
        return (p - Vec3(x, 0, 0)).norm() < 1e-12 && (v - Vec3(speed, 0, 0)).norm() < 1e-12 &&
               q.coeffs() == Quat::Identity().coeffs();
    };
    if (!sample(0, .1, .002, true) || !sample(2, .1, .002) || !sample(6, .1, .004) ||
        !sample(10, -.3, .004))
        return 2;
    history.take(); // bypass a measurement, consuming the predecessor
    if (!sample(18, .1, 0) || !sample(22, .1, .004) || !sample(62, .1, 0))
        return 3;
    filter.reset();
    if (!sample(66, .1, .002, true) || PositionHistory::step(1, 1) || PositionHistory::step(2, 1))
        return 4;
    std::puts("ARM64 elapsed, prior velocity, bypass, gap and reset PASS");
    return 0;
}
