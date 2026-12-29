// SPDX-License-Identifier: MIT
// Included only by the native aim fixture. No estimator or runner writes.
#pragma once
#include <string_view>

namespace bound {
static bool enabled;
constexpr double limit = .005, pad = 0.00000025; // metres, including XRT float conversion
constexpr double angle_pad = .0001; // degrees
constexpr int64_t horizon = 25'000'000;
constexpr int max_depth = 8;

struct Point {
    Vec3 error;
    double degrees;
};
struct Certificate {
    double lower, upper_angle;
    int64_t witness = -1;
    double witness_upper = 0;
    int depth = 0;
};

// The closest chord point supplies a separating direction. Project BOTH
// endpoints: even an imperfect choice of direction gives a lower bound.
static double chord(Vec3 a, Vec3 b) {
    const Vec3 d = b - a;
    const double u = d.squaredNorm() > 0 ? std::clamp(-a.dot(d) / d.squaredNorm(), 0., 1.) : 0;
    const Vec3 p = a + u * d;
    if (p.norm() < 1e-12)
        return 0;
    return std::max(0., std::min(a.dot(p), b.dot(p)) / p.norm());
}

template <typename Evaluate>
static Certificate enclose(const Evaluate &at, double curvature, double angular_speed,
                           int64_t l, int64_t r, Point a, Point b, int depth = 0) {
    const double seconds = (r - l) * 1e-9;
    Certificate c{chord(a.error, b.error) - curvature * seconds * seconds / 8 - pad,
                  std::max(a.degrees, b.degrees) + angular_speed * seconds * .5 * 180 / pi + angle_pad};
    c.depth = depth;
    if (a.error.norm() + pad < limit || b.error.norm() + pad < limit) {
        c.witness = a.error.norm() + pad < limit ? l : r;
        c.witness_upper = c.witness == l ? a.error.norm() + pad : b.error.norm() + pad;
    }
    if ((c.lower > limit || c.witness >= 0) && c.upper_angle < 2)
        return c;
    if (depth == max_depth || (curvature == 0 && angular_speed == 0 && a.error == b.error))
        return c;
    const auto mid = l + (r - l) / 2;
    const Point m = at(mid);
    auto left = enclose(at, curvature, angular_speed, l, mid, a, m, depth + 1);
    if (left.witness >= 0 && c.upper_angle < 2) {
        c.witness = left.witness;
        c.witness_upper = left.witness_upper;
        c.depth = left.depth;
        return c;
    }
    auto right = enclose(at, curvature, angular_speed, mid, r, m, b, depth + 1);
    c = left.witness >= 0 ? left : right;
    c.lower = std::min(left.lower, right.lower);
    c.upper_angle = std::max(left.upper_angle, right.upper_angle);
    c.depth = std::max(left.depth, right.depth);
    return c;
}

static void controls() {
    auto line = [](int64_t t) -> Point { return {Vec3(.006, .002 * (2.*t/horizon-1), 0), 0}; };
    auto crossing = [](int64_t t) -> Point { return {Vec3(.006 * (2.*t/horizon-1), 0, 0), 0}; };
    auto edge = [](int64_t) -> Point { return {Vec3(.005, 0, 0), 0}; };
    auto bend = [](int64_t t) -> Point {
        const double x = t * 1e-9 - .0125;
        return {Vec3(.0049 + x*x, 0, 0), 0};
    };
    auto check = [](auto fn, double m) { return enclose(fn, m, 0, 0, horizon, fn(0), fn(horizon)); };
    auto a = check(line, 0), b = check(crossing, 0), c = check(edge, 0), d = check(bend, 2);
    const Pose probe(Quat(Turn(pi/2, Vec3::UnitZ())), Vec3(1,2,3));
    const Pose rotated = aim_truth(probe, Vec3(.01,0,0));
    OutputPose input{};
    input.valid = true;
    input.t_ns = 41'000'000;
    input.v = Vec3(1,0,0);
    input.omega = Vec3(0,0,.001);
    const auto quiet = predict_output(input, horizon);
    input.omega.z() = 1;
    const auto turning = predict_output(input, horizon);
    if (std::abs(a.lower - (.006 - pad)) > 1e-12 || a.depth || b.witness != horizon/2 ||
        c.lower > limit || c.witness >= 0 || d.witness != horizon/2 ||
        (rotated.t - Vec3(-2,1.01,3)).norm() > 1e-12 ||
        std::abs(quiet.T_WM.t.x() + .016) > 1e-12 || quiet.T_WM.q.z() != 0 ||
        std::abs(turning.T_WM.q.z() + std::sin(.008)) > 1e-12)
        throw std::runtime_error("continuous certificate controls failed");
    std::puts("Chord, interior crossing, strict boundary and curvature controls passed");
}

struct Snapshot {
    OutputPose output;
    Pose actual, target;
};
static std::array<Snapshot, 9> snapshots;
static int captured, scored, fresh, tracked, misses, restored;
static bool aligned = true;

static void capture(int i, int64_t t, const OutputPose &o, Pose actual, Pose target, bool fresh_track) {
    aligned &= captured == i-8 && t == 14'036'000'000L + i * frame && o.t_unpredicted_ns == t &&
               o.t_ns == t + 41'000'000 && fresh_track && o.valid && o.has_position && !o.is_3dof &&
               (actual.t - target.t).norm() > limit && angle(actual.q, target.q) < 2;
    snapshots[i-8] = {o, actual, target};
    ++captured;
}

static void record(const Result &s, bool pass, bool restore) {
    scored += s.scored;
    fresh += s.fresh;
    tracked += s.strict;
    misses += s.misses;
    aligned &= !s.bad && s.conversion.mm < .000018 && s.conversion.deg < .000003;
    if (!restore) {
        aligned &= pass;
        return;
    }
    ++restored;
    auto matches = [](double value, double published) { return std::abs(value - published) < .0005; };
    aligned &= !pass && s.first == 2 && !s.losses && s.scored == 42 && s.misses == 9 &&
               s.first_miss == 8 && s.last_miss == 16 &&
               matches(s.motion.mm, 7.174) && matches(s.motion.deg, .406) &&
               matches(s.optical.mm, .725) && matches(s.optical.deg, .341) &&
               matches(s.unpredicted.mm, .466) && matches(s.unpredicted.deg, .396);
}

static Certificate classify(const Snapshot &s, const Vec3 &lever) {
    const auto &o = s.output;
    const auto t = o.t_unpredicted_ns;
    const double speed = o.omega.norm();
    if (!(lever.norm() > 0 && lever.norm() < .2 && speed < 10 && o.v.norm() < 10 &&
          o.T_WM.t.norm() < 1 && std::abs(o.T_WM.q.norm()-1) < 1e-10 &&
          t >= 14'000'000'000L && t + horizon < 16'000'000'000L))
        throw std::runtime_error("snapshot outside numerical or motion domain");
    const double w = speed > .001 ? speed : 0;
    auto at = [&](int64_t age) -> Point {
        const auto request = t + age;
        auto predicted = predict_output(o, request);
        const double dt = (request - o.t_ns) * 1e-9;
        Quat q = o.T_WM.q;
        if (w > 0)
            q = (q * Turn(w * dt, o.omega / w)).normalized();
        if (predicted.t_ns != request || std::abs(predicted.T_WM.q.norm()-1) > 1e-10 ||
            angle(q, predicted.T_WM.q) > 1e-8 ||
            (predicted.T_WM.t - o.T_WM.t - dt * o.v).norm() > 1e-12)
            throw std::runtime_error("predictor branch mismatch");
        const Pose aim = aim_truth(predicted.T_WM, lever);
        const Pose target = aim_truth(truth(kLeft, request, 3).pose, lever);
        if (age == 0 && ((aim.t-s.actual.t).norm() > pad || angle(aim.q,s.actual.q) > angle_pad ||
                         (target.t-s.target.t).norm() > 1e-12 || angle(target.q,s.target.q) > 1e-8))
            throw std::runtime_error("exposure alignment mismatch");
        return {aim.t - target.t, angle(aim.q, target.q)};
    };
    // Translation is affine. Bound the two rotating lever accelerations
    // and raised-cosine truth translation with upward-rounded constants.
    const double curvature = .087 * 4.935 + lever.norm() * (w*w + 1.389);
    return enclose(at, curvature, w + .393, 0, horizon, at(0), at(horizon));
}

static int report(const Vec3 &lever, bool delivered) {
    if (!(delivered && aligned && restored == 1 && captured == 9 &&
          scored == 660 && fresh == 660 && tracked == 655 && misses == 9)) {
        std::puts("EXPOSURE MISMATCH: no conditional result");
        return 2;
    }
    std::puts("Original exposure failure reproduced; conditional on the same selected snapshot");
    for (int i = 0; i < 9; ++i) {
        const auto c = classify(snapshots[i], lever);
        const char *result = c.lower > limit ? "all-age miss" :
                             c.witness >= 0 ? "counterexample" : "unresolved";
        std::printf("set=%d %s lower_mm=%.6f angle_upper_deg=%.6f depth=%d", i+8, result,
                    std::floor(c.lower*1e9)/1e6, std::ceil(c.upper_angle*1e6)/1e6, c.depth);
        if (c.witness >= 0)
            std::printf(" witness_ns=%lld upper_mm=%.6f", (long long)c.witness,
                        std::ceil(c.witness_upper*1e9)/1e6);
        std::puts("");
    }
    return 0;
}
} // namespace bound
