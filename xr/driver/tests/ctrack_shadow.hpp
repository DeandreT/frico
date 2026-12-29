// SPDX-License-Identifier: MIT
// Included after the original stage and exposure scoring types.
#pragma once
#include <map>

namespace shadow {
using timing::Call;
using timing::check;
constexpr int64_t start_ns = 2'000'000'000;
static int scored, strict, misses, fresh, total_calls;
static bool aligned = true;

// Rebuild all nine channels from their measurements, not from recorded
// gains or outputs. Compare every posterior before considering a shadow.
static void validate(const std::vector<Call> &calls) {
    std::array<double, 9> variance{};
    Vec3 position = Vec3::Zero(), velocity = Vec3::Zero(), rotation = Vec3::Zero();
    Quat reference = Quat::Identity();
    int generation = -1;
    int64_t last = 0;
    for (const auto &c : calls) {
        check(c.ns > last && c.complete && c.channels == 9 && c.resets >= generation &&
              c.initialized == (generation == c.resets));
        generation = c.resets;
        last = c.ns;
        if (!c.initialized) {
            reference = c.input.q;
            position = c.input.t;
            velocity = c.v;
            variance.fill(0);
        }
        Quat dq = reference.conjugate() * c.input.q;
        if (dq.w() < 0)
            dq.coeffs() *= -1;
        const double half = std::acos(std::clamp(dq.w(), -1., 1.));
        const Vec3 increment = dq.vec() * (2 * half / (std::sin(half) + 1.745e-7));
        if (!c.initialized)
            rotation = increment;
        const double noise = (c.rate ? 5. : 20.) * std::pow(c.confidence, 5);
        auto step = [&](int k, double prior, double measurement, double process, double r) {
            const double p = variance[k] + process;
            const double gain = p / (p + r);
            variance[k] = p * (1 - gain);
            check(std::abs(gain - c.gain[k]) < 1e-12 && std::abs(variance[k] - c.variance[k]) < 1e-12);
            return prior + gain * (measurement - prior);
        };
        for (int j = 0; j < 3; ++j) {
            position[j] = step(2 * j, position[j] + c.step * velocity[j], c.input.t[j], .1, noise);
            velocity[j] = step(2 * j + 1, velocity[j], c.v[j], .1, 0);
            rotation[j] = step(6 + j, rotation[j], increment[j], .5, .8 * noise);
        }
        const double a = rotation.norm();
        if (a > 0)
            reference = (reference * Turn(a, rotation / a)).normalized();
        check((position - c.output.t).norm() < 1e-12 && (velocity - c.result_v).norm() < 1e-12 &&
              reference.angularDistance(c.output.q) < 1e-8);
    }
}

#ifndef CTRACK_CANDIDATE
// Same original prior velocity, Kalman gain and ramped measurement.
// Initialization always advances 2 ms, including after reset. No clamp
// or interpolation across skipped calls within one generation.
static std::map<int64_t, Vec3> elapsed(const std::vector<Call> &calls) {
    std::map<int64_t, Vec3> positions;
    const Call *prev = nullptr;
    Vec3 p = Vec3::Zero();
    for (const auto &c : calls) {
        if (!c.initialized) {
            p = c.output.t;
        } else {
            check(prev != nullptr);
            p += prev->result_v * (double(c.ns - prev->ns) * 1e-9);
            for (int j = 0; j < 3; ++j)
                p[j] += c.gain[2 * j] * (c.input.t[j] - p[j]);
        }
        check(p.allFinite() && positions.emplace(c.ns, p).second);
        prev = &c;
    }
    return positions;
}

static void controls() {
    HighFreqSmoother filter;
    for (int i : {0, 1, 3, 4}) {
        if (i == 4) {
            filter.reset();
            timing::reset(kLeft);
        }
        timing::begin(kLeft, start_ns + i * tick);
        Vec3 p(.1 * i * .004, 0, 0), v(.1, 0, 0);
        Quat q(Turn(.01 * i, Vec3::UnitZ()));
        check(filter.update(p, v, q, 1, false));
    }
    auto &calls = timing::logbook->calls[kLeft];
    validate(calls);
    auto positions = elapsed(calls);
    double delta = 0;
    for (int i = 0; i < 4; ++i) {
        const auto &c = calls[i];
        delta = c.initialized ? (1 - c.gain[0]) * (delta + .1 * (i == 2 ? .006 : .002)) : 0;
        check(std::abs(positions.at(c.ns).x() - c.output.t.x() - delta) < 1e-12);
    }
    calls[1].output.t.x() += .0001;
    bool rejected = false;
    try {
        validate(calls);
    } catch (const std::runtime_error &) {
        rejected = true;
    }
    check(rejected);
    std::puts("Initialization, 4/8 ms, reset and corrupted-output controls passed");
}

static void baseline(const Result &s, bool pass, bool restore) {
    scored += s.scored;
    strict += s.strict;
    fresh += s.fresh;
    misses += s.misses;
    aligned &= !s.bad && s.conversion.mm < .000018 && s.conversion.deg < .000003;
    if (!restore)
        aligned &= pass;
    else
        aligned &= !pass && s.first == 2 && !s.losses && s.scored == 42 && s.strict == 42 && s.fresh == 42 &&
                   s.misses == 9 && s.first_miss == 8 && s.last_miss == 16 &&
                   std::abs(s.motion.mm - 7.174) < .0005 && std::abs(s.motion.deg - .406) < .0005;
}
static void reference(const Window &w, const Window &nine) {
    auto matches = [](const Stage &s, double mm, double deg, int failed) {
        return s.misses == failed && std::abs(s.worst.mm - mm) < .0005 && std::abs(s.worst.deg - deg) < .0005;
    };
    aligned &= matches(w.optical, .725, .341, 0) && matches(w.sample, .466, .396, 0) &&
               matches(w.effective, .818, .393, 0) && matches(w.before, 4.566, .448, 0) &&
               matches(w.filtered, 7.036, .450, 8) && matches(w.before_adjusted, 4.587, .404, 0) &&
               matches(w.adjusted, 7.174, .406, 9) && matches(w.converted, 7.174, .406, 9) &&
               std::abs(nine.smoothing_delta.mm - 2.783) < .0005;
}
#endif
struct ExposureState {
    int index;
    int64_t t;
    timing::Before pre;
    OutputPose o;
    Pose actual;
};
static std::vector<ExposureState> samples;
static void save(int i, int64_t t, const timing::Before &pre, const OutputPose &o, const Pose &actual) {
    check(i == 8 + int(samples.size()) && t == 14'036'000'000L + i * frame && t == o.t_unpredicted_ns &&
          o.t_ns == t + 41'000'000 && o.valid && !o.is_3dof && o.has_position);
    samples.push_back({i, t, pre, o, actual});
}

static int queries, valid_positions, tracked_positions, accepted, optical;
static void visibility(int64_t t, const OutputPose &o, bool valid, int flags, const HandFrameStats &st) {
    check(t == start_ns + (959 + queries * 10) * tick && o.t_unpredicted_ns == t);
    ++queries;
    valid_positions += valid && (flags & XRT_SPACE_RELATION_POSITION_VALID_BIT);
    tracked_positions += valid && (flags & XRT_SPACE_RELATION_POSITION_TRACKED_BIT);
    accepted += st.accepted;
    optical += st.tracked_after;
}
static void right_window(const timing::Log &log) {
    int n = 0, still = 0, placed = 0, held = 0, fresh_count = 0, tracked = 0, zero = 0, batched = 0,
        publications = 0;
    int held_origin = 0, fallback = 0;
    for (size_t j = 1; j < log.right.size(); ++j) {
        const auto &r = log.right[j];
        if (r.ns < start_ns + 950 * tick || r.ns > start_ns + 1006 * tick)
            continue;
        const int index = 950 + n++;
        check(r.ns == start_ns + index * tick && log.right[j - 1].ns == r.ns - tick);
        const auto &o = r.pose;
        const auto count = std::count(log.batches.begin(), log.batches.end(), r.ns);
        if (index == 950 || index == 1006) {
            std::printf(
                "right boundary=%d still=%d placed=%d 3dof=%d tracker=%d fresh=%d lead_ns=%ld IMU_batches=%ld\n",
                index, r.still, o.valid && o.has_position, o.is_3dof, r.tracked, o.t_unpredicted_ns == r.ns,
                o.t_ns - o.t_unpredicted_ns, long(count));
            continue;
        }
        still += r.still;
        placed += o.valid && o.has_position;
        held += o.is_3dof && o.has_position && (o.T_WM.t - log.right[j - 1].pose.T_WM.t).norm() < 1e-9;
        fallback += o.is_3dof;
        held_origin += o.is_3dof && o.has_position &&
                       (o.T_WM_unpredicted.t - log.right[j - 1].pose.T_WM_unpredicted.t).norm() < 1e-9;
        fresh_count += o.valid && o.t_unpredicted_ns == r.ns;
        tracked += r.tracked;
        zero += o.t_ns == r.ns;
        batched += count > 0;
        publications += count;
    }
    check(n == 57 && queries == 5);
    std::printf("right 951-1005 3dof=%d repeated_unpredicted_position=%d\n", fallback, held_origin);
    std::printf("right 951-1005 still=%d placed=%d repeated_position_3dof=%d current=%d tracker=%d zero_lead=%d "
                "distinct_IMU_batch_outputs=%d batch_callbacks=%d\n",
                still, placed, held, fresh_count, tracked, zero, batched, publications);
    std::printf("right exposures=%d accepted=%d optical_tracking=%d position_valid=%d position_tracked=%d\n",
                queries, accepted, optical, valid_positions, tracked_positions);
}

#ifdef CTRACK_CANDIDATE
#include "ctrack_candidate.hpp"
#else
static void report(const timing::Log &left, const timing::Log &right, const timing::Log &both, Vec3 lever) {
    check(aligned && scored == 660 && strict == 655 && fresh == 660 && misses == 9 && samples.size() == 42);
    for (auto log : {&left, &right, &both})
        for (const auto &calls : log->calls) {
            validate(calls);
            total_calls += int(calls.size());
        }
    std::printf("Original exposure and stage gates passed; validated %d smoother calls\n", total_calls);
    right_window(both);
    const auto &calls = both.calls[kLeft];
    auto shadow = elapsed(calls);
    Stage stamp, query, original, first_nine;
    double shift = 0, min_change = 1e9, max_change = -1e9;
    int improved = 0, new_misses = 0;
    for (const auto &s : samples) {
        auto it = std::find_if(calls.begin(), calls.end(), [&](const Call &c) { return c.ns == s.t; });
        check(it != calls.end() && it->input.t == s.pre.pose.t && it->v == s.pre.velocity &&
              it->input.q.angularDistance(s.pre.pose.q) < 1e-12 && it->output.t == s.o.T_WM.t &&
              it->output.q.angularDistance(s.o.T_WM.q) < 1e-12 && it->result_v == s.o.v);
        OutputPose copy = s.o;
        copy.T_WM.t = shadow.at(s.t);
        const auto target = [&](int64_t t) { return aim_truth(truth(kLeft, t, 3).pose, lever); };
        if (s.index <= 48)
            stamp.check(aim_truth(copy.T_WM, lever), target(copy.t_ns));
        const auto expected = target(s.t);
        const auto base = aim_truth(predict_output(s.o, s.t).T_WM, lever);
        const auto alt = aim_truth(predict_output(copy, s.t).T_WM, lever);
        check((base.t - s.actual.t).norm() < .000000018 && angle(base.q, s.actual.q) < .000003 &&
              base.q.coeffs() == alt.q.coeffs());
        original.check(base, expected);
        query.check(alt, expected);
        if (s.index <= 16)
            first_nine.check(alt, expected);
        const double before = (base.t - expected.t).norm() * 1000, after = (alt.t - expected.t).norm() * 1000;
        shift = std::max(shift, (alt.t - base.t).norm() * 1000);
        min_change = std::min(min_change, after - before);
        max_change = std::max(max_change, after - before);
        improved += after < before;
        new_misses += s.index > 16 && (after >= 5 || angle(alt.q, expected.q) >= 2);
        if (s.index <= 16 || after >= 5)
            std::printf("set=%d fixed_mm=%.6f elapsed_mm=%.6f change_mm=%+.6f\n", s.index, before, after,
                        after - before);
    }
    check(original.misses == 9);
    original.report("fixed exposure 8-49");
    stamp.report("elapsed stamp 8-48");
    query.report("elapsed exposure 8-49");
    first_nine.report("elapsed exposure 8-16");
    std::printf("peak_shift_mm=%.6f signed_error_change_mm=%+.6f..%+.6f improved=%d new_misses=%d\n", shift,
                min_change, max_change, improved, new_misses);
}
#endif
} // namespace shadow
