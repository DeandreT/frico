// SPDX-License-Identifier: MIT
// Include the pinned wrapper to own its Runner and observe the publication barrier.
#include "pico4_ctrack.cpp"
#include "ctrack_timing.hpp"
#include <cjson/cJSON.h>
#define main engine_fixture_main
#include "ctrack_motion.cpp"
#undef main

using Levers = std::array<Vec3, 2>;

// Independently read XYZ metres by key, without relying on the wrapper's hand order.
static Levers read_xyz(const fs::path &path) {
    std::ifstream file(path);
    std::string text(std::istreambuf_iterator<char>(file), {});
    std::unique_ptr<cJSON, decltype(&cJSON_Delete)> root(cJSON_Parse(text.c_str()), cJSON_Delete);
    Levers result;
    for (Hand h : {kLeft, kRight}) {
        auto *a = cJSON_GetObjectItemCaseSensitive(root.get(), h == kLeft ? "left" : "right");
        if (cJSON_GetArraySize(a) != 3)
            throw std::runtime_error("lever shape");
        for (int i = 0; i < 3; ++i)
            result[h][i] = cJSON_GetNumberValue(cJSON_GetArrayItem(a, i));
        if (!(result[h].norm() > 0 && result[h].norm() < .2))
            throw std::runtime_error("lever units");
    }
    return result;
}

// W to Y-up: (-y,x,z). Permute the quaternion vector part as well, because
// both bases change. Rotate the aim-local lever before adding it in world space.
static Pose aim_truth(const Pose &p, Vec3 lever) {
    Quat q(p.q.w(), -p.q.y(), p.q.x(), p.q.z());
    return {q, Vec3(-p.t.y(), p.t.x(), p.t.z()) + q * lever};
}

struct Error {
    double mm = 0, deg = 0;
    void add(const Pose &p, const Pose &target) {
        mm = std::max(mm, 1000 * (p.t - target.t).norm());
        deg = std::max(deg, angle(p.q, target.q));
    }
};

struct Stage {
    Error worst;
    int misses = 0;
    void check(const Pose &p, const Pose &target) {
        if (!p.t.allFinite() || !(std::abs(p.q.norm() - 1) < 1e-5))
            throw std::runtime_error("nonfinite stage");
        worst.add(p, target);
        misses += (p.t - target.t).norm() >= .005 || angle(p.q, target.q) >= 2;
    }
    void report(const char *label) const {
        std::printf("%s %.6f mm %.6f deg misses=%d\n", label, worst.mm, worst.deg, misses);
    }
};

struct Window {
    Stage optical, sample, effective, before, filtered, before_adjusted, adjusted, converted;
    Error smoothing_delta, adjustment_delta, conversion_delta;
    int n = 0;
    int64_t min_p = 41'000'000, max_p = 0, min_q = 41'000'000, max_q = 0;

    void observe(const timing::Before &pre, const OutputPose &out, const HandFrameStats &st,
                 const Pose &query, const Pose &aim, const Vec3 &lever, int64_t t) {
        if (pre.sample != t || out.t_unpredicted_ns != t || out.t_ns != t + 41'000'000 ||
            !st.accepted || out.is_3dof || pre.translation < t || pre.rotation < t ||
            pre.translation > out.t_ns || pre.rotation > out.t_ns)
            throw std::runtime_error("incomplete restored-left observation");
        ++n;
        min_p = std::min(min_p, pre.translation - t);
        max_p = std::max(max_p, pre.translation - t);
        min_q = std::min(min_q, pre.rotation - t);
        max_q = std::max(max_q, pre.rotation - t);
        auto model = [](int64_t at) { return truth(kLeft, at, 3).pose; };
        auto to_aim = [&](const Pose &p) { return aim_truth(p, lever); };
        const Pose now = to_aim(model(t)), stamp = to_aim(model(out.t_ns));
        optical.check(to_aim(st.T_WM), now);
        sample.check(to_aim(out.T_WM_unpredicted), now);
        // The two channels can represent different instants. Compare the model
        // origin and rotation separately; no single aim pose exists at split times.
        effective.check(pre.pose, Pose(model(pre.rotation).q, model(pre.translation).t));
        before.check(to_aim(pre.pose), stamp);
        filtered.check(to_aim(out.T_WM), stamp);
        smoothing_delta.add(to_aim(out.T_WM), to_aim(pre.pose));
        OutputPose copy = out;
        copy.T_WM = pre.pose;
        copy.v = pre.velocity;
        before_adjusted.check(to_aim(predict_output(copy, t).T_WM), now);
        adjusted.check(to_aim(query), now);
        converted.check(aim, now);
        adjustment_delta.add(to_aim(query), to_aim(out.T_WM));
        conversion_delta.add(aim, to_aim(query));
    }

    void report(int expected) const {
        if (n != expected)
            throw std::runtime_error("missing stage samples");
        std::printf("restored L n=%d horizons ms p=%.6f..%.6f q=%.6f..%.6f\n", n,
                    min_p * 1e-6, max_p * 1e-6, min_q * 1e-6, max_q * 1e-6);
        optical.report("optical");
        sample.report("sample");
        effective.report("effective-model");
        before.report("before-at-stamp");
        filtered.report("filtered-at-stamp");
        before_adjusted.report("before-adjusted");
        adjusted.report("adjusted");
        converted.report("converted");
        std::printf("max changes mm/deg smooth=%.6f/%.6f adjust=%.6f/%.6f convert=%.8f/%.8f\n",
                    smoothing_delta.mm, smoothing_delta.deg, adjustment_delta.mm, adjustment_delta.deg,
                    conversion_delta.mm, conversion_delta.deg);
    }
};

struct Result {
    int first = -1, tracked = 0, losses = 0, accepted = 0, valid = 0, flagged = 0;
    int scored = 0, fresh = 0, strict = 0, still = 0, predicted = 0, held = 0, bad = 0;
    int misses = 0, first_miss = -1, last_miss = -1;
    Error conversion, motion, peak, fallback, unpredicted, lookup_delta, optical;
};

#include "ctrack_bound.hpp"
#include "ctrack_shadow.hpp"

struct Session {
    const Rig &rig;
    const Models &models;
    const Levers &xyz;
    std::mutex mutex;
    std::condition_variable published;
    int64_t now = 2'000'000'000, imu_time = 0, image_time = 0;
    OutputPose raw[2];
    timing::Before pre[2];
    OutputPose previous[2];
    bool ok = true;
    std::shared_ptr<timing::Log> trace;
    uint64_t count = 0;
    pico4_ctrack wrapper{}; // Destroy Runner before the callback's other state.

    Session(const Rig &r, const Models &m, const Levers &lever, const Levers &independent)
        : rig(r), models(m), xyz(independent) {
        wrapper.lever = lever;
        auto head = [](int64_t, Pose &p) {
            p = Pose{};
            return true;
        };
        auto observe = [this](int64_t t, const Pose &, const HandFrameStats *, const OutputPose *out) {
            std::lock_guard<std::mutex> lock(mutex);
            if (!trace)
                trace = timing::logbook;
            if (!t)
                trace->batches.push_back(out[kRight].t_unpredicted_ns);
            if (t) {
                image_time = t;
                std::copy_n(out, 2, raw);
                std::copy_n(timing::latest, 2, pre);
            } else {
                imu_time = std::min(out[0].t_unpredicted_ns, out[1].t_unpredicted_ns);
            }
            published.notify_one();
        };
        wrapper.runner = std::make_unique<Runner>(r, m[0], m[1], head, FusionParams{}, observe);
    }

    void run(const char *name, int frames, int lit, int moving, int acquire, int blackout = 0) {
        auto &runner = *wrapper.runner;
        Result results[2];
        Window restored, failures;
        const bool restore = std::string(name) == "restore";
        for (int i = 0; i < frames; ++i) {
            std::array<Pose, 2> poses;
            for (int j = 0; j < frame / tick; ++j, now += tick)
                for (Hand h : {kLeft, kRight}) {
                    auto input = truth(h, now, moving);
                    runner.push_imu(h, input.sample);
                    poses[h] = input.pose;
                }
            const auto t = now - tick;
            Exposure images(rig, models, poses, lit);
            // drain() by itself does not guarantee that queued IMU was consumed.
            {
                std::unique_lock<std::mutex> lock(mutex);
                if (!published.wait_for(lock, std::chrono::seconds(2), [&] { return imu_time == t; }))
                    throw std::runtime_error("IMU publication barrier");
            }
            runner.push_frames(t, images.views);
            runner.drain();
            auto stats = runner.stats();
            ++count;
            if (image_time != t || stats.frame_sets != count || stats.solved != count || stats.dropped ||
                stats.no_head || stats.imu_timeouts || stats.imu_samples[0] != count * 10 ||
                stats.imu_samples[1] != count * 10)
                throw std::runtime_error("runner delivery mismatch");
            for (Hand h : {kLeft, kRight}) {
                Result &s = results[h];
                auto &st = stats.last[h];
                auto &o = raw[h];
                const int bit = 1 << h;
                if (st.tracked_after && s.first < 0)
                    s.first = i;
                s.tracked += st.tracked_after;
                s.losses += st.tracked_before && !st.tracked_after;
                s.accepted += st.accepted;
                s.predicted += o.t_ns != t;
                // Default non-strike path adds 2 ms to the 39 ms base horizon.
                if (o.t_unpredicted_ns != t || (o.t_ns != t && o.t_ns != t + 41'000'000))
                    ++s.bad;
                xrt_space_relation rel{};
                bool valid = pico4_ctrack_get_aim(
                    &wrapper, h == kLeft ? PICO4_BLEMCU_LEFT : PICO4_BLEMCU_RIGHT, t, &rel);
                const auto flags = rel.relation_flags;
                bool flagged = flags & XRT_SPACE_RELATION_POSITION_TRACKED_BIT;
#ifdef CTRACK_CANDIDATE
                if (valid && int(flags) != (o.is_3dof ? 31 : 63))
                    ++s.bad;
#endif
                if (std::string(name) == "left" && h == kRight && i >= 45)
                    shadow::visibility(t, o, valid, flags, st);
                s.valid += valid;
                s.flagged += flagged;
                if (valid && !flagged && previous[h].has_position &&
                    (previous[h].T_WM_unpredicted.t - o.T_WM_unpredicted.t).norm() < 1e-9)
                    ++s.held;
                previous[h] = o;
                if (valid != (o.valid && o.has_position) || flagged != (valid && !o.is_3dof))
                    ++s.bad;
                if (valid && (!(flags & XRT_SPACE_RELATION_POSITION_VALID_BIT) ||
                              !(flags & XRT_SPACE_RELATION_ORIENTATION_VALID_BIT) ||
                              !(flags & XRT_SPACE_RELATION_ORIENTATION_TRACKED_BIT)))
                    ++s.bad;
                if (!(lit & bit) && (st.accepted || (!(blackout & bit) && (valid || st.tracked_after))))
                    ++s.bad;
                if ((lit & bit) && (!(acquire & bit) || s.first >= 0) && !st.tracked_after)
                    ++s.bad;
                bool score = (lit & bit) && (!(acquire & bit) || (s.first >= 0 && i > s.first + 5));
                if (score) {
                    ++s.scored;
                    s.fresh += st.accepted;
                    s.strict += flagged;
                    s.still += valid && !flagged && o.still;
                    if (!valid || (!flagged && ((moving & bit) || !o.still)))
                        ++s.bad;
                }
                if (!valid)
                    continue;
                auto q = rel.pose.orientation;
                auto p = rel.pose.position;
                Quat rotation(q.w, q.x, q.y, q.z);
                Vec3 position(p.x, p.y, p.z);
                if (!position.allFinite() || !(std::abs(rotation.norm() - 1) < 1e-5)) {
                    ++s.bad;
                    continue;
                }
                Pose actual(rotation, position);
                if (restore && h == kLeft && score)
                    shadow::save(i, t, pre[h], o, actual);
                if (restore && h == kLeft && score && i >= 8 && i <= 48) {
                    auto query = runner.pose_at(h, t).T_WM;
                    restored.observe(pre[h], o, st, query, actual, xyz[h], t);
                    if (i <= 16)
                        failures.observe(pre[h], o, st, query, actual, xyz[h], t);
                }
                s.conversion.add(actual, aim_truth(runner.pose_at(h, t).T_WM, xyz[h]));
                if (score) {
                    auto target = aim_truth(poses[h], xyz[h]);
                    if (bound::enabled && h == kLeft && restore && i >= 8 && i <= 16)
                        bound::capture(i, t, o, actual, target, flagged && st.accepted && st.tracked_after);
#ifdef CTRACK_CANDIDATE
                    if ((h == kRight && std::string(name) == "right" && i < 5) ||
                        (actual.t - target.t).norm() >= .005 || angle(actual.q, target.q) >= 2)
                        std::printf("query %s %c set=%d mm=%.6f deg=%.6f flags=%d lead_ns=%ld\n",
                                    name, h ? 'R' : 'L', i, 1000*(actual.t-target.t).norm(),
                                    angle(actual.q,target.q),int(flags),o.t_ns-t);
#endif
                    auto sample = aim_truth(o.T_WM_unpredicted, xyz[h]);
                    s.motion.add(actual, target);
                    s.unpredicted.add(sample, target);
                    s.lookup_delta.add(actual, sample);
                    if (st.accepted)
                        s.optical.add(aim_truth(st.T_WM, xyz[h]), target);
                    if ((actual.t - target.t).norm() >= .005 || angle(actual.q, target.q) >= 2) {
                        if (!s.misses++)
                            s.first_miss = i;
                        s.last_miss = i;
                    }
                    s.peak.add(actual, aim_truth(truth(h, t, 0).pose, xyz[h]));
                } else if (lit & bit && !flagged) {
                    s.fallback.add(actual, aim_truth(poses[h], xyz[h]));
                }
            }
        }
        if (restore) {
            restored.report(41);
            failures.report(9);
            shadow::reference(restored, failures);
        }
        for (Hand h : {kLeft, kRight}) {
            const auto &s = results[h];
            int bit = 1 << h;
            bool pass = !s.bad && s.conversion.mm < .01 && s.conversion.deg < .001;
            if (lit & bit) {
                if (acquire & bit)
                    pass &= s.first >= 2 && s.first < 30;
                pass &= !s.losses && s.scored && 10 * s.fresh >= 9 * s.scored && s.motion.mm < 5 &&
                        s.motion.deg < 2;
            }
            if (blackout & bit)
                pass &= s.losses == 1 && s.valid == frames && s.held > 0 && s.flagged < frames &&
                        !runner.stats().last[h].tracked_after;
            std::printf(
                "%s %c %s lock=%d tracked=%d/%d losses=%d accepted=%d valid=%d flagged=%d predicted=%d "
                "score=%d fresh=%d strict=%d still=%d held=%d bad=%d conversion=%.7f/%.7f "
                "peak=%.3f/%.3f err=%.3f/%.3f prelock=%.3f/%.3f\n",
                name, h ? 'R' : 'L', pass ? "PASS" : "FAIL", s.first, s.tracked, frames, s.losses, s.accepted,
                s.valid, s.flagged, s.predicted, s.scored, s.fresh, s.strict, s.still, s.held, s.bad, s.conversion.mm,
                s.conversion.deg, s.peak.mm, s.peak.deg, s.motion.mm, s.motion.deg, s.fallback.mm,
                s.fallback.deg);
            if (s.scored)
                std::printf("optical=%.3f/%.3f unpredicted=%.3f/%.3f lookup_delta=%.3f/%.3f "
                            "misses=%d first=%d last=%d\n",
                            s.optical.mm, s.optical.deg, s.unpredicted.mm, s.unpredicted.deg,
                            s.lookup_delta.mm, s.lookup_delta.deg, s.misses, s.first_miss, s.last_miss);
            if (bound::enabled)
                bound::record(s, pass, restore && h == kLeft);
            shadow::baseline(s, pass, restore && h == kLeft);
            ok &= pass;
        }
    }
};

int main(int argc, char **argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
#ifndef CTRACK_CANDIDATE
    bound::enabled = argc == 3 && std::string_view(argv[2]) == "--conditional-bound";
#endif
    if (argc != 2 && !bound::enabled)
        return 2;
    if (bound::enabled)
        bound::controls();
    shadow::controls();
    fs::path path(argv[1]);
    Models models;
    Levers lever;
    std::string error;
    if (!load_led_models(path / "led-models.json", models[0], models[1], error) ||
        !load_lever_arms(path / "lever-arm.json", lever, error))
        return 2;
    auto xyz = read_xyz(path / "lever-arm.json");
    for (Hand h : {kLeft, kRight})
        if (!((lever[h] - xyz[h]).norm() < 1e-10))
            return 2;
    auto rig = cameras();
    Session left(rig, models, lever, xyz), right(rig, models, lever, xyz), both(rig, models, lever, xyz);
    left.run("left-lit", 50, 1, 0, 1);
    right.run("right-lit", 50, 2, 0, 2);
    both.run("rest", 50, 3, 0, 3);
    both.run("left", 50, 3, 1, 0);
    both.run("right", 50, 3, 2, 0);
    both.run("opposed", 50, 3, 3, 0);
    both.run("occluded", 100, 2, 3, 0, 1);
    both.run("restore", 50, 3, 3, 1);
    std::printf("Delivered %llu sets, 10 IMU/hand/set, no drops, missing heads or timeouts\n",
                (unsigned long long)(left.count + right.count + both.count));
    for (Session *session : {&left, &right, &both})
        session->wrapper.runner->stop();
    shadow::report(*left.trace, *right.trace, *both.trace, xyz[kLeft]);
    if (bound::enabled)
        return bound::report(xyz[kLeft], left.count == 50 && right.count == 50 && both.count == 350);
    return left.ok && right.ok && both.ok ? 0 : 1;
}
