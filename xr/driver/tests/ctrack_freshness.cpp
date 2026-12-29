// SPDX-License-Identifier: MIT
// Enter the connected caller path directly. No radio or driver simulation.
#include "pico4_ctrack.cpp"
#define main engine_fixture_main
#include "ctrack_motion.cpp"
#undef main

static Vec3 vector_of(xrt_vec3 v) {
    return {v.x, v.y, v.z};
}

struct Reading {
    bool returned, ov, ot, pv, pt, lv, av;
    double speed, spin;
    Pose pose;
    bool tracked() const {
        return returned && ov && ot && pv && pt;
    }
    bool moving() const {
        return lv && av && speed > 1e-6 && spin > 1e-6;
    }
};

static Reading read_aim(pico4_ctrack &wrapper, Hand h, int64_t t) {
    xrt_space_relation rel{};
    bool got = pico4_ctrack_get_aim(&wrapper, h == kLeft ? PICO4_BLEMCU_LEFT : PICO4_BLEMCU_RIGHT, t, &rel);
    auto has = [&](auto flag) { return (rel.relation_flags & flag) != 0; };
    auto q = rel.pose.orientation;
    return {got,
            has(XRT_SPACE_RELATION_ORIENTATION_VALID_BIT),
            has(XRT_SPACE_RELATION_ORIENTATION_TRACKED_BIT),
            has(XRT_SPACE_RELATION_POSITION_VALID_BIT),
            has(XRT_SPACE_RELATION_POSITION_TRACKED_BIT),
            has(XRT_SPACE_RELATION_LINEAR_VELOCITY_VALID_BIT),
            has(XRT_SPACE_RELATION_ANGULAR_VELOCITY_VALID_BIT),
            vector_of(rel.linear_velocity).norm(),
            vector_of(rel.angular_velocity).norm(),
            got ? Pose(Quat(q.w, q.x, q.y, q.z), vector_of(rel.pose.position)) : Pose{}};
}

static bool trial(const Rig &rig, const Models &models, const std::array<Vec3, 2> &levers, bool silent) {
    std::mutex mutex;
    std::condition_variable ready;
    int64_t image = 0, seen[2]{};
    OutputPose raw[2];
    pico4_blemcu_order order[2]{};
    pico4_ctrack wrapper{};
    wrapper.lever = levers;
    auto observe = [&](int64_t t, const Pose &, const HandFrameStats *, const OutputPose *out) {
        std::lock_guard<std::mutex> lock(mutex);
        if (t) {
            image = t;
            std::copy_n(out, 2, raw);
        } else {
            for (Hand h : {kLeft, kRight})
                seen[h] = out[h].t_unpredicted_ns;
        }
        ready.notify_one();
    };
    wrapper.runner = std::make_unique<Runner>(
        rig, models[0], models[1],
        [](int64_t, Pose &p) {
            p = Pose{};
            return true;
        },
        FusionParams{}, observe);
    Runner &runner = *wrapper.runner;
    int64_t now = 2'000'000'000;
    int bad = 0, stale = 0, unsafe = 0, stale_ot = 0, stale_pt = 0, stale_motion = 0;
    int held = 0, dark_ot = 0, dark_pt = 0, dark_valid = 0, dark_body = 0, dark_engine = 0;
    int right_ok = 0, recovered = -1, recovered_sets = 0, old_stamp = 0, beyond = 0;
    OutputPose prev;
    Pose last_aim;
    const char *label = silent ? "silent" : "fresh";
    for (int i = 0; i < 200; ++i) {
        const bool dark = i >= 63 && i < 150;
        const bool skip = dark && silent;
        std::array<Pose, 2> poses;
        for (int j = 0; j < frame / tick; ++j, now += tick)
            for (Hand h : {kLeft, kRight}) {
                auto input = truth(h, now, i < 50 ? 0 : 3);
                poses[h] = input.pose;
                if (h == kLeft && skip)
                    continue;
                if (!pico4_blemcu_order_accept(&order[h], now))
                    throw std::runtime_error("input order");
                runner.push_imu(h, input.sample);
            }
        const int64_t t = now - tick;
        Exposure images(rig, models, poses, dark ? 2 : 3);
        {
            std::unique_lock<std::mutex> lock(mutex);
            if (!ready.wait_for(lock, std::chrono::seconds(2),
                                [&] { return seen[1] == t && (skip || seen[0] == t); }))
                throw std::runtime_error("input publication barrier");
        }
        runner.push_frames(t, images.views);
        runner.drain();
        const auto stats = runner.stats();
        if (image != t || stats.solved != uint64_t(i + 1) || stats.dropped || stats.no_head)
            throw std::runtime_error("missing set");
        auto l = read_aim(wrapper, kLeft, t), r = read_aim(wrapper, kRight, t);
        const auto &st = stats.last[kLeft];
        const auto &o = raw[kLeft];
        const int64_t age = t - order[kLeft].newest_ns, delta = t - o.t_ns;
        bool fresh = pico4_blemcu_order_fresh(&order[kLeft], t);
        if (i >= 50) {
            if (r.tracked() && stats.last[kRight].accepted && raw[kRight].t_unpredicted_ns == t)
                ++right_ok;
            else
                ++bad;
        }
        if (i == 62) {
            if (!l.tracked() || !l.moving() || !r.moving() || !st.accepted || o.t_unpredicted_ns != t)
                ++bad;
            last_aim = l.pose;
            std::printf("%s placed left/right speed m/s %.6f/%.6f spin rad/s %.6f/%.6f\n", label, l.speed,
                        r.speed, l.spin, r.spin);
        }
        if (dark) {
            if (st.accepted || o.t_unpredicted_ns != order[kLeft].newest_ns ||
                fresh != (age < PICO4_BLEMCU_STALE_NS))
                ++bad;
            dark_body += st.has_body;
            dark_engine += st.tracked_after;
            dark_ot += l.ot;
            dark_pt += l.pt;
            dark_valid += l.returned && l.ov && l.pv;
            held += l.returned && l.pv && !l.pt && prev.has_position &&
                    (o.T_WM_unpredicted.t - prev.T_WM_unpredicted.t).norm() < 1e-9;
            if (!fresh) {
                ++stale;
                stale_ot += l.ot;
                stale_pt += l.pt;
                stale_motion += l.moving();
                unsafe += l.ot || l.pt || l.lv || l.av || l.speed > 1e-6 || l.spin > 1e-6;
            }
            auto queried = runner.pose_at(kLeft, t);
            if (delta > 1'000'000'000) {
                ++beyond;
                old_stamp += queried.t_ns == t && queried.t_unpredicted_ns == order[kLeft].newest_ns &&
                             (queried.T_WM.t - o.T_WM.t).norm() < 1e-9 &&
                             angle(queried.T_WM.q, o.T_WM.q) < 1e-6;
            }
            int elapsed = (i - 62) * 40;
            if (elapsed == 160 || elapsed == 200 || elapsed == 240 || elapsed == 1040 || elapsed == 1080 ||
                elapsed == 3480)
                std::printf("%s dark=%d age=%.0f stampDelta=%.0f fresh=%d body=%d engine=%d status=%d "
                            "still=%d got=%d OV/OT/PV/PT=%d%d%d%d LV/AV=%d%d speed=%.6f spin=%.6f "
                            "fromLastAim=%.3fmm/%.3fdeg\n",
                            label, elapsed, age * 1e-6, delta * 1e-6, fresh, st.has_body, st.tracked_after,
                            int(runner.status(kLeft)), pico4_ctrack_still(&wrapper, PICO4_BLEMCU_LEFT),
                            l.returned, l.ov, l.ot, l.pv, l.pt, l.lv, l.av, l.speed, l.spin,
                            1000 * (l.pose.t - last_aim.t).norm(), angle(l.pose.q, last_aim.q));
        }
        if (i >= 150) {
            bool back = fresh && o.t_unpredicted_ns == t && st.accepted && st.tracked_after && l.tracked();
            if (back && recovered < 0)
                recovered = i - 150;
            if (i == 150 || (back && recovered == i - 150))
                std::printf(
                    "%s restore=%d sampleAge=%.0f accepted=%d status=%d got=%d OV/OT/PV/PT=%d%d%d%d\n", label,
                    i - 150, age * 1e-6, st.accepted, int(runner.status(kLeft)), l.returned, l.ov, l.ot, l.pv,
                    l.pt);
            recovered_sets += back;
            if (i >= 179 && !back)
                ++bad;
        }
        prev = o;
    }
    auto stats = runner.stats();
    if (stats.imu_samples[0] != (silent ? 1130u : 2000u) || stats.imu_samples[1] != 2000 ||
        stats.imu_timeouts != (silent ? 12u : 0u) || recovered < 0 || recovered > 29)
        ++bad;
    if (silent ? stale != 83 : (stale || dark_ot != 87 || dark_valid != 87 || !held || dark_pt == 87))
        ++bad;
    std::printf("%s sets=%llu timeouts=%llu dark valid=%d body=%d engine=%d OT=%d PT=%d holds=%d "
                "stale=%d OT=%d PT=%d moving=%d unsafe=%d retainedBeyond1s=%d/%d right=%d/150 "
                "recovery=%d acceptedTracked=%d/50 otherFailures=%d\n",
                label, (unsigned long long)stats.solved, (unsigned long long)stats.imu_timeouts, dark_valid,
                dark_body, dark_engine, dark_ot, dark_pt, held, stale, stale_ot, stale_pt, stale_motion,
                unsafe, old_stamp, beyond, right_ok, recovered, recovered_sets, bad);
    return !bad && !unsafe;
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    fs::path path(argv[1]);
    Models models;
    std::array<Vec3, 2> lever;
    std::string error;
    if (!load_led_models(path / "led-models.json", models[0], models[1], error) ||
        !load_lever_arms(path / "lever-arm.json", lever, error))
        return 2;
    auto rig = cameras();
    bool control = trial(rig, models, lever, false);
    bool stopped = trial(rig, models, lever, true);
    return control && stopped ? 0 : 1;
}
