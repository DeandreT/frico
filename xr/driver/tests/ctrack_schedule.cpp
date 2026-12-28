// SPDX-License-Identifier: MIT
// Reuse the #757 stimulus and public wrapper, never its serialized Session.
#include "aim_fixture.inc"
#include "ctrack_observe.hpp"
#include <cerrno>
#include <set>
#include <map>

namespace obs = observation;
constexpr int64_t ms = 1000000, duration = 350 * frame, epoch = 2000 * ms;
static int64_t origin;
static void require(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}
static void until(int64_t ns) {
    timespec ts{ns / 1000000000, ns % 1000000000};
    int rc;
    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
    } while (rc == EINTR);
    require(!rc, "clock");
}
static Truth input(Hand h, int64_t elapsed) {
    require(elapsed >= 0 && elapsed < duration, "outside trajectory");
    return truth(h, epoch + elapsed, std::min<int64_t>(3, elapsed / epoch));
}
static int64_t converted(int64_t ns) { return std::llround((double(ns) * 1e-9) * 1e9); }
static bool same(const ImuSample &a, const ImuSample &b) {
    return a.t_ns == b.t_ns && a.accel == b.accel && a.gyro == b.gyro && a.temperature == b.temperature &&
           a.status == b.status;
}
static bool identical(const OutputPose &a, const OutputPose &b) {
    return a.valid == b.valid && a.t_ns == b.t_ns && a.t_unpredicted_ns == b.t_unpredicted_ns &&
           a.T_WM.t == b.T_WM.t && a.T_WM.q.coeffs() == b.T_WM.q.coeffs() &&
           a.T_WM_unpredicted.t == b.T_WM_unpredicted.t &&
           a.T_WM_unpredicted.q.coeffs() == b.T_WM_unpredicted.q.coeffs() && a.v_unpredicted == b.v_unpredicted &&
           a.v == b.v && a.omega == b.omega && a.a_lin == b.a_lin && a.ang_acc == b.ang_acc &&
           a.imu_only_steps == b.imu_only_steps && a.status == b.status && a.is_3dof == b.is_3dof &&
           a.still == b.still && a.has_position == b.has_position && a.optical_state == b.optical_state;
}
struct Query : obs::Call {
    xrt_space_relation rel{};
    bool ok = false;
};
static Query queries[2][16000];
static int used[2];
static int64_t sent[2][3500], delivered[350], head_times[350];
static int heads;
static void request(pico4_ctrack &wrapper, Hand h, Query &q) {
    q.role = h;
    obs::active = &q;
    q.request = obs::now();
    q.ok = pico4_ctrack_get_aim(&wrapper, h == kLeft ? PICO4_BLEMCU_LEFT : PICO4_BLEMCU_RIGHT, q.request, &q.rel);
    q.end = obs::now();
    obs::active = nullptr;
}
static bool paired(const Query &q, Hand h, int64_t prev) {
    return q.stage == 3 && q.role == h && q.selected == h && q.request > prev && q.end >= q.request &&
           q.ok == (q.input.valid && q.input.has_position) &&
           int(q.rel.relation_flags) == (q.ok ? (q.input.is_3dof ? 31 : 63) : 0);
}
static Pose returned(const Query &q) {
    auto p = q.rel.pose.position;
    auto r = q.rel.pose.orientation;
    Pose a(Quat(r.w, r.x, r.y, r.z), Vec3(p.x, p.y, p.z));
    require(a.t.allFinite() && std::abs(a.q.norm() - 1) < 1e-5, "invalid return");
    return a;
}
static Pose replay(const OutputPose &o, int64_t t, Vec3 lever) {
    double dt = (t - o.t_ns) * 1e-9;
    Pose p = o.T_WM;
    if (dt <= 1) {
        p.t += o.v * dt;
        double w = o.omega.norm();
        if (w > .001)
            p.q = (p.q * Turn(w * dt, o.omega / w)).normalized();
    }
    return aim_truth(p, lever);
}
static bool agrees(const Error &e) { return e.mm <= .01 && e.deg <= .001; }
static bool covered(const std::vector<int64_t> &times, int64_t start, int64_t stop, int64_t &gap) {
    int64_t prev = start;
    for (auto t : times)
        if (t >= start && t < stop) {
            gap = std::max(gap, t - prev);
            prev = t;
        }
    gap = std::max(gap, stop - prev);
    return gap <= 100 * ms;
}
static bool binding(Hand role, Hand selected, int64_t stamp, const ImuSample &source, const ImuSample &seen) {
    return role == selected && stamp == converted(source.t_ns) && same(source, seen);
}
static void controls(pico4_ctrack &wrapper) {
    for (Hand h : {kLeft, kRight}) {
        Query q;
        request(wrapper, h, q);
        require(paired(q, h, 0) && !q.ok && !paired(q, h == kLeft ? kRight : kLeft, 0) && !paired(q, h, q.request),
                "role or clock control");
        auto source = input(h, 0).sample, wrong = source;
        wrong.accel.x() += 1;
        require(!binding(h, h, epoch, source, wrong), "same-time payload control");
        wrong = source;
        wrong.t_ns += tick;
        require(binding(h, h, epoch, source, source) && !binding(h, h, epoch, source, wrong) &&
                    !binding(h, h, epoch + tick, source, source) &&
                    !binding(h, h, epoch, source, input(h == kLeft ? kRight : kLeft, 0).sample),
                "source control");
    }
    int64_t gap = 0;
    require(covered({100 * ms}, 0, 200 * ms, gap) && !covered({100 * ms}, 0, 200 * ms + 1, gap),
            "coverage control");
    for (int64_t dt : {-41 * ms, 0L, 9 * ms, 1100 * ms}) {
        OutputPose o{};
        o.valid = true;
        o.t_ns = epoch + 41 * ms;
        o.t_unpredicted_ns = epoch;
        o.T_WM = Pose(Quat(Turn(.3, Vec3::UnitX())), Vec3(1, 2, 3));
        o.v = Vec3(.1, .2, .3);
        o.omega = Vec3(0, 0, 1);
        obs::Call q;
        q.stage = 1;
        q.request = o.t_ns + dt;
        obs::active = &q;
        auto f = obs::observe_prediction(o, q.request);
        obs::active = nullptr;
        auto d = predict_output(o, q.request);
        Vec3 lever(.01, 0, 0);
        auto a = aim_truth(f.T_WM, lever), b = replay(q.input, q.request, lever);
        require(q.stage == 2 && identical(q.input, o) && !identical(q.input, predict_output(o, epoch)) &&
                    f.t_ns == q.request && f.T_WM.t == d.T_WM.t && f.T_WM.q.coeffs() == d.T_WM.q.coeffs() &&
                    (a.t - b.t).norm() < 1e-10 && angle(a.q, b.q) < 1e-8,
                "forwarding control");
    }
    Error divergence{};
    Pose ref;
    divergence.add(ref, Pose(ref.q, Vec3(.000011, 0, 0)));
    require(!agrees(divergence), "position divergence");
    divergence = {};
    divergence.add(ref, Pose(Quat(Turn(.00002, Vec3::UnitX())), ref.t));
    require(!agrees(divergence), "angular divergence");
    std::puts("Forwarding, replay, divergence, role, source, clock and gap controls passed");
}

struct Summary {
    int calls = 0, misses = 0;
    int64_t youngest = duration, oldest = 0;
    std::set<int> states, failed;
    Error peak;
    void add(int id, const Pose &a, const Pose &b, int64_t age) {
        youngest = std::min(youngest, age);
        oldest = std::max(oldest, age);
        ++calls;
        states.insert(id);
        peak.add(a, b);
        if ((a.t - b.t).norm() >= .005 || angle(a.q, b.q) >= 2) {
            ++misses;
            failed.insert(id);
        }
    }
    void print(int index) const {
        std::printf("group=%d requests=%d states=%zu misses=%d distinct_misses=%zu peak_mm_deg=%.5f/%.5f "
                    "ages_ns=%ld/%ld\n",
                    index, calls, states.size(), misses, failed.size(), peak.mm, peak.deg, calls ? youngest : 0,
                    oldest);
    }
};
static bool score(Hand h, Vec3 lever) {
    std::map<int64_t, int> ids;
    int64_t lag = 0, backlog = 0, step = 0;
    int64_t last_moving = 0, max_moving_gap = 0;
    int moving = 0, consecutive = 0;
    int stationary = 0, repeated = 0;
    for (int n = 0; n < 3500; ++n) {
        auto src = input(h, n * tick).sample;
        src.t_ns = origin + n * tick;
        const auto &r = obs::consumed[h][n];
        require(same(src, r.sample) && ids.emplace(converted(src.t_ns), n).second && sent[h][n] >= src.t_ns &&
                    r.begin >= src.t_ns && r.end >= r.begin,
                "IMU routing");
        lag = std::max(lag, sent[h][n] - src.t_ns);
        backlog = std::max(backlog, r.begin - src.t_ns);
        if (n)
            step = std::max(step, r.begin - obs::consumed[h][n - 1].begin);
        const auto &o = r.output;
        if (h == kRight && n >= 950 && n <= 1010) {
            bool current = o.valid && o.has_position && o.t_unpredicted_ns == converted(src.t_ns);
            if (n > 950 && n < 1006) {
                stationary += current && o.still && o.is_3dof && o.t_ns == o.t_unpredicted_ns;
                repeated += current && (o.T_WM_unpredicted.t -
                                        obs::consumed[h][n-1].output.T_WM_unpredicted.t).norm() < 1e-9;
            } else {
                std::printf("right source=%d current=%d still=%d 3dof=%d optical=%d lead_ns=%ld\n",
                            n, current, o.still, o.is_3dof, int(o.optical_state), o.t_ns-o.t_unpredicted_ns);
            }
        }
        if (o.valid && o.t_unpredicted_ns == converted(src.t_ns) && o.t_ns - o.t_unpredicted_ns == 41 * ms) {
            ++moving;
            if (last_moving) {
                max_moving_gap = std::max(max_moving_gap, src.t_ns - last_moving);
                consecutive += src.t_ns - last_moving == tick;
            }
            last_moving = src.t_ns;
        }
    }
    Summary total, phase[6], restore[50], equal[9];
    Summary former, resume;
    int held_window = 0, last_before = -1, first_after = -1;
    int64_t before_time = 0, after_time = 0;
    std::set<int> held_states;
    Error check;
    int unplaced = 0, hold = 0, lost = 0, dark = 0, acquisition = 0, stale = 0, future = 0, repeats = 0, last = -1;
    int64_t prev = origin, max_age = 0, caller_gap = 0, copy = 0, gap = 0;
    std::vector<int64_t> eligible;
    std::set<int> selected;
    int leads = 0;
    for (int i = 0; i < used[h]; ++i) {
        auto &q = queries[h][i];
        require(paired(q, h, prev), "role/clock/visibility");
        caller_gap = std::max(caller_gap, q.request - prev);
        prev = q.request;
        copy += q.copy_ns;
        int64_t t = q.request - origin;
        const auto &o = q.input;
        int n = -1;
        if (o.valid) {
            n = ids.at(o.t_unpredicted_ns);
            auto src = input(h, n * tick).sample;
            src.t_ns = origin + n * tick;
            const auto &r = obs::consumed[q.selected][n];
            require(binding(q.role, q.selected, o.t_unpredicted_ns, src, r.sample) && r.end <= q.end,
                    "unknown selected sample");
            require(identical(o, r.output), "selected output differs from source state");
            selected.insert(n);
            repeats += n == last;
            last = n;
        }
        if (!q.ok) {
            ++unplaced;
            continue;
        }
        auto a = returned(q);
        check.add(a, replay(o, q.request, lever));
        if (o.is_3dof) {
            ++hold;
            if (h == kRight && n > 950 && n < 1006) {
                ++held_window;
                held_states.insert(n);
            }
            continue;
        }
        if (o.optical_state != 1) {
            ++lost;
            continue;
        }
        auto age = q.request - o.t_unpredicted_ns;
        max_age = std::max(max_age, age);
        if (age < 0) {
            ++future;
            continue;
        }
        if (age > 25 * ms) {
            ++stale;
            continue;
        }
        if (h == kLeft && t >= 4 * epoch && t < 6 * epoch) {
            ++dark;
            continue;
        }
        if (t < 8 * frame || (h == kLeft && t >= 6 * epoch && t < 6 * epoch + 8 * frame)) {
            ++acquisition;
            continue;
        }
        eligible.push_back(t);
        auto target = aim_truth(input(h, t).pose, lever);
        leads += o.t_ns - o.t_unpredicted_ns == 41 * ms;
        total.add(n, a, target, age);
        if (h == kRight) {
            if (n <= 950) {
                last_before = n;
                before_time = t;
            } else if (n >= 1006) {
                if (first_after < 0) {
                    first_after = n;
                    after_time = t;
                    std::printf("first eligible resume age_ns=%ld flags=%d lead_ns=%ld mm=%.6f deg=%.6f\n",
                                age, int(q.rel.relation_flags), o.t_ns-o.t_unpredicted_ns,
                                (a.t-target.t).norm()*1000, angle(a.q,target.q));
                }
                if (n <= 1010)
                    resume.add(n, a, target, age);
            }
        }
        int k = t < 4 * epoch ? t / epoch : t < 6 * epoch ? 4 : 5;
        phase[k].add(n, a, target, age);
        if (h == kLeft && k == 5) {
            if (t < 6 * epoch + 17 * frame)
                former.add(n, a, target, age);
            restore[(t - 6 * epoch) / frame].add(n, a, target, age);
            if (n % 10 == 9 && n / 10 >= 308 && n / 10 <= 316)
                equal[n / 10 - 308].add(n, a, target, age);
        }
    }
    bool coverage = true;
    if (h == kLeft) {
        coverage &= covered(eligible, 8 * frame, 4 * epoch, gap);
        coverage &= covered(eligible, 6 * epoch + 8 * frame, duration, gap);
    } else
        coverage &= covered(eligible, 8 * frame, duration, gap);
    std::printf("hand=%d calls=%d selected=%zu repeats=%d unplaced=%d hold=%d lost_or_none=%d stale=%d future=%d "
                "dark=%d acquisition=%d\n",
                int(h), used[h], selected.size(), repeats, unplaced, hold, lost, stale, future, dark, acquisition);
    std::printf("moving_outputs=%d consecutive_4ms=%d max_moving_gap_ns=%ld eligible_41ms=%d\n", moving,
                consecutive, max_moving_gap, leads);
    std::printf("max_ns delivery=%ld consume_lag=%ld consume_gap=%ld age=%ld caller_gap=%ld eligible_gap=%ld "
                "mean_copy=%ld replay_mm_deg=%.8f/%.8f\n",
                lag, backlog, step, max_age, caller_gap, gap, copy / std::max(used[h], 1), check.mm, check.deg);
    total.print(-1);
    for (int k = 0; k < 6; ++k)
        phase[k].print(k);
    if (h == kLeft) {
        std::puts("Restored request-time bins");
        for (int k = 8; k < 50; ++k)
            if (k <= 17 || restore[k].misses)
                restore[k].print(k);
        std::puts("Combined request bins 8-16");
        former.print(-2);
        std::puts("Selected source exactly at restored exposure time");
        for (int k = 8; k <= 16; ++k)
            equal[k - 8].print(k);
    } else {
        std::printf("right stationary=%d repeated_origins=%d held_queries=%d held_states=%zu "
                    "flanking_sources=%d/%d requests_ns=%ld/%ld\n",
                    stationary, repeated, held_window, held_states.size(), last_before, first_after,
                    before_time, after_time);
        std::puts("Eligible right source indices 1006-1010");
        resume.print(-3);
    }
    std::printf("independent_replay=%d\n", agrees(check));
    bool sync = coverage && lag <= 25 * ms && !future && agrees(check);
    std::printf("hand=%d coverage=%d synchronized_replay=%d accuracy=%d\n", int(h), coverage, sync,
                total.calls && !total.misses);
    return sync && total.calls && !total.misses;
}

int main(int argc, char **argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    require(argc == 2, "models");
    fs::path dir(argv[1]);
    std::string error;
    Models models;
    pico4_ctrack wrapper{};
    require(load_led_models(dir / "led-models.json", models[0], models[1], error) &&
                load_lever_arms(dir / "lever-arm.json", wrapper.lever, error),
            "model");
    auto xyz = read_xyz(dir / "lever-arm.json");
    for (Hand h : {kLeft, kRight})
        require((xyz[h] - wrapper.lever[h]).norm() < 1e-10, "lever");
    auto rig = cameras();
    auto head = [](int64_t t, Pose &p) {
        require(heads < 350, "extra head");
        head_times[heads++] = t;
        p = Pose{};
        return true;
    };
    wrapper.runner = std::make_unique<Runner>(rig, models[0], models[1], head);
    controls(wrapper);
    std::vector<Exposure> frames;
    frames.reserve(350);
    std::vector<std::array<ImuSample, 2>> samples(3500);
    for (int n = 0; n < 3500; ++n) {
        std::array<Pose, 2> poses;
        for (Hand h : {kLeft, kRight}) {
            auto x = input(h, n * tick);
            samples[n][h] = x.sample;
            poses[h] = x.pose;
        }
        if (n % 10 == 9)
            frames.emplace_back(rig, models, poses, n >= 2000 && n < 3000 ? 2 : 3);
    }
    auto &runner = *wrapper.runner;
    origin = obs::now() + 250 * ms;
    std::thread imu([&] {
        for (int n = 0; n < 3500; ++n) {
            auto t = origin + n * tick;
            until(t);
            for (Hand h : {kLeft, kRight}) {
                samples[n][h].t_ns = t;
                runner.push_imu(h, samples[n][h]);
                sent[h][n] = obs::now();
            }
        }
    });
    std::thread camera([&] {
        for (int i = 0; i < 350; ++i) {
            auto t = origin + i * frame + 9 * tick;
            until(t);
            runner.push_frames(t, frames[i].views);
            delivered[i] = obs::now();
        }
    });
    auto caller = [&](Hand h) {
        until(origin);
        for (;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (obs::now() >= origin + duration)
                break;
            require(used[h] < 16000, "query overflow");
            auto &q = queries[h][used[h]];
            request(wrapper, h, q);
            if (q.request >= origin + duration)
                break;
            ++used[h];
        }
    };
    std::thread left(caller, kLeft), right(caller, kRight);
    left.join();
    right.join();
    imu.join();
    camera.join();
    // Only after both callers have finished. A final frame can leave equal-time IMU queued.
    runner.drain();
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    runner.stop();
    auto s = runner.stats();
    std::printf("frames=%lu solved=%lu replaced=%lu missing_head=%lu timeouts=%lu heads=%d IMU=%d/%d\n",
                s.frame_sets, s.solved, s.dropped, s.no_head, s.imu_timeouts, heads, obs::counts[0],
                obs::counts[1]);
    int64_t led = 0, peak = 0, sum = 0;
    int before[2]{}, after[2]{}, later[2]{};
    for (int i = 0; i < 350; ++i) {
        auto t = origin + i * frame + 9 * tick;
        require(delivered[i] >= t, "early LED");
        led = std::max(led, delivered[i] - t);
    }
    for (int i = 0; i < obs::solved; ++i) {
        const auto &x = obs::solves[i];
        require(x.stamp == head_times[i] && x.begin >= x.stamp && x.end >= x.begin, "solve clock");
        if (obs::solved == 350)
            require(x.stamp == origin + i * frame + 9 * tick, "set order");
        peak = std::max(peak, x.end - x.begin);
        sum += x.end - x.begin;
        for (Hand h : {kLeft, kRight}) {
            int d = x.before[h] - (x.stamp - origin) / tick;
            if (d == 0)
                ++after[h];
            else if (d == 1)
                ++before[h];
            else
                ++later[h];
        }
    }
    std::printf("LED_max_ns=%ld solve_mean_max_ns=%ld/%ld equal_before=%d/%d equal_after=%d/%d other=%d/%d\n", led,
                sum / std::max(1, obs::solved), peak, before[0], before[1], after[0], after[1], later[0],
                later[1]);
    bool delivery = s.frame_sets == 350 && s.solved == 350 && obs::solved == 350 && heads == 350 && !s.dropped &&
                    !s.no_head && !s.imu_timeouts && led <= frame;
    for (Hand h : {kLeft, kRight})
        require(obs::counts[h] == 3500 && s.imu_samples[h] == 3500, "missing IMU");
    bool l = score(kLeft, xyz[0]), r = score(kRight, xyz[1]);
    std::printf("delivery=%d overall=%d\n", delivery, delivery && l && r);
    return delivery && l && r ? 0 : 1;
}
