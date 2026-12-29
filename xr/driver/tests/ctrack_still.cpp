// SPDX-License-Identifier: MIT
// One source-clock history. No samples, model coordinates or images leave the process.
#include "aim_helpers.hpp"

namespace {
constexpr int64_t start = 2'000'000'000;
constexpr int samples = 3750;
constexpr int64_t gap_limit = 100'000'000;
constexpr int64_t stamp(int i) {
    return start + i * tick;
}
int64_t ns(double t) {
    return std::llround(t * 1e9);
}
void require(bool ok, const char *why) {
    if (!ok)
        throw std::runtime_error(why);
}

// Right moves along -Y in W. Zero velocity and acceleration at every join.
Truth stimulus(Hand h, int i) {
    if (h == kLeft)
        return truth(h, stamp(i), 1);
    auto a = truth(h, stamp(i), 0);
    double u = std::max(0., 1. - std::abs(i - 1750) / 500.);
    a.pose.t.y() -= .04 * u * u * u * (10 + u * (-15 + 6 * u));
    double ay = -.04 * 60 * u * (1 - u) * (1 - 2 * u) / 4;
    Vec3 m = a.pose.q.conjugate() * Vec3(9.8065, ay, 0);
    a.sample.accel = Vec3(-m.y(), m.z(), -m.x());
    return a;
}

// Independent Bernstein form in seconds; use the complement on the return leg.
Pose reference(Hand h, int i) {
    if (h == kLeft)
        return truth(h, stamp(i), 1).pose;
    double t = i / 250.;
    double x = std::clamp((t - (t < 7 ? 5 : 7)) / 2, 0., 1.);
    double d = 10 * std::pow(x, 3) * std::pow(1 - x, 2) + 5 * std::pow(x, 4) * (1 - x) + std::pow(x, 5);
    return {Quat(Turn(-.20, Vec3::UnitX()) * Turn(.38, Vec3::UnitY()) * Turn(-.23, Vec3::UnitZ())),
            Vec3(-.13, -.16 - .04 * (t < 7 ? d : 1 - d), -.50)};
}

bool consistent(const Truth &a, int i) {
    auto p = reference(kRight, i);
    Vec3 raw = a.sample.accel;
    Vec3 accel = p.q * Vec3(-raw.z(), -raw.x(), raw.y()) - Vec3(9.8065, 0, 0);
    // Six-point second derivative on one polynomial; exact zero at the three joins.
    Vec3 d = Vec3::Zero();
    if (i != 1250 && i != 1750 && i != 2250) {
        int end = i < 1250 ? 1250 : i < 1750 ? 1750 : i < 2250 ? 2250 : samples + 5;
        int sign = i + 5 > end ? -1 : 1;
        auto y = [&](int j) { return reference(kRight, i + sign * j).t.y(); };
        d.y() =
            (45 * y(0) - 154 * y(1) + 214 * y(2) - 156 * y(3) + 61 * y(4) - 10 * y(5)) / (12 * .004 * .004);
    }
    return a.sample.t_ns == stamp(i) && a.sample.gyro.isZero(0) && angle(a.pose.q, p.q) < 1e-10 &&
           (a.pose.t - p.t).norm() < 1e-12 && (accel - d).norm() < 1e-8;
}

struct Gate {
    int calls = 0;
    int64_t image = 0, before = 0, after = 0;
    Pose prior, corrected;
    bool accepted = false;
};
// Written only by the runner, read only after drain().
Gate gates[2];
} // namespace

// GNU ld forwards the ordinary out-of-line method exactly once, including its this pointer.
#define REPORT "_ZN5pico46ctrack16ControllerFusion14report_opticalERKNS0_13OpticalReportE"
using Report = OpticalResult(ControllerFusion *, const OpticalReport &);
extern Report real_report asm("__real_" REPORT);
extern Report observe_report asm("__wrap_" REPORT);
OpticalResult observe_report(ControllerFusion *f, const OpticalReport &r) {
    auto &g = gates[f->hand_];
    ++g.calls;
    g.image = ns(f->t_frame_);
    g.before = ns(f->filter().last_t);
    g.prior = Pose(f->filter().q, f->filter().p);
    auto result = real_report(f, r);
    g.after = ns(f->filter().last_t);
    g.corrected = Pose(f->filter().q, f->filter().p);
    g.accepted = result.accepted;
    return result;
}

namespace {
constexpr int common = XRT_SPACE_RELATION_POSITION_VALID_BIT | XRT_SPACE_RELATION_ORIENTATION_VALID_BIT |
                       XRT_SPACE_RELATION_ORIENTATION_TRACKED_BIT |
                       XRT_SPACE_RELATION_LINEAR_VELOCITY_VALID_BIT |
                       XRT_SPACE_RELATION_ANGULAR_VELOCITY_VALID_BIT;
constexpr int tracked = XRT_SPACE_RELATION_POSITION_TRACKED_BIT;
bool eligible(int flags, int64_t requested, int64_t source, int64_t accepted_anchor) {
    return flags == (common | tracked) && requested == source && accepted_anchor > 0 &&
           accepted_anchor <= source && source - accepted_anchor <= frame;
}

struct Coverage {
    int64_t last = 0, worst = 0;
    int count = 0;
    void add(int64_t t, bool credit) {
        if (!last)
            last = t;
        worst = std::max(worst, t - last);
        if (credit) {
            last = t;
            ++count;
        }
    }
    bool ok() const { return count && worst <= gap_limit; }
};

void controls() {
    for (int i = 1; i <= samples; ++i)
        require(consistent(stimulus(kRight, i), i), "trajectory");
    auto a = stimulus(kRight, 1400);
    a.sample.accel *= -1;
    require(!consistent(a, 1400) && !consistent(stimulus(kLeft, 1400), 1400) &&
                !consistent(stimulus(kRight, 1401), 1400),
            "acceleration/role/time controls");
    int full = common | tracked;
    require(eligible(full, start, start, start - frame) && !eligible(common, start, start, start) &&
                !eligible(full, start, start - tick, start - tick) &&
                !eligible(full, start, start + tick, start) && !eligible(full, start, start, start + tick) &&
                !eligible(full, start, start, start - frame - 1),
            "trust controls");
    Coverage c;
    c.add(start, false);
    c.add(start + gap_limit, true);
    require(c.ok(), "inclusive edge");
    c.add(start + 2 * gap_limit + 1, false);
    require(!c.ok(), "missing trailing coverage");
    std::puts("trajectory, acceleration, role, source, trust and edge controls passed");
}

struct Accuracy {
    Error origin, aim;
    Vec3 initial = Vec3::Zero();
    double span = 0;
    int n = 0, misses = 0, origin_misses = 0;
    void add(const Pose &p, const Pose &target, const Pose &requested, const Pose &expected) {
        if (!n++)
            initial = p.t;
        span = std::max(span, 1000 * (p.t - initial).norm());
        origin.add(p, target);
        aim.add(requested, expected);
        origin_misses += (p.t - target.t).norm() >= .005 || angle(p.q, target.q) >= 2;
        misses += (requested.t - expected.t).norm() >= .005 || angle(requested.q, expected.q) >= 2;
    }
    void print(const char *name) const {
        if (n)
            std::printf(" %s=%d origin=%.5f/%.5f(%d) aim=%.5f/%.5f(%d) origin_span_mm=%.7f", name, n,
                        origin.mm, origin.deg, origin_misses, aim.mm, aim.deg, misses, span);
    }
};

struct Phase {
    int sets = 0, solutions = 0, accepted = 0, changes = 0, losses = 0, consumes = 0, lock = -1;
    int scored = 0, fresh = 0, still = 0, complete = 0, pending = 0, placed = 0, flagged = 0, unsupported = 0,
        zero_lead = 0;
    double correction = 0, low = 1, high = 0, excursion = 0;
    Error optical, prior, post;
    Coverage coverage;
    Accuracy strict, hold, other;
    bool report(const char *name, Hand h, bool visible, bool acquire) const {
        bool ok = visible ? (!losses && scored && fresh * 10 >= 9 * scored && coverage.ok() &&
                             !strict.misses && !strict.origin_misses && !hold.n && !unsupported &&
                             (!acquire || (lock >= 2 && lock < 30)))
                          : (losses == 1 && !accepted && !solutions && !flagged);
        std::printf("%s %c %s sets/solutions/accepted/changed/lost=%d/%d/%d/%d/%d lock=%d "
                    "scored/fresh=%d/%d consumed=%d pending=%d still/complete=%d/%d confidence=%.5f:%.5f "
                    "placed/flagged/unsupported/zero_lead=%d/%d/%d/%d gap_ms=%.3f",
                    name, h ? 'R' : 'L', ok ? "PASS" : "FAIL", sets, solutions, accepted, changes, losses,
                    lock, scored, fresh, consumes, pending, still, complete, low, high, placed, flagged,
                    unsupported, zero_lead, coverage.worst / 1e6);
        if (accepted)
            std::printf(
                " optical=%.5f/%.5f pre=%.5f/%.5f post=%.5f/%.5f correction_mm=%.6f post_excursion_mm=%.5f",
                optical.mm, optical.deg, prior.mm, prior.deg, post.mm, post.deg, correction, excursion);
        strict.print("eligible");
        hold.print(visible ? "held" : "dark-held");
        other.print("other");
        std::puts("");
        return ok;
    }
};

struct History {
    std::mutex mutex;
    std::condition_variable done;
    int64_t ready = 0;
    int64_t anchor[2]{}, accepted[2]{};
    OutputPose previous[2];
    int first_still[2]{}, first_hold[2]{}, last_consumed[2]{};
    Coverage continuous[2];
    Error conversion;
    pico4_ctrack wrapper{};

    History(const Rig &rig, const Models &models, const Levers &lever) {
        wrapper.lever = lever;
        auto head = [](int64_t, Pose &p) {
            p = Pose{};
            return true;
        };
        auto notify = [this](int64_t image, const Pose &, const HandFrameStats *, const OutputPose *) {
            if (image)
                return;
            std::lock_guard<std::mutex> lock(mutex);
            const auto &hands = wrapper.runner->tracker_.hands_;
            ready = ns(std::min(hands[0].fusion.prev_.t, hands[1].fusion.prev_.t));
            done.notify_one();
        };
        wrapper.runner = std::make_unique<Runner>(rig, models[0], models[1], head, FusionParams{}, notify);
    }

    bool run(const Rig &rig, const Models &models, const Levers &xyz) {
        auto &r = *wrapper.runner;
        const char *names[] = {"rest", "quiet-rest", "out", "back", "blackout", "restore"};
        Phase phase[6][2];
        int skip[2] = {0, 0};
        bool pre_loss_ok = false;
        for (int i = 1; i <= samples; ++i) {
            const int k = i <= 950 ? 0 : i <= 1250 ? 1 : i <= 1750 ? 2 : i <= 2250 ? 3 : i <= 3250 ? 4 : 5;
            const int64_t t = stamp(i);
            std::array<Pose, 2> poses;
            bool queued[2];
            int64_t optical_time[2];
            // Read only while the previous pair is fully published, before either push.
            for (Hand h : {kLeft, kRight}) {
                const auto &f = r.tracker_.hands_[h].fusion;
                queued[h] = f.optical_new_;
                optical_time[h] = ns(f.optical_.t);
            }
            for (Hand h : {kLeft, kRight}) {
                auto a = stimulus(h, i);
                poses[h] = a.pose;
                r.push_imu(h, a.sample);
            }
            {
                std::unique_lock<std::mutex> lock(mutex);
                require(done.wait_for(lock, std::chrono::seconds(2), [&] { return ready == t; }),
                        "pair barrier");
            }
            // Query after the IMU publication, before the equal-time image can supply a new anchor.
            for (Hand h : {kLeft, kRight}) {
                auto &s = phase[k][h];
                const auto &f = r.tracker_.hands_[h].fusion;
                const auto &o = f.output();
                bool visible = h == kLeft || k != 4;
                bool window = visible && skip[h] && i >= skip[h];
                require(ns(f.prev_.t) == t && !f.abnormal_resets_ && !f.strike_, "IMU source or reset");
                if (queued[h] && !f.optical_new_) {
                    require(optical_time[h] < t && !o.is_3dof, "unexpected handover");
                    anchor[h] = optical_time[h] == accepted[h] ? optical_time[h] : 0;
                    if (anchor[h]) {
                        ++s.consumes;
                        last_consumed[h] = i;
                    }
                }
                if (i == 1) {
                    require(!o.valid, "initial reset");
                    continue;
                }
                const auto &published = r.out_[h];
                require(published.t_unpredicted_ns == t && published.t_ns == o.t_ns &&
                            published.T_WM.t == o.T_WM.t && published.T_WM.q.coeffs() == o.T_WM.q.coeffs() &&
                            o.valid && o.t_unpredicted_ns == t && (o.t_ns == t || o.t_ns == t + 41'000'000) &&
                            o.still == f.orientation().still(),
                        "source correspondence");
                if (o.still && !first_still[h])
                    first_still[h] = i;
                xrt_space_relation rel{};
                bool valid = pico4_ctrack_get_aim(
                    &wrapper, h == kLeft ? PICO4_BLEMCU_LEFT : PICO4_BLEMCU_RIGHT, t, &rel);
                int flags = rel.relation_flags;
                require(valid == o.has_position &&
                            flags == (valid ? (common | (o.is_3dof ? 0 : tracked)) : 0),
                        "wrapper flags");
                bool credit = eligible(flags, t, o.t_unpredicted_ns, anchor[h]);
                bool held = valid && o.is_3dof && previous[h].has_position &&
                            (previous[h].T_WM_unpredicted.t - o.T_WM_unpredicted.t).norm() < 1e-9;
                previous[h] = o;
                if (held && !first_hold[h])
                    first_hold[h] = i;
                if (window) {
                    s.coverage.add(t, credit);
                    continuous[h].add(t, credit);
                }
                if (!window && visible)
                    continue;
                s.pending += f.optical_new_;
                s.zero_lead += o.t_ns == t;
                s.still += o.still;
                s.complete += f.complete_still();
                double conf = f.orientation().confidence();
                require(std::isfinite(conf), "confidence");
                s.low = std::min(s.low, conf);
                s.high = std::max(s.high, conf);
                s.placed += valid;
                s.flagged += bool(flags & tracked);
                s.unsupported += !credit && !held;
                if (!valid)
                    continue;
                auto q = rel.pose.orientation;
                auto p = rel.pose.position;
                Pose actual(Quat(q.w, q.x, q.y, q.z), Vec3(p.x, p.y, p.z));
                require(actual.t.allFinite() && std::abs(actual.q.norm() - 1) < 1e-5 &&
                            o.T_WM_unpredicted.t.allFinite() &&
                            std::abs(o.T_WM_unpredicted.q.norm() - 1) < 1e-5,
                        "finite pose");
                auto replay = aim_truth(predict_output(o, t).T_WM, xyz[h]);
                conversion.add(actual, replay);
                auto target = reference(h, i);
                auto &bucket = window && credit ? s.strict : held ? s.hold : s.other;
                bucket.add(o.T_WM_unpredicted, target, actual, aim_truth(target, xyz[h]));
            }
            if (i % 10)
                continue;
            gates[0] = gates[1] = Gate{};
            Exposure image(rig, models, poses, k == 4 ? 1 : 3);
            r.push_frames(t, image.views);
            r.drain();
            auto stats = r.stats();
            require(stats.frame_sets == uint64_t(i / 10) && stats.solved == stats.frame_sets &&
                        !stats.dropped && !stats.no_head && !stats.imu_timeouts &&
                        stats.imu_samples[0] == uint64_t(i) && stats.imu_samples[1] == uint64_t(i),
                    "delivery");
            for (Hand h : {kLeft, kRight}) {
                auto &s = phase[k][h];
                const auto &st = stats.last[h];
                const auto &g = gates[h];
                const auto &f = r.tracker_.hands_[h].fusion;
                bool visible = h == kLeft || k != 4;
                if (!visible)
                    skip[h] = 0;
                if (visible && st.tracked_after && s.lock < 0)
                    s.lock = s.sets;
                if (visible && !skip[h] && st.tracked_after)
                    skip[h] = i + 60;
                ++s.sets;
                s.losses += st.tracked_before && !st.tracked_after;
                s.solutions += st.method >= 0;
                s.accepted += st.accepted;
                if (skip[h] && i >= skip[h]) {
                    ++s.scored;
                    s.fresh += st.accepted;
                }
                require(g.calls == int(st.tracked_before && st.method >= 0) && g.accepted == st.accepted &&
                            (!g.calls || (g.before == t && g.after == t && g.image == t)),
                        "gate time or role");
                if (st.accepted) {
                    require(f.optical_new_ && ns(f.optical_.t) == t && f.optical_.p == g.corrected.t &&
                                g.prior.t.allFinite() && g.corrected.t.allFinite(),
                            "optical handoff");
                    accepted[h] = t;
                    auto target = reference(h, i);
                    s.optical.add(st.T_WM, target);
                    s.prior.add(g.prior, target);
                    s.post.add(g.corrected, target);
                    double delta = (g.corrected.t - g.prior.t).norm();
                    s.changes += delta > 0;
                    s.correction = std::max(s.correction, delta * 1000);
                    s.excursion = std::max(s.excursion, 1000 * (g.corrected.t - reference(h, 0).t).norm());
                }
                if (h == kRight && i == 3250) {
                    pre_loss_ok = continuous[h].ok() && !st.tracked_after;
                    std::printf("right pre-loss max eligible gap %.3f ms\n", continuous[h].worst / 1e6);
                    continuous[h] = Coverage{};
                }
            }
        }
        bool ok = pre_loss_ok && conversion.mm < .01 && conversion.deg < .001;
        for (int k = 0; k < 6; ++k)
            for (Hand h : {kLeft, kRight})
                ok &=
                    phase[k][h].report(names[k], h, k != 4 || h == kLeft, k == 0 || (k == 5 && h == kRight));
        for (Hand h : {kLeft, kRight}) {
            std::printf("%c first_still=%d first_hold=%d last_consumed=%d final_window_gap_ms=%.3f\n",
                        h ? 'R' : 'L', first_still[h], first_hold[h], last_consumed[h],
                        continuous[h].worst / 1e6);
            ok &= continuous[h].ok();
        }
        std::printf("375 sets, 3750 IMUs/hand; conversion mm/deg %.8f/%.8f; %s\n", conversion.mm,
                    conversion.deg, ok ? "PASS" : "UNQUALIFIED");
        return ok;
    }
};
} // namespace

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    controls();
    fs::path path(argv[1]);
    Models models;
    Levers lever;
    std::string error;
    require(load_led_models(path / "led-models.json", models[0], models[1], error) &&
                load_lever_arms(path / "lever-arm.json", lever, error),
            "models");
    auto xyz = read_xyz(path / "lever-arm.json");
    for (Hand h : {kLeft, kRight})
        require((lever[h] - xyz[h]).norm() < 1e-10, "lever");
    auto rig = cameras();
    History history(rig, models, lever);
    return history.run(rig, models, xyz) ? 0 : 1;
}
