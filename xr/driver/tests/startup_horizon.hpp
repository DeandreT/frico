// SPDX-License-Identifier: MIT
// Diagnostic only. All lookups for a source finish before the next IMU pair or image.
struct Horizon {
    static constexpr int offsets[] = {0, 2, 4, 20, 41};
    enum Arm { Full, Ramp, Cap, Both, Bounded, Count };
    static constexpr const char *names[] = {"full", "ramp", "cap", "both", "bounded"};
    enum Slice { All = 8, Enter, Leave, Overlap, RampStep, FullStep, QuietStep, Slices };
    static constexpr const char *groups[] = {"90-110", "ramp-tail", "plateau",   "quiet-rest", "out",
                                             "back",   "left-only", "restore",   "all",        "enter",
                                             "leave",  "overlap",   "ramp-step", "full-step",  "quiet-step"};
    struct Pair {
        int n = 0, worse = 0, better = 0, old_bad = 0, new_bad = 0, introduced = 0, worst_i = 0;
        double old_peak = 0, new_peak = 0, penalty = 0, degrees = 0;
        void add(int i, double a, double b, double deg) {
            ++n;
            worse += b > a;
            better += b < a;
            old_bad += a >= 5 || deg >= 2;
            new_bad += b >= 5 || deg >= 2;
            introduced += a < 5 && b >= 5 && deg < 2;
            old_peak = std::max(old_peak, a);
            new_peak = std::max(new_peak, b);
            degrees = std::max(degrees, deg);
            if (b - a > penalty) {
                worst_i = i;
                penalty = b - a;
            }
        }
        void print(Hand h, const char *group, int ms, int arm) const {
            if (!n)
                return;
            std::printf("%c %s %s %d n=%d mm=%.7f/%.7f deg=%.6f misses=%d/%d introduced=%d "
                        "worse/better=%d/%d penalty=%.9f at=%d\n",
                        h ? 'R' : 'L', group, names[arm], ms, n, old_peak, new_peak, degrees, old_bad,
                        new_bad, introduced, worse, better, penalty, worst_i);
        }
    };
    // Error norms and public float rounding need not preserve vector additivity.
    struct Comparison {
        Pair pair[Count];
        double low = 0, high = 0;
        int interactions = 0;
        void add(int i, const double (&mm)[Count], double deg) {
            for (int k = Ramp; k < Count; ++k)
                pair[k].add(i, mm[Full], mm[k], deg);
            const double delta = (mm[Both] - mm[Cap]) - (mm[Ramp] - mm[Full]);
            low = pair[Ramp].n == 1 ? delta : std::min(low, delta);
            high = pair[Ramp].n == 1 ? delta : std::max(high, delta);
            interactions += delta != 0;
        }
    };
    struct Side {
        Comparison scores[Slices][6]; // final column: +4 vs next source
        int64_t prior = -1;
        int next = 0, first = 0, full = 0, capped = 0, bypass = 0;
        Vec3 common[Count];
        double previous_lead = 0, previous_ramp = 0;
        bool limited = false;
    } side[2];
    int mismatch = 0, comparisons = 0, corrected = 0;
    double max_error = 0;

    // The published timestamp remains the angular reference. Only the signed
    // translation interval changes. Nothing here reads hand, phase or truth.
    static double advance(const OutputPose &o, int ramp, double kv) {
        double lead = (o.t_ns - o.t_unpredicted_ns) * 1e-9;
        return std::min(ramp / 50., 1.) * std::min(lead, kv * o.v_unpredicted.norm());
    }
    static Vec3 adjusted(const OutputPose &o, int64_t query, double seconds) {
        const double stamp_lead = (o.t_ns - o.t_unpredicted_ns) * 1e-9;
        return o.T_WM.t + o.v * ((query - o.t_ns) * 1e-9 + (stamp_lead - seconds));
    }
    static Vec3 rounded(const Quat &q, const Vec3 &p, const Vec3 &lever) {
        const Pose model = Pose(kQ_W_XR.conjugate(), Vec3::Zero()) * Pose(q, p);
        auto a = to_xrt((model * Pose(kQ_MA, kQ_MA * lever)).t);
        return {a.x, a.y, a.z};
    }
    static void controls() {
        OutputPose o;
        o.t_unpredicted_ns = start;
        o.t_ns = start + 41'000'000;
        o.v = o.v_unpredicted = Vec3(.2, 0, 0);
        double a = advance(o, 8, 3);
        require(std::abs(a - .00656) < 1e-12 && std::abs(adjusted(o, start, a).x() + .2 * a) < 1e-12 &&
                    std::abs(adjusted(o, o.t_ns, a).x() - .2 * (.041 - a)) < 1e-12,
                "signed translation");
        require(advance(o, 0, 3) == 0 && advance(o, 50, 3) == advance(o, 51, 3) &&
                    adjusted(o, start, advance(o, 50, 3)) == o.T_WM.t - o.v * .041,
                "ramp plateau");
        require(PositionHistory::step(-1, tick) == 0 && PositionHistory::step(tick, tick) == 0 &&
                    std::abs(PositionHistory::step(0, tick) - .004) < 1e-12,
                "absent vs zero predecessor");
        o.v = o.v_unpredicted = Vec3(.001, 0, 0);
        require(std::abs(advance(o, 50, 3) - .003) < 1e-12, "speed cap");
        o.v.setZero();
        o.v_unpredicted.setZero();
        require(advance(o, 50, 3) == 0 && adjusted(o, start, 0) == o.T_WM.t, "zero speed");
        std::puts("signed lookup, ramp, plateau, cap, predecessor and zero speed passed");
    }
    void snapshot(const Runner &r) {
        for (Hand h : {kLeft, kRight})
            side[h].prior = r.tracker_.hands_[h].fusion.position_history_.previous;
    }
    void lifecycle(Hand h, int i, const ControllerFusion &f, bool credit) {
        auto &s = side[h];
        const auto &o = f.output();
        if (o.still || o.is_3dof || !o.valid || !f.tracked() || f.lost_ || f.ramp_ >= 50)
            mismatch += o.startup_seconds != 0;
        if (!credit)
            return;
        const bool transition =
            !s.first || (f.ramp_ == 50 && !s.full) || (h == kRight && i == 952) || (h == kRight && i == 3291);
        if (!s.first)
            s.first = i;
        if (f.ramp_ == 50 && !s.full)
            s.full = i;
        if (transition)
            std::printf("%c transition i=%d ramp_count=%d still=%d lead_ms=%.3f prior_step_ms=%.3f\n",
                        h ? 'R' : 'L', i, f.ramp_, int(o.still), (o.t_ns - o.t_unpredicted_ns) / 1e6,
                        1000 * PositionHistory::step(s.prior, stamp(i)));
    }
    // Independent reference at fractional IMU times, used solely for scoring.
    static Pose target(Hand h, int64_t t) {
        if (h == kLeft)
            return truth(h, t, 1).pose;
        Pose p = reference(kRight, 0);
        const double x = std::clamp(1. - std::abs((t - start) * 1e-9 - 7.) / 2., 0., 1.);
        p.t.y() -= .04 * x * x * x * (10 + x * (-15 + 6 * x));
        return p;
    }
    void observe(pico4_ctrack &wrapper, Hand h, int i, const ControllerFusion &f, const Pose &actual,
                 const Vec3 &lever) {
        const auto &o = f.output();
        auto &s = side[h];
        const int64_t t = stamp(i);
        const int group = i <= 110    ? 0
                          : i <= 500  ? 1
                          : i <= 950  ? 2
                          : i <= 1250 ? 3
                          : i <= 1750 ? 4
                          : i <= 2250 ? 5
                          : i <= 3250 ? 6
                                      : 7;
        const double lead = (o.t_ns - t) * 1e-9;
        const double kv = f.params_.rate_flag ? 1.
                                              : (f.near_ ? .5 * (1 - f.orientation().confidence()) + .05
                                                 : f.prev_.flagbit ? .3
                                                                   : 3.);
        const double a = advance(o, f.ramp_, kv);
        s.bypass += lead == 0;
        const double r = std::min(f.ramp_ / 50., 1.), c = std::min(lead, kv * o.v_unpredicted.norm());
        const double reference[Count] = {lead, r * lead, c, a, lead - (1 - r) * c};
        const bool adjacent = s.next == i;
        const bool crossing = adjacent && lead > 0 && s.previous_lead > 0 && s.limited != (c < lead);
        const int slices[] = {All,
                              group,
                              crossing ? int(c < lead ? Enter : Leave) : -1,
                              r < 1 && c < lead ? Overlap : -1,
                              adjacent && lead > 0 && r > s.previous_ramp ? int(r == 1 ? FullStep : RampStep)
                                                                          : -1,
                              adjacent && lead == 0 && s.previous_lead > 0 ? QuietStep : -1};
        s.capped += c < lead;
        s.previous_lead = lead;
        s.previous_ramp = r;
        s.limited = c < lead;
        mismatch += o.t_unpredicted_ns != t || (o.still ? lead != 0 : o.t_ns != t + 41'000'000) ||
                    (o.v - o.v_unpredicted).norm() > 1e-10;
        for (int j = 0; j < 5; ++j) {
            const int64_t at = t + offsets[j] * 1'000'000LL;
            if (at > stamp(samples) || (h == kRight && i <= 2250 && at > stamp(2250)))
                continue;
            xrt_space_relation rel{};
            bool ok =
                pico4_ctrack_get_aim(&wrapper, h == kLeft ? PICO4_BLEMCU_LEFT : PICO4_BLEMCU_RIGHT, at, &rel);
            if (!ok || int(rel.relation_flags) != (common | tracked)) {
                ++mismatch;
                continue;
            }
            const auto &p = rel.pose.position;
            const auto &q = rel.pose.orientation;
            const Vec3 native(p.x, p.y, p.z);
            auto plain = o;
            plain.startup_seconds = 0;
            const auto query = predict_output(plain, at);
            const Vec3 old = rounded(query.T_WM.q, query.T_WM.t, wrapper.lever[h]);
            Vec3 positions[Count];
            positions[Full] = old;
            for (int k = Ramp; k < Count; ++k) {
                positions[k] = rounded(query.T_WM.q, adjusted(o, at, reference[k]), wrapper.lever[h]);
                mismatch += !positions[k].allFinite() || (reference[k] == lead && positions[k] != old);
            }
            ++comparisons;
            corrected += o.startup_seconds > 0;
            max_error = std::max(max_error, 1000 * (native - positions[Bounded]).norm());
            const auto read = wrapper.runner->pose_at(h, at);
            mismatch += native != positions[Bounded] || (j == 0 && native != actual.t) ||
                        ((r == 1 || c == 0) && native != old) || (c == lead && native != positions[Ramp]) ||
                        std::abs(o.startup_seconds - (1 - r) * c) > 1e-12 ||
                        read.startup_seconds != 0 || read.t_ns != at || read.v != query.v ||
                        read.omega != query.omega || read.T_WM.q.coeffs() != query.T_WM.q.coeffs() ||
                        rounded(read.T_WM.q, read.T_WM.t, wrapper.lever[h]) != native;
            // The bounded column and its revisions now measure the wrapper itself.
            positions[Bounded] = native;
            auto goal = aim_truth(target(h, at), lever);
            const double deg = angle(Quat(q.w, q.x, q.y, q.z).normalized(), goal.q);
            double errors[Count], revisions[Count]{};
            for (int k = Full; k < Count; ++k) {
                errors[k] = 1000 * (positions[k] - goal.t).norm();
                if (j == 0 && adjacent)
                    revisions[k] = 1000 * (positions[k] - s.common[k]).norm();
                if (offsets[j] == 4)
                    s.common[k] = positions[k];
            }
            for (int slice : slices) {
                if (slice < 0)
                    continue;
                s.scores[slice][j].add(i, errors, deg);
                if (j == 0 && adjacent)
                    s.scores[slice][5].add(i, revisions, 0);
            }
            if (offsets[j] == 4)
                s.next = i + 1;
        }
    }
    void report() const {
        for (Hand h : {kLeft, kRight}) {
            const auto &s = side[h];
            for (int g = 0; g < Slices; ++g)
                for (int j = 0; j < 6; ++j) {
                    const auto &v = s.scores[g][j];
                    const int ms = j == 5 ? -1 : offsets[j];
                    for (int k = Ramp; k < Count; ++k)
                        v.pair[k].print(h, groups[g], ms, k);
                    if (v.interactions)
                        std::printf("%c %s interaction %d n=%d range=%.9f/%.9f\n", h ? 'R' : 'L', groups[g],
                                    ms, v.interactions, v.low, v.high);
                }
            std::printf("%c bypass=%d speed_limited=%d\n", h ? 'R' : 'L', s.bypass, s.capped);
        }
        std::printf("horizon replay mismatches=%d pairs=%d positive_terms=%d max_mm=%.12f\n",
                    mismatch, comparisons, corrected, max_error);
    }
};
