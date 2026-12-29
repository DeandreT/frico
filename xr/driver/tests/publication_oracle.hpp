// SPDX-License-Identifier: MIT
// Included inside namespace audit, after the frozen helper definitions.
static bool finite_pose(const Pose &p) {
    return p.t.allFinite() && p.q.coeffs().allFinite() && std::abs(p.q.norm() - 1) < 1e-5;
}
static bool well_formed(const OutputPose &o) {
    return std::isfinite(o.startup_seconds) && o.startup_seconds >= 0 && o.v.allFinite() &&
           o.v_unpredicted.allFinite() && o.omega.allFinite() && o.ang_acc.allFinite() &&
           o.a_lin.allFinite() && finite_pose(o.T_WM) && finite_pose(o.T_WM_unpredicted);
}
static bool same_snapshot(const OutputPose &a, const OutputPose &b) {
    return identical(a, b) && a.startup_seconds == b.startup_seconds && well_formed(a);
}
static bool selected_exactly(const Query &q, Hand h, const Publication &p, const Publication *next) {
    return q.role == h && q.selected == h && p.hand == h && p.owner == q.owner && p.sequence < q.sequence &&
           p.time <= q.copied_at && q.request <= q.copied_at && q.copied_at <= q.end &&
           (!next || (q.sequence < next->sequence && q.copied_at <= next->time)) &&
           same_snapshot(p.pose, q.copied) && same_snapshot(q.copied, q.input);
}
static bool fresh(int64_t age) {
    return age >= 0 && age <= 25 * ms;
}
static bool visible(Hand h, int64_t t) {
    return t >= 8 * frame && t < duration && (h == kRight || t < 4 * epoch || t >= 6 * epoch + 8 * frame);
}
static bool applicable(const OutputPose &o, const State &s, bool anchor_ok) {
    return mode(o) == Moving && o.status == OutputStatus::kTracked && anchor_ok && !s.pending_after &&
           s.had_prev && s.previous < o.t_unpredicted_ns && o.t_unpredicted_ns - s.previous <= 30 * ms &&
           !s.strike && !s.complete;
}
static double expected_term(const OutputPose &o, const State &s, int ramp, bool flag, bool anchor_ok) {
    if (!applicable(o, s, anchor_ok))
        return 0;
    const double speed = std::hypot(o.v_unpredicted.x(), o.v_unpredicted.y(), o.v_unpredicted.z());
    const double kv = s.rate ? 1. : s.near ? .55 - .5 * s.confidence : flag ? .3 : 3.;
    const double lead = (o.t_ns - o.t_unpredicted_ns) * 1e-9;
    return std::max(0, 50 - ramp) * .02 * std::min(lead, kv * speed);
}
static bool matches_term(const OutputPose &o, double expected) {
    return well_formed(o) && std::isfinite(expected) &&
           (expected == 0 ? o.startup_seconds == 0
                          : o.startup_seconds > 0 && std::abs(o.startup_seconds - expected) <= 1e-12);
}
static Pose signed_replay(const OutputPose &o, int64_t at, Vec3 lever, double term) {
    const double dt = (at - o.t_ns) * 1e-9;
    auto p = o.T_WM;
    if (dt <= 1.) {
        p.t += o.v * (dt + term);
        const double w = o.omega.norm();
        if (w > .001)
            p.q = (p.q * Turn(w * dt, o.omega / w)).normalized();
    }
    const Quat q(p.q.w(), -p.q.y(), p.q.x(), p.q.z());
    return Pose(q, Vec3(-p.t.y(), p.t.x(), p.t.z()) + q * lever);
}
static bool close_pose(const Pose &actual, const Pose &expected) {
    if (!finite_pose(actual) || !finite_pose(expected))
        return false;
    Error e;
    e.add(actual, expected);
    return agrees(e);
}
static bool contains_sources(const std::set<int> &ids, int lo, int hi, int stride) {
    for (int n = lo; n <= hi; n += stride)
        if (!ids.count(n))
            return false;
    return true;
}

// One fixed-size worker log per hand. Consume events in worker order. A solve
// may invalidate the term while retaining the IMU stamp, never replace the pose.
static bool cleared_by(const Frame &f, int before, int count, int64_t stamp, int64_t solve_end,
                       const Publication &p) {
    return before == count && f.source == stamp && !f.term && solve_end <= p.time &&
           (!f.body || (f.was_tracking && !f.accepted));
}
static bool validate_publications(Hand h, const double *terms, double *published_terms) {
    int count = 0, solves = 0, invalidations = 0;
    double term = 0;
    bool ok = generations[h] > 0 && generations[h] == generations[1 - h];
    for (int j = 1; j <= generations[h]; ++j) {
        const auto &p = logbook[h][j], &prev = logbook[h][j - 1];
        if (p.samples < count || p.samples > 3500 || p.solves < solves || p.solves > obs::solved ||
            p.solves > solves + 1 || p.sequence <= prev.sequence || p.time < prev.time || !p.owner ||
            p.owner != logbook[kLeft][1].owner || p.hand != h)
            return false;
        const auto &left = logbook[kLeft][j], &right = logbook[kRight][j];
        ok &= left.sequence + 1 == right.sequence && left.solves == right.solves &&
              (left.samples > logbook[kLeft][j - 1].samples ||
               right.samples > logbook[kRight][j - 1].samples || p.solves > solves);
        if (p.samples > count) {
            count = p.samples;
            term = terms[count - 1];
            ok &= obs::consumed[h][count - 1].end <= p.time;
        }
        if (p.solves > solves) {
            const auto &x = obs::solves[solves];
            const auto &f = frames[h][solves++];
            ok &= x.before[h] == count && x.end <= p.time && f.source == p.pose.t_unpredicted_ns &&
                  f.term == p.pose.startup_seconds;
            if (term > 0 && (!f.body || (f.was_tracking && !f.accepted))) {
                ok &= cleared_by(f, x.before[h], count, p.pose.t_unpredicted_ns, x.end, p);
                term = 0;
                ++invalidations;
            }
        }
        const OutputPose source = count ? obs::consumed[h][count - 1].output : OutputPose{};
        ok &= identical(p.pose, source) && matches_term(p.pose, term);
        published_terms[j] = term;
    }
    std::printf("publications hand=%d count=%d cleared=%d order_ok=%d\n", int(h), generations[h],
                invalidations, int(ok && count == 3500 && solves == 350));
    return ok && count == 3500 && solves == 350;
}
