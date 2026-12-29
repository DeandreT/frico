// SPDX-License-Identifier: MIT
// Included only for the disposable estimator build, in namespace shadow.
static void controls() {
    HighFreqSmoother filter;
    PositionHistory history;
    auto &calls = timing::logbook->calls[kLeft];
    auto update = [&](int ms, double speed, double expected, bool moving = true) {
        const auto ns = start_ns + int64_t(ms) * 1'000'000;
        const auto prior = history.take();
        const double dt = moving ? PositionHistory::step(prior, ns) : .002;
        timing::begin(kLeft, ns);
        Vec3 p(ms * .0001, 0, 0), v(speed, 0, 0);
        Quat q(Turn(.01 * ms, Vec3::UnitZ()));
        check(filter.update(p, v, q, 1, false, dt));
        if (moving)
            history.previous = ns;
        const auto &c = calls.back();
        check(c.step == expected && p.allFinite() && v.allFinite() && std::abs(v.x() - speed) < 1e-12 &&
              std::abs(q.norm() - 1) < 1e-12);
    };
    update(0, .1, .002);
    update(2, .1, .002);
    update(4, .1, .002);
    // Nominal source cadence must match the legacy fixed recurrence.
    for (const auto &c : calls)
        check(c.step == .002);
    validate(calls);
    update(8, .1, .004);
    update(12, -.3, .004);
    // A change in velocity must not reach back into this position prediction.
    const auto &last = calls.back();
    double prior = calls[3].output.t.x() + .1 * .004;
    check(std::abs(last.output.t.x() - (prior + last.gain[0] * (last.input.t.x() - prior))) < 1e-12);
    history.take(); // rejected input or stillness bypass: no new predecessor
    update(20, .1, 0);
    update(24, .1, .004);
    update(28, .1, .002, false); // fallback executes the legacy transition
    update(32, -.1, 0);
    update(72, .1, 0); // beyond the existing propagation contract
    filter.reset();
    timing::reset(kLeft);
    update(76, .1, .002);
    update(80, .1, .004);
    check(PositionHistory::step(-1, 1) == 0 && PositionHistory::step(2, 2) == 0 &&
          PositionHistory::step(2, 1) == 0 && PositionHistory::step(0, 30'000'001) == 0 &&
          PositionHistory::step(0, 8'000'000) == .008);
    validate(calls);
    std::puts(
        "Candidate nominal, elapsed, prior velocity, interruption, fallback, invalid and reset controls passed");
}

static void baseline(const Result &s, bool pass, bool restore) {
    scored += s.scored;
    strict += s.strict;
    fresh += s.fresh;
    misses += s.misses;
    aligned &= pass;
    if (restore)
        aligned &= s.first == 2 && s.scored == 42 && s.strict == 42 && s.fresh == 42;
}
static void reference(const Window &w, const Window &nine) { aligned &= w.n == 41 && nine.n == 9; }

static void report(const timing::Log &left, const timing::Log &right, const timing::Log &both, Vec3 lever) {
    int resumed = 0, elapsed = 0, starts = 0, fallback_steps = 0;
    for (auto log : {&left, &right, &both}) {
        for (const auto &calls : log->calls) {
            validate(calls);
            total_calls += int(calls.size());
            const Call *prev = nullptr;
            for (const auto &c : calls) {
                if (!c.initialized) {
                    ++starts;
                    check(c.step == .002);
                } else if (!c.six) {
                    ++fallback_steps;
                    check(c.step == .002);
                } else if (prev && prev->six && c.ns - prev->ns == tick) {
                    ++elapsed;
                    check(c.step == tick * 1e-9);
                } else {
                    ++resumed;
                    check(c.step == 0);
                }
                prev = &c;
            }
        }
    }
    std::printf("Candidate calls=%d initialized=%d elapsed=%d fallback=%d resumed=%d\n", total_calls, starts,
                elapsed, fallback_steps, resumed);
    right_window(both);
    for (const auto &r : both.right) {
        auto index = (r.ns - start_ns) / tick;
        if (index < 950 || index > 1010)
            continue;
        const bool still = index > 950 && index < 1006;
        aligned &= r.still == still && r.tracked && r.pose.valid && r.pose.has_position &&
                   r.pose.is_3dof == still && r.pose.t_unpredicted_ns == r.ns &&
                   r.pose.t_ns - r.ns == (still ? 0 : 41'000'000);
    }
    int observed = 0;
    for (const auto &c : both.calls[kRight]) {
        auto index = (c.ns - start_ns) / tick;
        if (index < 950 || index > 1010)
            continue;
        std::printf("right index=%ld step_ms=%.3f six=%d smooth_shift_mm=%.6f\n", long(index), c.step * 1000,
                    c.six, (c.output.t - c.input.t).norm() * 1000);
        aligned &= c.six && (index == 950 || index >= 1006) && c.step == (index == 1006 ? 0 : tick * 1e-9);
        ++observed;
    }
    aligned &= observed == 6 && queries == 5 && valid_positions == 5 && !tracked_positions && accepted == 5 &&
               optical == 5;
    Stage restored;
    for (const auto &s : samples) {
        const auto &calls = both.calls[kLeft];
        auto it = std::find_if(calls.begin(), calls.end(), [&](const Call &c) { return c.ns == s.t; });
        check(it != calls.end() && it->input.t == s.pre.pose.t && it->output.t == s.o.T_WM.t &&
              it->result_v == s.o.v && it->output.q.angularDistance(s.o.T_WM.q) < 1e-12);
        auto target = aim_truth(truth(kLeft, s.t, 3).pose, lever);
        restored.check(s.actual, target);
        std::printf("restore L set=%d mm=%.6f deg=%.6f\n", s.index, 1000 * (s.actual.t - target.t).norm(),
                    angle(s.actual.q, target.q));
    }
    restored.report("Candidate restore L 8-49");
    std::printf("Candidate scored=%d strict=%d fresh=%d misses=%d inherited=%d\n", scored, strict, fresh, misses,
                aligned);
    check(samples.size() == 42 && scored == 660 && strict == 655 && fresh == 660 && misses == 0 && aligned);
}
