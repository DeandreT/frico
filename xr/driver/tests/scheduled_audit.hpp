// SPDX-License-Identifier: MIT
// Included after the pinned fixture's helpers. Read the completed history only.
#include "scheduled_capture.hpp"

namespace audit {
enum Mode { Absent, Hold, Lost, Moving, Quiet, Other, Modes };
constexpr const char *names[] = {"absent", "hold", "lost", "moving", "quiet", "other"};
static Mode mode(const OutputPose &o) {
    if (!o.valid || !o.has_position)
        return Absent;
    if (o.is_3dof)
        return Hold;
    if (o.optical_state != 1)
        return Lost;
    if (o.still && o.t_ns == o.t_unpredicted_ns)
        return Quiet;
    if (!o.still && o.t_ns - o.t_unpredicted_ns == 41 * ms)
        return Moving;
    return Other;
}

// Independently rotate/convert with the frozen oracle. Only the translation
// offset changes; the signed angular interval and one-second cutoff do not.
static Pose signed_replay(const OutputPose &o, int64_t at, Vec3 lever) {
    const double dt = (at - o.t_ns) * 1e-9;
    Pose p = o.T_WM;
    if (dt <= 1.) {
        p.t += o.v * (dt + o.startup_seconds);
        const double w = o.omega.norm();
        if (w > .001)
            p.q = (p.q * Turn(w * dt, o.omega / w)).normalized();
    }
    return aim_truth(p, lever);
}

static void report_hand(Hand h, Vec3 lever) {
    std::map<int64_t, int> ids;
    int accepted[6]{}, sets[6]{}, locks[6]{}, order = 0;
    int64_t consumed_anchor = -1, current_accept = -1;
    int unsafe = 0, wrong_term = 0, quiet_new = 0, quiet_chain = 0, quiet_bad = 0;
    int unobserved = 0, discontinuities = 0, mismatched = 0;
    bool safe[3500]{};
    int windows[Modes]{}, calls[Modes]{};
    int credited[3500]{};
    int64_t first_call[3500]{}, last_call[3500]{};
    int64_t max_anchor_age = 0;
    for (int j = 0; j < obs::solved; ++j) {
        const auto t = obs::solves[j].stamp - origin;
        const int k = t < 4 * epoch ? t / epoch : t < 6 * epoch ? 4 : 5;
        ++sets[k];
        accepted[k] += frames[h][j].accepted;
        locks[k] += frames[h][j].tracked;
    }
    for (int k = 0; k < 6; ++k)
        std::printf("accept hand=%d phase=%d accepted=%d sets=%d locked=%d\n", int(h), k, accepted[k],
                    sets[k], locks[k]);
    Mode last = Absent;
    for (int n = 0; n < 3500; ++n) {
        while (order < obs::solved && obs::solves[order].before[h] <= n) {
            current_accept = frames[h][order].accepted ? obs::solves[order].stamp : -1;
            ++order;
        }
        const auto &r = states[h][n];
        const auto &o = obs::consumed[h][n].output;
        const auto t = converted(origin + n * tick);
        ids.emplace(t, n);
        const Mode m = mode(o);
        if (r.consumed)
            consumed_anchor = r.trusted ? r.anchor : -1;
        const auto age = t - r.anchor;
        safe[n] = r.trusted && consumed_anchor == r.anchor && current_accept == r.anchor && age >= 0 &&
                  age <= frame && o.t_unpredicted_ns == t;
        if (m == Quiet) {
            quiet_new += r.consumed;
            quiet_chain += !r.consumed;
            quiet_bad += !safe[n] || !r.propagated || !r.attitude_held || r.next != -1 ||
                         (!r.consumed && (!r.contiguous || r.pending));
        }
        if (m == Moving || m == Quiet) {
            max_anchor_age = std::max(max_anchor_age, age);
            if (m == Moving && r.next != t)
                ++discontinuities;
        }
        if (n && r.prior != states[h][n - 1].next)
            ++discontinuities;
        if (h == kRight && n >= 950 && n <= 1006)
            ++windows[m];
        const double term = m == Moving && safe[n] && o.status == OutputStatus::kTracked
                                ? (1 - r.ramp) * std::min((o.t_ns - t) * 1e-9, r.kv * o.v_unpredicted.norm())
                                : 0.;
        wrong_term += std::abs(term - o.startup_seconds) > 1e-12;
        if (m != last) {
            std::printf("edge hand=%d source=%d %s->%s prior_step_ms=%.3f anchor_age_ms=%.3f fresh=%d\n",
                        int(h), n, names[last], names[m], PositionHistory::step(r.prior, t) * 1000,
                        r.anchor ? age / 1e6 : -1., int(safe[n]));
            last = m;
        }
    }

    Error parity;
    Summary by_mode[Modes], region;
    int positive = 0, cleared = 0, bad_age = 0, region_calls = 0;
    std::vector<int64_t> latency, region_times;
    int64_t first = 0, last_time = 0;
    for (int i = 0; i < used[h]; ++i) {
        const auto &q = queries[h][i];
        latency.push_back(q.end - q.request);
        if (!q.ok)
            continue;
        const auto &o = q.input;
        int n = ids.at(o.t_unpredicted_ns);
        auto m = mode(o);
        const auto &src = obs::consumed[h][n];
        if (src.output.startup_seconds != o.startup_seconds) {
            // An intervening negative solve can clear the field on the same IMU.
            bool found = false;
            for (int j = 0; j < obs::solved; ++j)
                if (obs::solves[j].before[h] == n + 1 && obs::solves[j].end <= q.end &&
                    frames[h][j].source == o.t_unpredicted_ns && !frames[h][j].term && !o.startup_seconds)
                    found = true;
            cleared += found;
            mismatched += !found;
        }
        positive += o.startup_seconds > 0;
        const Pose a = returned(q);
        parity.add(a, signed_replay(o, q.request, lever));
        if (h == kRight && n >= 950 && n <= 1006)
            ++calls[m];
        if (!eligible[h][i])
            continue;
        const auto t = q.request - origin, age = q.request - o.t_unpredicted_ns;
        bad_age += age < 0 || age > 25 * ms;
        if (!credited[n]++)
            first_call[n] = t;
        last_call[n] = t;
        unsafe += !safe[n] || (m != Quiet && m != Moving);
        const auto target = aim_truth(input(h, t).pose, lever);
        by_mode[m].add(n, a, target, age);
        if (h == kRight && n >= 950 && n <= 1006) {
            if (!region_calls++)
                first = t;
            last_time = t;
            region_times.push_back(t);
            region.add(n, a, target, age);
        }
    }
    for (int n = 1; n < 3500; ++n) {
        if (mode(obs::consumed[h][n - 1].output) == mode(obs::consumed[h][n].output))
            continue;
        int lo = n - 1, hi = n;
        while (lo >= 0 && !credited[lo])
            --lo;
        while (hi < 3500 && !credited[hi])
            ++hi;
        std::printf("handoff hand=%d source=%d eligible_neighbors=%d/%d request_gap_ns=%ld\n", int(h), n, lo,
                    hi < 3500 ? hi : -1, lo >= 0 && hi < 3500 ? first_call[hi] - last_call[lo] : -1L);
    }
    std::sort(latency.begin(), latency.end());
    std::printf("audit hand=%d signed_mm_deg=%.9f/%.9f agrees=%d positive=%d cleared=%d "
                "field_mismatch=%d term_mismatch=%d unsafe_credit=%d age_credit=%d "
                "quiet_new=%d chain=%d quiet_bad=%d predecessor_bad=%d max_anchor_ns=%ld\n",
                int(h), parity.mm, parity.deg, int(agrees(parity)), positive, cleared, mismatched, wrong_term,
                unsafe, bad_age, quiet_new, quiet_chain, quiet_bad, discontinuities, max_anchor_age);
    if (!latency.empty())
        std::printf("wrapper_ns hand=%d median=%ld p99=%ld max=%ld\n", int(h), latency[latency.size() / 2],
                    latency[latency.size() * 99 / 100], latency.back());
    for (Mode m : {Moving, Quiet}) {
        std::printf("eligible hand=%d mode=%s ", int(h), names[m]);
        by_mode[m].print(-10 - int(m));
    }
    if (h == kRight) {
        for (int n = 950; n <= 1006; ++n)
            unobserved += !region.states.count(n);
        int64_t gap = 0;
        covered(region_times, 950 * tick, 1007 * tick, gap);
        std::printf("right 950-1006 missing=%d first_last_ns=%ld/%ld gap_ns=%ld ", unobserved, first,
                    last_time, gap);
        region.print(-20);
        for (int m = 0; m < Modes; ++m)
            if (windows[m] || calls[m])
                std::printf("right interval %s sources=%d calls=%d\n", names[m], windows[m], calls[m]);
    }
}
static void report(const Levers &xyz) {
    for (Hand h : {kLeft, kRight})
        report_hand(h, xyz[h]);
}
} // namespace audit
