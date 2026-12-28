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

#include "publication_oracle.hpp"
#include "publication_controls.hpp"

static bool report_hand(Hand h, Vec3 lever) {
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
    bool ok = used[h] > 0 && obs::solved == 350 && obs::counts[h] == 3500;
    double terms[3500]{}, published_terms[7351]{};
    int ramp = 0, ramp_bad = 0, source_bad = 0;
    for (int j = 0; j < obs::solved; ++j) {
        const auto t = obs::solves[j].stamp - origin;
        const int k = t < 4 * epoch ? t / epoch : t < 6 * epoch ? 4 : 5;
        ++sets[k];
        accepted[k] += frames[h][j].accepted;
        locks[k] += frames[h][j].tracked;
    }
    for (int k = 0; k < 6; ++k) {
        ok &= sets[k] == (k == 4 ? 100 : 50);
        ok &= (h == kLeft && k == 4) ? accepted[k] == 0 : accepted[k] * 10 >= 9 * sets[k];
        std::printf("accept hand=%d phase=%d accepted=%d sets=%d locked=%d\n", int(h), k, accepted[k],
                    sets[k], locks[k]);
    }
    Mode last = Absent;
    for (int n = 0; n < 3500; ++n) {
        while (order < obs::solved && obs::solves[order].before[h] <= n) {
            const auto &f = frames[h][order];
            if (f.was_tracking && !f.tracked)
                ramp = 0;
            else if (f.initialized || f.accepted || (f.was_tracking && f.tracked && f.body))
                ramp = std::min(ramp + 1, 1000);
            current_accept = frames[h][order].accepted ? obs::solves[order].stamp : -1;
            ++order;
        }
        const auto &r = states[h][n];
        const auto &o = obs::consumed[h][n].output;
        const auto t = converted(origin + n * tick);
        ids.emplace(t, n);
        const Mode m = mode(o);
        ramp_bad += r.ramp != ramp;
        source_bad += sent[h][n] - (origin + n * tick) > 25 * ms || r.rate || !std::isfinite(r.confidence) ||
                      m == Other || (n && o.t_unpredicted_ns != t);
        const int64_t prev = n ? converted(origin + (n - 1) * tick) : -1;
        if (r.had_prev != (n > 0) || (n && r.previous != prev) || (r.prior != -1 && r.prior != prev) ||
            r.next != ((!o.is_3dof && !o.still && o.valid && o.t_ns - t == 41 * ms) ? t : -1))
            ++discontinuities;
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
        terms[n] = expected_term(o, r, ramp, obs::consumed[h][n].sample.status & 1, safe[n]);
        wrong_term += !matches_term(o, terms[n]);
        if (m != last) {
            std::printf("edge hand=%d source=%d %s->%s prior_step_ms=%.3f anchor_age_ms=%.3f fresh=%d\n",
                        int(h), n, names[last], names[m], PositionHistory::step(r.prior, t) * 1000,
                        r.anchor ? age / 1e6 : -1., int(safe[n]));
            last = m;
        }
    }

    Error parity;
    Summary by_mode[Modes], region;
    ok &= validate_publications(h, terms, published_terms);
    int positive = 0, bad_age = 0, region_calls = 0, last_sequence = 0, last_source = -1;
    std::vector<int64_t> latency, region_times, times, distinct;
    std::set<int> sources;
    int64_t first = 0, last_time = 0;
    for (int i = 0; i < used[h]; ++i) {
        const auto &q = queries[h][i];
        latency.push_back(q.end - q.request);
        const int j = q.generation;
        if (j < 0 || j > generations[h] || q.sequence <= last_sequence)
            return false;
        last_sequence = q.sequence;
        const auto *next = j < generations[h] ? &logbook[h][j + 1] : nullptr;
        if (!j) {
            ok &= !q.ok && !q.input.valid && !eligible[h][i] && q.owner == logbook[h][1].owner && next &&
                  next->sequence > q.sequence && same_snapshot(q.input, q.copied) &&
                  same_snapshot(q.input, OutputPose{});
        } else
            mismatched += !selected_exactly(q, h, logbook[h][j], next);
        const auto &o = q.input;
        const auto t = q.request - origin, age = q.request - o.t_unpredicted_ns;
        const auto m = mode(o);
        const bool credit = (m == Moving || m == Quiet) && fresh(age) && visible(h, t);
        ok &= eligible[h][i] == credit && q.ok == (o.valid && o.has_position);
        if (!q.ok)
            continue;
        int n = ids.at(o.t_unpredicted_ns);
        ok &= j > 0 && n + 1 == logbook[h][j].samples && n >= last_source;
        last_source = n;
        if (m == Moving || m == Quiet)
            ok &= age >= 0;
        positive += o.startup_seconds > 0;
        const Pose a = returned(q);
        const auto expected = signed_replay(o, q.request, lever, published_terms[j]);
        ok &= close_pose(a, expected);
        parity.add(a, expected);
        if (h == kRight && n >= 950 && n <= 1006)
            ++calls[m];
        if (!eligible[h][i])
            continue;
        times.push_back(t);
        if (sources.insert(n).second)
            distinct.push_back(t);
        bad_age += age < 0 || age > 25 * ms;
        if (!credited[n]++)
            first_call[n] = t;
        last_call[n] = t;
        unsafe += !safe[n] || (m != Quiet && m != Moving);
        const auto target = aim_truth(input(h, t).pose, lever);
        ok &= finite_pose(target) && (a.t - target.t).norm() < .005 && angle(a.q, target.q) < 2;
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
    std::printf("audit hand=%d signed_mm_deg=%.9f/%.9f agrees=%d positive=%d "
                "field_mismatch=%d term_mismatch=%d unsafe_credit=%d age_credit=%d "
                "quiet_new=%d chain=%d quiet_bad=%d predecessor_bad=%d max_anchor_ns=%ld\n",
                int(h), parity.mm, parity.deg, int(agrees(parity)), positive, mismatched, wrong_term, unsafe,
                bad_age, quiet_new, quiet_chain, quiet_bad, discontinuities, max_anchor_age);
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
    int64_t gap = 0, unique_gap = 0;
    auto coverage = [&](const std::vector<int64_t> &v, int64_t &g) {
        return h == kRight
                   ? covered(v, 8 * frame, duration, g)
                   : covered(v, 8 * frame, 4 * epoch, g) && covered(v, 6 * epoch + 8 * frame, duration, g);
    };
    const bool required =
        h == kRight ? contains_sources(sources, 950, 1006, 1) : contains_sources(sources, 3089, 3169, 10);
    ok &= !ramp_bad && !source_bad;
    std::printf("source_errors hand=%d ramp=%d state=%d\n", int(h), ramp_bad, source_bad);
    ok &= coverage(times, gap) && coverage(distinct, unique_gap) && required && positive > 0 &&
          !times.empty() && agrees(parity) && !mismatched && !wrong_term && !unsafe && !bad_age &&
          !quiet_bad && !discontinuities;
    std::printf("enforced hand=%d pass=%d gap_ns=%ld distinct_gap_ns=%ld required_sources=%d\n", int(h),
                int(ok), gap, unique_gap, int(required));
    return ok;
}
static void report(const Levers &xyz, bool delivery, bool frozen) {
    const bool left = report_hand(kLeft, xyz[kLeft]), right = report_hand(kRight, xyz[kRight]);
    std::printf("qualification frozen=%d candidate=%d\n", int(!frozen), int(!(delivery && left && right)));
}
} // namespace audit
