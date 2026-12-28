// SPDX-License-Identifier: MIT
// Included in the disposable history harness, never in the estimator.
struct LeftStages {
    enum Stage { origin, unpredicted, forward, filtered, forward_lookup, lookup, requested, count };
    struct Row {
        double mm[count]{}, deg[count]{};
        double ramp = 0, translation_ms = 0, smoothing_mm = 0, adjustment_mm = 0;

        void add(Stage stage, const Pose &p, const Pose &target) {
            mm[stage] = 1000 * (p.t - target.t).norm();
            deg[stage] = angle(p.q, target.q);
        }
    };
    struct Group {
        int n = 0, first = 0, last = 0, peak_source = 0;
        int misses[count]{};
        Row peak, worst;
        void add(int i, const Row &r) {
            if (!n++)
                first = i;
            last = i;
            if (r.mm[requested] >= peak.mm[requested]) {
                peak_source = i;
                worst = r;
            }
            for (int j = 0; j < count; ++j) {
                peak.mm[j] = std::max(peak.mm[j], r.mm[j]);
                peak.deg[j] = std::max(peak.deg[j], r.deg[j]);
                misses[j] += r.mm[j] >= 5 || r.deg[j] >= 2;
            }
        }
        void print(const char *name) const {
            std::printf("left %s n=%d range=%d..%d", name, n, first, last);
            if (n) {
                for (int j = 0; j < count; ++j)
                    std::printf(" %.6f/%.6f(%d)", peak.mm[j], peak.deg[j], misses[j]);
                std::printf("\nleft %s peak request source=%d ramp=%.4f translation_ms=%.5f "
                            "smoothing_shift_mm=%.6f lookup_shift_mm=%.6f",
                            name, peak_source, worst.ramp, worst.translation_ms, worst.smoothing_mm,
                            worst.adjustment_mm);
                for (int j = 0; j < count; ++j)
                    std::printf(" %.6f/%.6f", worst.mm[j], worst.deg[j]);
            }
            std::puts("");
        }
    } early, residual, later;
    HighFreqSmoother before;
    int64_t prior = -1;
    int moving = 0, near = 0, elapsed = 0, mismatched = 0;
    Error replay_error;

    void snapshot(const ControllerFusion &f) {
        before = f.hfkf_;
        prior = f.position_history_.previous;
    }

    void observe(int i, const ControllerFusion &f, const Pose &actual, const Vec3 &lever) {
        const auto &o = f.output();
        int64_t t = stamp(i);
        if (o.still || o.is_3dof || f.complete_still_ || f.strike_ || f.params_.rate_flag ||
            f.prev_.flagbit || o.t_ns != t + 41'000'000 || f.position_history_.previous != t) {
            ++mismatched;
            return;
        }
        ++moving;
        near += f.near_;
        const double dt = PositionHistory::step(prior, t);
        elapsed += before.initialized_ && prior == t - tick && std::abs(dt - .004) < 1e-12;
        // Reconstruct the position/rotation submitted to the smoother from the source state.
        // Validate by applying the public update on a detached copy of the actual prior.
        const double gain = f.orientation().confidence();
        const double kv = f.near_ ? .5 * (1 - gain) + .05 : 3;
        const double kw = f.near_ ? .05 * (1 - gain) + .01 : .1;
        Row row;
        row.ramp = std::min(f.ramp_ / 50., 1.);
        Vec3 v = o.v_unpredicted;
        row.translation_ms = 1000 * row.ramp * std::min(.041, kv * v.norm());
        Vec3 p = o.T_WM_unpredicted.t + v * (row.translation_ms / 1000);
        Quat q = o.T_WM_unpredicted.q;
        if (o.omega.norm() > 0)
            q = q * Turn(o.omega.norm() * std::min(.041, kw * o.omega.norm()), o.omega.normalized());
        auto unsmoothed = o;
        unsmoothed.T_WM = Pose(q, p);
        unsmoothed.v = v;
        const bool updated = before.update(p, v, q, gain, false, dt);
        replay_error.add(Pose(q, p), o.T_WM);
        mismatched += !updated || !p.allFinite() || !q.coeffs().allFinite() || (v - o.v).norm() > 1e-10 ||
                      (p - o.T_WM.t).norm() > 1e-9 || angle(q, o.T_WM.q) > 1e-6;

        const auto model = reference(kLeft, i);
        const auto aim = aim_truth(model, lever);
        const auto future = aim_truth(truth(kLeft, o.t_ns, 1).pose, lever);
        auto pre = aim_truth(unsmoothed.T_WM, lever);
        auto post = aim_truth(o.T_WM, lever);
        auto adjusted = aim_truth(predict_output(o, t).T_WM, lever);
        row.add(origin, o.T_WM_unpredicted, model);
        row.add(unpredicted, aim_truth(o.T_WM_unpredicted, lever), aim);
        row.add(forward, pre, future);
        row.add(filtered, post, future);
        row.add(forward_lookup, aim_truth(predict_output(unsmoothed, t).T_WM, lever), aim);
        row.add(lookup, adjusted, aim);
        row.add(requested, actual, aim);
        row.smoothing_mm = 1000 * (post.t - pre.t).norm();
        row.adjustment_mm = 1000 * (adjusted.t - post.t).norm();
        (i <= 950 ? early : later).add(i, row);
        if (row.mm[requested] >= 5 || row.deg[requested] >= 2)
            residual.add(i, row);
    }

    void report() const {
        std::printf("left moving=%d near=%d elapsed=%d mismatch=%d replay=%.9f/%.9f\n", moving, near, elapsed,
                    mismatched, replay_error.mm, replay_error.deg);
        std::puts("model raw-aim pre-stamp post-stamp pre-lookup post-lookup returned (mm/deg, misses)");
        early.print("early");
        residual.print("residual");
        later.print("later");
    }
};
