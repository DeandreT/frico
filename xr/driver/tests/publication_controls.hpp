// SPDX-License-Identifier: MIT
// Pure data controls, before opening either model. No Runner or predictor.
static int controls_only() {
    OutputPose o;
    o.valid = o.has_position = true;
    o.is_3dof = false;
    o.optical_state = 1;
    o.status = OutputStatus::kTracked;
    o.t_unpredicted_ns = epoch;
    o.t_ns = epoch + 41 * ms;
    o.v_unpredicted = Vec3(.2, 0, 0);
    o.v = Vec3(.1, 0, 0);
    State s{};
    s.had_prev = true;
    s.previous = epoch - tick;
    auto term = [&](int ramp) { return expected_term(o, s, ramp, false, true); };
    const auto correction = term(10);
    auto near = [](double a, double b) { return std::abs(a - b) < 1e-12; };
    require(near(correction, .0328) && near(term(0), .041) && term(50) == 0 && term(51) == 0,
            "ramp and plateau");
    o.v_unpredicted.x() = .001;
    require(near(term(10), .0024) && near(expected_term(o, s, 10, true, true), .00024), "unpredicted cap");
    o.v_unpredicted.setZero();
    require(!term(10), "zero speed");
    o.v_unpredicted.x() = .2;
    s.previous = epoch - 30 * ms;
    require(near(term(10), correction), "step boundary");
    --s.previous;
    require(!term(10), "step gap");
    s.previous = epoch;
    require(!term(10), "repeated IMU");
    s.previous = epoch - tick;
    s.had_prev = false;
    require(!term(10), "missing predecessor");
    s.had_prev = true;
    o.startup_seconds = correction;
    const Vec3 lever(.01, 0, 0);
    const auto actual = signed_replay(o, epoch, lever, correction);
    require((actual.t - Vec3(.01, -.00082, 0)).norm() < 1e-12 && matches_term(o, correction), "negative dt");
    for (double wrong : {0., 2 * correction, term(25)}) {
        auto other = o;
        other.startup_seconds = wrong;
        require(!matches_term(other, correction) &&
                    !close_pose(actual, signed_replay(o, epoch, lever, wrong)),
                "omitted, doubled or substituted correction");
    }
    for (int k = 0; k < 5; ++k) {
        auto bad = o;
        if (k == 0)
            bad.is_3dof = true;
        if (k == 1)
            bad.still = true;
        if (k == 2)
            bad.optical_state = 2;
        if (k == 3)
            bad.valid = false;
        if (k == 4)
            bad.has_position = false;
        require(!matches_term(bad, expected_term(bad, s, 10, false, true)), "positive on bypass");
        bad.startup_seconds = 0;
        require(matches_term(bad, 0), "zero on bypass");
    }
    auto bad = o;
    bad.startup_seconds = std::numeric_limits<double>::quiet_NaN();
    require(!matches_term(bad, correction), "nonfinite term");
    bad = o;
    bad.v.y() = std::numeric_limits<double>::infinity();
    require(!well_formed(bad) && !close_pose(signed_replay(bad, epoch, lever, correction), actual),
            "nonfinite velocity");
    auto invalid = actual;
    invalid.q.coeffs().setZero();
    require(!close_pose(invalid, actual), "invalid quaternion");
    auto spin = o;
    spin.v.setZero();
    spin.omega = Vec3(0, 0, .001);
    require(signed_replay(spin, spin.t_ns + epoch / 2, lever, 0).t == lever, "angular dead zone");
    spin.omega.z() = pi / 2;
    const auto forward = signed_replay(spin, spin.t_ns + epoch / 2, lever, 0);
    const auto back = signed_replay(spin, spin.t_ns - epoch / 2, lever, 0);
    require((forward.t - Vec3(0, .01, 0)).norm() < 1e-12 && (back.t - Vec3(0, -.01, 0)).norm() < 1e-12 &&
                !close_pose(forward, back) &&
                signed_replay(spin, spin.t_ns + epoch / 2 + 1, lever, 0).t == lever,
            "signed rotation, lever and one-second cutoff");

    // Publication 1 and 2 share a source stamp. Selection happens before the
    // clear; even a clear before wrapper return cannot validate a zero here.
    Publication p{}, clear{};
    p.hand = kLeft;
    p.sequence = 1;
    p.time = epoch;
    p.pose = o;
    clear = p;
    clear.sequence = 3;
    clear.time = epoch + 2;
    clear.pose.startup_seconds = 0;
    Query q;
    q.role = q.selected = kLeft;
    q.sequence = 2;
    q.request = epoch;
    q.copied_at = epoch + 1;
    q.end = epoch + 4;
    q.copied = q.input = o;
    require(selected_exactly(q, kLeft, p, &clear) && !selected_exactly(q, kRight, p, &clear),
            "hand and order");
    auto wrong = p;
    wrong.hand = kRight;
    require(!selected_exactly(q, kLeft, wrong, &clear), "wrong-hand publication");
    q.input = clear.pose;
    require(!selected_exactly(q, kLeft, p, &clear), "substituted clear");
    q.copied = q.input;
    require(!selected_exactly(q, kLeft, clear, nullptr), "late same-source clear");
    q.copied_at = clear.time;
    q.sequence = clear.sequence;
    require(!selected_exactly(q, kLeft, clear, nullptr), "ambiguous order");
    ++q.sequence;
    require(selected_exactly(q, kLeft, clear, nullptr), "prior clear");
    Frame f{};
    f.source = epoch;
    f.body = f.was_tracking = true;
    require(cleared_by(f, 1, 1, epoch, epoch + 1, clear) && !cleared_by(f, 1, 1, epoch, epoch + 3, clear) &&
                !cleared_by(f, 2, 1, epoch, epoch + 1, clear),
            "solve order");
    f.accepted = true;
    require(!cleared_by(f, 1, 1, epoch, epoch + 1, clear), "unjustified clear");

    int64_t gap = 0;
    require(fresh(0) && fresh(25 * ms) && !fresh(-1) && !fresh(25 * ms + 1) &&
                !visible(kLeft, 8 * frame - 1) && visible(kLeft, 8 * frame) && !visible(kLeft, 4 * epoch) &&
                !visible(kLeft, 6 * epoch + 8 * frame - 1) && visible(kLeft, 6 * epoch + 8 * frame) &&
                !visible(kRight, duration) && covered({100 * ms}, 0, 200 * ms, gap) &&
                !covered({100 * ms}, 0, 200 * ms + 1, gap),
            "age, phase, coverage edges");
    require(contains_sources({950, 951, 952}, 950, 952, 1) && !contains_sources({950, 950, 952}, 950, 952, 1),
            "duplicate requests cannot fill a missing source");
    std::puts("Independent analytic positive and negative controls passed");
    return 0;
}
