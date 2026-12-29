// SPDX-License-Identifier: MIT
// Exercise detached copies of the paired fixture after its first accepted report.
static void bounded_controls(ControllerFusion f) {
    auto publish = [](ControllerFusion &x, int n, double speed) {
        auto s = x.prev_;
        s.t = time_at(n) * 1e-9;
        ControllerFusion::PoseInfo p;
        p.p = Vec3(-.13, -.16, -.5);
        p.v.x() = speed;
        x.sample_output(s, s, p, true, time_at(50));
    };
    // Accept a new report and consume it through the real moving path.
    OpticalReport good;
    good.tracking_ok = true;
    good.matched_leds = good.residual_count = 16;
    good.residual_mean = .25;
    good.T_WM.t = Vec3(-.13, -.16, -.5);
    f.begin_frame(time_at(50), Pose{});
    check(f.report_optical(good).accepted, "bounded acquisition");
    sample(f, 51);
    publish(f, 52, .2);
    const auto a = f.output();
    const auto t = time_at(52);
    check(a.startup_seconds > 0 && a.v.norm() > 0 && a.t_unpredicted_ns == t, "active publication");
    auto first = f.pose_at(t);
    check(!first.startup_seconds && first.T_WM.t == f.pose_at(t).T_WM.t &&
              first.T_WM.t == predict_output(first, t).T_WM.t &&
              (first.T_WM.t - a.T_WM.t - a.v * (a.startup_seconds - .041)).norm() < 1e-12,
          "single application");
    auto expired = f.pose_at(a.t_ns + 1'000'000'001);
    check(!expired.startup_seconds && expired.T_WM.t == a.T_WM.t, "expired prediction");
    for (int k = 0; k < 5; ++k) {
        auto b = a;
        if (k == 0)
            b.valid = false;
        if (k == 1)
            b.has_position = false;
        if (k == 2)
            b.is_3dof = true;
        if (k == 3)
            b.still = true;
        if (k == 4)
            b.optical_state = 2;
        const auto read = predict_output(b, t);
        b.startup_seconds = 0;
        check(!read.startup_seconds && read.T_WM.t == predict_output(b, t).T_WM.t, "bypass");
    }
    auto replacement = f;
    replacement.ramp_ = 50;
    publish(replacement, 53, .2);
    check(!replacement.output().startup_seconds && replacement.output().t_unpredicted_ns == time_at(53) &&
              predict_output(a, t).T_WM.t == first.T_WM.t,
          "replacement changed prior snapshot");
    auto zero = f;
    publish(zero, 53, 0);
    check(!zero.output().startup_seconds && zero.output().v_unpredicted.isZero(), "zero speed");
    auto stale = f;
    publish(stale, 61, .2);
    check(!stale.output().startup_seconds, "expired optical report");
    auto future = f;
    future.optical_.t = time_at(54) * 1e-9;
    publish(future, 53, .2);
    check(!future.output().startup_seconds, "future optical report");
    auto missing = f, rejected = f, dropped = f, reset = f, empty = f;
    missing.begin_frame(t, Pose{});
    missing.report_no_optical({});
    rejected.begin_frame(t, Pose{});
    check(!rejected.report_optical({}).accepted, "unexpected acceptance");
    ImuSample bad;
    bad.t_ns = time_at(53);
    bad.gyro.x() = std::numeric_limits<double>::quiet_NaN();
    dropped.add_imu(bad);
    reset.reset_tracking();
    empty.frame_buf_.clear();
    check(!empty.begin_frame(t, Pose{}).has_body, "missing IMU body");
    for (auto x : {&missing, &rejected, &dropped, &reset, &empty}) {
        check(!x->output().startup_seconds && !x->last_good_.startup_seconds, "stale correction");
    }
    f.soft_reset(false);
    check(!f.output().startup_seconds, "soft reset");
    std::puts("bounded publication, single use, invalidation, missing data and replacement passed");
}
