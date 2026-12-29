// SPDX-License-Identifier: MIT
#include "handler.inc"
#include "pico4_ctrack_runner.hpp"
#include <functional>

namespace pico4::ctrack {
struct Drive {
    static ControllerFusion &fusion(Runner &r, Hand h) { return r.tracker_.hands_[h].fusion; }
    static void commit(Runner &r, long exposure = 0) { r.publish(exposure, Pose{}); }
};
} // namespace pico4::ctrack

// Only external devices, the clock and the pure translation origin are simulated.
namespace host {
struct pico4_ctrack {
    Levers lever;
    Runner *runner;
};
#include "vec.inc"
#include "tracker.inc"
struct Station {
    struct { int state = 1; } still_mode[2];
    int starts[2]{}, stops[2]{};
    Station *station = this;
};
static int pico4_station_still(Station *s, int hand, bool start_count) {
    ++(start_count ? s->starts : s->stops)[hand];
    return 0;
}
static void station_step(Station *h, pico4_ctrack *ctrack, int i) {
    int hand = i;
#define P4_WARN(...) ((void)0)
#define P4_DEBUG(...) ((void)0)
#include "station.inc"
#undef P4_WARN
#undef P4_DEBUG
}
struct Origin { xrt_pose initial_offset = XRT_POSE_IDENTITY; };
struct xrt_device {
    xrt_device_name name = XRT_DEVICE_PICO4_CONTROLLER;
    Origin *tracking_origin;
};
struct pico4_controller : xrt_device {
    int device;
    pico4_ctrack *ctrack;
    std::mutex lock;
    pico4_blemcu_order order{};
    xrt_space_relation history{};
    xrt_device *head = nullptr;
    bool has_aim_to_grip = true;
    xrt_pose aim_to_grip = XRT_POSE_IDENTITY;
    bool connected = true;
};
static long now;
static unsigned placeholders;
static std::function<void()> in_flight;
static void os_mutex_lock(std::mutex *m) { m->lock(); }
static void os_mutex_unlock(std::mutex *m) { m->unlock(); }
static void m_relation_history_get(const xrt_space_relation &h, long, xrt_space_relation *r) {
    ++placeholders;
    *r = h;
}
static void math_quat_normalize(xrt_quat *q) { assert(q->w == 1); }
static void math_quat_rotate_vec3(const xrt_quat *q, const xrt_vec3 *v, xrt_vec3 *out) {
    assert(q->w == 1);
    *out = *v;
}
static void math_vec3_accum(const xrt_vec3 *, xrt_vec3 *) { assert(false); }
extern "C" void grip(const xrt_pose *, const xrt_space_relation *, xrt_space_relation *);
static void xrt_device_get_tracked_pose(xrt_device *, xrt_input_name, long, xrt_space_relation *);
#define pico4_controller(x) static_cast<pico4_controller *>(x)
#define U_LOG_XDEV_UNSUPPORTED_INPUT(...) ((void)0)
#define pico4_aimgrip_apply grip
#include "controller.inc"
#undef pico4_controller
#undef pico4_aimgrip_apply
static xrt_space_relation selected;
static void xrt_device_get_tracked_pose(xrt_device *d, xrt_input_name name, long t, xrt_space_relation *r) {
    assert(name == XRT_INPUT_PICO4_AIM_POSE);
    assert(pico4_controller_get_tracked_pose(d, name, t, r) == XRT_SUCCESS);
    selected = *r;
    if (in_flight) in_flight();
}
using timepoint_ns = int64_t;
static long os_monotonic_get_ns() { return now; }
static bool (*pico4_controller_get_connected)(xrt_device *, bool *) = [](xrt_device *d, bool *v) {
    *v = static_cast<pico4_controller *>(d)->connected;
    return true;
};
static void m_relation_chain_push_relation(xrt_relation_chain *c, xrt_space_relation *r) {
    c->steps[0] = *r;
}
static void m_relation_chain_push_pose_if_not_identity(xrt_relation_chain *c, xrt_pose *p) {
    c->steps[0].pose.position.y += p->position.y;
}
static void m_relation_chain_resolve(xrt_relation_chain *c, xrt_space_relation *r) { *r = c->steps[0]; }
using pinned::apply_pose;
#define ovrd_log(...) ((void)0)
struct Provider {
    xrt_device *m_xdev;
    vr::DriverPose_t m_pose{};
#include "get.inc"
};
} // namespace host

namespace stationary {
#include "quiet.inc"
static void exercise(const LedModel &model, bool fixed, bool reject) {
    Runner worker({}, model, model, {});
    worker.stop();
    host::pico4_ctrack tracker{{Vec3::Zero(), Vec3::Zero()}, &worker};
    host::Station station;
    auto &left = Drive::fusion(worker, kLeft);
    auto &peer = Drive::fusion(worker, kRight);
    for (int n = 1; n <= 960; ++n) {
        for (auto *f : {&left, &peer}) {
            sample(*f, n);
            if (n % 10 == 0 && n < 960) frame(*f, n, report());
        }
    }
    auto inspect = [&](int n, bool pending) {
        Drive::commit(worker);
        for (int h : {0, 1}) {
            auto hand = Hand(h);
            assert(Drive::fusion(worker, hand).output().status == OutputStatus::kStill);
            assert(host::pico4_ctrack_still(&tracker, h+1));
            host::station_step(&station, &tracker, h);
            assert(station.starts[h] == 1 && station.stops[h] == 0);
            auto o = worker.pose_at(hand, stamp(n));
            assert(o.status == OutputStatus::kStill && o.valid);
            xrt_space_relation a{};
            assert(host::pico4_ctrack_get_aim(&tracker, h+1, stamp(n), &a));
            if (fixed && !h && pending) {
                assert(!o.has_position && o.is_3dof && a.relation_flags == 25);
                assert(host::pico4_ctrack_get_aim(&tracker, 1, stamp(n)+25*ms, &a) && a.relation_flags == 25);
                assert(host::pico4_ctrack_get_aim(&tracker, 1, stamp(n)+25*ms+1, &a) && !a.relation_flags);
                assert(host::pico4_ctrack_still(&tracker, 1));
            } else if (h || !pending) {
                assert(o.has_position && a.relation_flags == 63);
            }
        }
    };
    inspect(960, false);
    station.still_mode[0].state = 2;
    left.begin_frame(stamp(960), Pose{});
    if (reject) {
        auto bad = report();
        bad.tracking_ok = false;
        bad.T_WM.t.x() += .35;
        bad.residual_mean = 8;
        assert(!left.report_optical(bad).accepted && left.tracked());
    } else {
        assert(left.report_no_optical({}));
    }
    frame(peer, 960, report());
    inspect(960, true);
    for (int n = 961; n <= 970; ++n) {
        sample(left, n);
        sample(peer, n);
        inspect(n, true);
    }
    frame(left, 970, report());
    frame(peer, 970, report());
    inspect(970, true);
    sample(left, 971);
    sample(peer, 971);
    inspect(971, false);
    sample(left, 972, .4);
    Drive::commit(worker);
    for (int h : {0,1}) host::station_step(&station, &tracker, h);
    assert(station.stops[0] == 1 && !station.stops[1]);
    assert(station.still_mode[0].state == 1 && station.still_mode[1].state == 0);
    printf("station %s: preserved counting and still mode, real motion stopped left only\n",
           reject ? "rejection" : "miss");
}
} // namespace stationary

static void check_truth(const vr::DriverPose_t &p, int h, const Levers &arms, bool report = true) {
    auto x = reference(h, host::now - origin);
    Pose target = aim_truth(Pose(Quat(x.R), x.position), arms[h]);
    target.t.y() += 1.6f;
    const auto &q = p.qRotation;
    double mm = (vector3(p.vecPosition) - target.t).norm() * 1000;
    double deg = Quat(q.w, q.x, q.y, q.z).angularDistance(target.q) * 180 / pi;
    if (report) printf("fresh hand=%d error %.6f mm %.6f deg\n", h, mm, deg);
    assert(mm <= 5 && deg <= 2);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    bool fixed = !strcmp(argv[1], "after");
    LedModel model{};
    for (int j = 0; j < kLeds; ++j) {
        model.position[j] = Vec3(.01 * (j % 5), .01 * (j / 5), .001 * (j % 3));
        model.normal[j] = Vec3::UnitZ();
    }
    stationary::exercise(model, fixed, false);
    stationary::exercise(model, fixed, true);
    Runner r({}, model, model, {});
    r.stop(); // deterministic manual worker, still use publish and pose_at with their real mutex
    host::pico4_ctrack tracker{{Vec3(.015, -.02, .032), Vec3(-.012, .014, .028)}, &r};
    host::Origin space;
    space.initial_offset.position.y = pinned::height();
    host::pico4_controller devices[2];
    host::Provider sdk[2]{{&devices[0]}, {&devices[1]}};
    for (Hand h : {kLeft, kRight}) {
        Drive::fusion(r, h).set_other_hand(&Drive::fusion(r, h == kLeft ? kRight : kLeft));
        auto &d = devices[h];
        d.device = h + 1;
        d.ctrack = &tracker;
        d.tracking_origin = &space;
        d.aim_to_grip.position.z = -.05f;
        d.history.pose.orientation.w = 1;
        d.history.relation_flags = static_cast<xrt_space_relation_flags>(25);
        d.order.newest_ns = host::now = origin;
        d.ctrack = nullptr;
        auto imu = sdk[h].GetPose();
        assert(imu.deviceIsConnected && imu.poseIsValid && imu.result == vr::TrackingResult_Running_OK);
        assert(host::selected.relation_flags == 27);
        d.ctrack = &tracker;
    }
    int grants = 0, blocked = 0, resets = 0, confirms = 0, accepted = 0;
    constexpr long ms = 1000000;
    auto check = [&](int h, long t, bool loss, bool stale = false) {
        host::now = t;
        auto p = sdk[h].GetPose();
        auto flags = host::selected.relation_flags;
        xrt_space_relation g{};
        assert(host::pico4_controller_get_tracked_pose(&devices[h], XRT_INPUT_PICO4_GRIP_POSE, t, &g) == XRT_SUCCESS);
        assert(g.relation_flags == flags && p.deviceIsConnected);
        if (loss) {
            if (!stale) {
                grants += p.poseIsValid && p.result == vr::TrackingResult_Running_OK;
                blocked += !p.poseIsValid && p.result == vr::TrackingResult_Running_OutOfRange;
            }
            if (fixed) {
                assert(flags == (stale ? 0 : 25) && !p.poseIsValid && p.result == vr::TrackingResult_Running_OutOfRange);
                auto o = r.pose_at(Hand(h), t);
                assert(o.valid == !stale && !o.has_position && o.is_3dof && o.status == OutputStatus::kFallback);
            } else {
                assert(p.poseIsValid && p.result == vr::TrackingResult_Running_OK);
            }
        } else {
            assert(p.poseIsValid && p.result == vr::TrackingResult_Running_OK && flags == 63);
        }
        return p;
    };
    unsigned before = 0;
    for (int i = 0; i < 118; ++i) {
        const long exposure = origin + i * frame + 36 * ms + 24;
        for (int j = 0; j < 10; ++j) {
            long t = origin + i * frame + j * tick;
            for (Hand h : {kLeft, kRight}) {
                long at = t + h * 250000;
                if (at < exposure) Drive::fusion(r,h).add_imu(stimulus(h, at).sample);
            }
            Drive::commit(r);
            if (i >= 9 && j < 9) {
                bool lost = i >= 26 && i <= 104;
                auto left = check(0, t+2*ms, lost);
                auto right = check(1, t+2*ms, false);
                if (i == 25) ++before;
                if (i >= 105) {
                    check_truth(left, 0, tracker.lever, i == 105 && !j);
                    check_truth(right, 1, tracker.lever, i == 105 && !j);
                }
                if ((i == 105 || i == 60) && !j) {
                    check(0, t-1, true, true);
                    check(0, t+25*ms+1, true, true);
                }
                if (i == 105 && !j) {
                    check(0, t+25*ms, false);
                    check(0, t+2*ms, false);
                }
            }
        }
        auto report = [&] {
            for (Hand h : {kRight, kLeft}) {
                auto &f = Drive::fusion(r,h);
                assert(f.begin_frame(exposure, Pose{}).has_body);
                auto pose = stimulus(h, exposure).pose;
                bool fit = h || i < 25 || i >= 101;
                if (!f.tracked()) {
                    if (!fit) f.report_init_failure();
                    else {
                        f.report_init(pose);
                        if (!h && i >= 101) ++confirms;
                    }
                } else if (!fit) {
                    resets += !f.report_no_optical({});
                } else {
                    OpticalReport o;
                    o.T_WM = pose;
                    o.tracking_ok = true;
                    o.residual_count = o.matched_leds = 16;
                    o.residual_mean = .25;
                    assert(f.report_optical(o).accepted);
                    if (!h && i >= 101) ++accepted;
                }
            }
            Drive::commit(r, exposure);
        };
        host::now = exposure+ms;
        if (i == 25) {
            host::in_flight = report;
            auto old = sdk[0].GetPose(); // selection precedes the miss; delivery follows it
            host::in_flight = {};
            assert(old.poseIsValid && old.result == vr::TrackingResult_Running_OK);
        } else report();
        if (i >= 25 && i <= 104) check(0, exposure+ms, true);
        Drive::fusion(r,kRight).add_imu(stimulus(1, exposure-24+250000).sample);
        Drive::commit(r);
        if (i == 104) check(0, exposure+ms, true); // peer cannot clear left
    }
    assert(resets == 1 && confirms == 3 && accepted == 14 && before == 9);
    assert(fixed ? (!grants && blocked == 792) : (grants == 792 && !blocked));
    printf("%s grants=%d blocked=%d pre-miss=%u in-flight=1 confirmations=%d accepted=%d\n",
           argv[1], grants, blocked, before, confirms, accepted);

    // Separate short loss: a bad fit must revoke position even without reset.
    // Start from an independently acquired hand, not the long-loss history.
    Runner short_run({}, model, model, {});
    short_run.stop();
    tracker.runner = &short_run;
    auto &f = Drive::fusion(short_run, kLeft);
    for (int i = 0; i <= 16; ++i) {
        long at = origin + i * frame;
        for (int j = 0; j < 10; ++j) {
            f.add_imu(stimulus(0, at+j*tick).sample);
            Drive::commit(short_run);
            if (i == 15) {
                host::now = at+j*tick+2*ms;
                auto p = sdk[0].GetPose();
                assert(p.deviceIsConnected && p.poseIsValid != fixed);
                if (fixed) assert(host::selected.relation_flags == 25);
            }
            if (i == 16 && !j) {
                host::now = at+2*ms;
                auto p = sdk[0].GetPose();
                assert(p.poseIsValid && host::selected.relation_flags == 63);
                check_truth(p, 0, tracker.lever);
            }
        }
        long exposure = at + 36*ms + 24;
        assert(f.begin_frame(exposure, Pose{}).has_body);
        auto pose = stimulus(0, exposure).pose;
        if (!f.tracked()) {
            assert(i < 3);
            f.report_init(pose);
        } else {
            OpticalReport fit;
            fit.T_WM = pose;
            fit.tracking_ok = i != 14;
            if (i == 14) fit.T_WM.t.x() += .35;
            fit.residual_count = fit.matched_leds = 16;
            fit.residual_mean = i == 14 ? 8 : .25;
            auto result = f.report_optical(fit);
            assert(result.accepted == (i != 14) && !result.reset && f.tracked());
        }
        Drive::commit(short_run, exposure);
        if (i == 14 || i == 15) {
            host::now = exposure + ms;
            assert(sdk[0].GetPose().poseIsValid != fixed);
        }
    }
    puts("Rejected fit without reset, ordinary acceptance and fresh recovery passed");
    devices[0].connected = false;
    auto off = sdk[0].GetPose();
    assert(!off.deviceIsConnected && !off.poseIsValid && off.result == vr::TrackingResult_Uninitialized);
}
