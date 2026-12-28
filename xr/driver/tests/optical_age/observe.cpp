// SPDX-License-Identifier: MIT
// Linked into the diskless host. Only the head is synthetic; all hand calls
// resolve to the pinned local plugin and forward their original arguments.
#undef NDEBUG
#include "wire.h"
#include "pico4_ctrack.h"
#include "pico4_ctrack_imu.hpp"
#include "pico4_blemcu.h"
#include <cassert>
#include <cstdio>
#include <ctime>
#include <dlfcn.h>
#include <unistd.h>

using namespace pico4::ctrack;
static decltype(&predict_output) predict;
static decltype(&pico4_ctrack_get_aim) aim;
static decltype(&pico4_ctrack_push_frames) frames;
static decltype(&pico4_ctrack_push_packet) packet;
static constexpr char predictor[] = "_ZN5pico46ctrack14predict_outputENS0_10OutputPoseEl";
static constexpr char lookup[] = "_ZNK5pico46ctrack6Runner7pose_atENS0_4HandEl";
static OutputPose (*pose)(const void *, Hand, long);
static Reading rows[32768];
static unsigned count, completed, heads, images, packets;
static long origin, max_skew, max_image, max_imu;
static thread_local Reading *current;
static thread_local int depth, pending;
static long now_ns() {
    timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

// With the public wrapper's fixed HMD-to-body transform this makes T_WH identity.
extern "C" bool pico4_slam_get_head_pose(void *, long, xrt_space_relation *out) {
    *out = {};
    out->pose.orientation.w = 1;
    out->pose.position = {-.052f, -.025f, .040f};
    out->relation_flags = XRT_SPACE_RELATION_BITMASK_ALL;
    __atomic_fetch_add(&heads, 1, __ATOMIC_RELAXED);
    return true;
}

extern "C" void check_images(const uint8_t *const *, uint32_t);
extern "C" void check_packet(const pico4_blemcu_packet *, unsigned);
static void lag(long t, long offset, long &peak) {
    long skew = labs(t - __atomic_load_n(&origin, __ATOMIC_ACQUIRE) - offset);
    long old = __atomic_load_n(&max_skew, __ATOMIC_RELAXED);
    while (skew > old && !__atomic_compare_exchange_n(&max_skew, &old, skew, false,
                                                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    peak = std::max(peak, now_ns() - t);
}
extern "C" void pico4_ctrack_push_frames(pico4_ctrack *t, long ns, const uint8_t *const data[4], uint32_t stride) {
    check_images(data, stride);
    lag(ns, 36000000L + images++ * 40000000L, max_image);
    frames(t, ns, data, stride);
}
extern "C" void pico4_ctrack_push_packet(pico4_ctrack *t, const pico4_blemcu_packet *p, long ns) {
    check_packet(p, packets);
    lag(ns - 1000000, packets++ * 4000000L, max_imu);
    packet(t, p, ns);
}

// This exact by-value input is the locked copy. The predictor rewrites t_ns.
OutputPose pico4::ctrack::predict_output(OutputPose o, long request) {
    assert(current && depth == 2 && request == current->request);
    long start = now_ns();
    auto &r = *current;
    r.sample = o.t_unpredicted_ns;
    r.stamp = o.t_ns;
    r.valid = o.valid;
    r.placed = o.has_position;
    r.three = o.is_3dof;
    r.optical = o.optical_state;
    r.status = int(o.status);
    for (int i = 0; i < 3; ++i) {
        r.model[i] = o.T_WM.t[i];
        r.velocity[i] = o.v[i];
        r.omega[i] = o.omega[i];
    }
    r.model[3] = o.T_WM.q.w();
    r.model[4] = o.T_WM.q.x();
    r.model[5] = o.T_WM.q.y();
    r.model[6] = o.T_WM.q.z();
    depth = 3;
    r.overhead = now_ns() - start;
    return predict(o, request);
}

// AAPCS64: the const member receives this in x0, hand in w1, time in x2.
extern "C" OutputPose observe_pose(const void *, Hand, long) asm("_ZNK5pico46ctrack6Runner7pose_atENS0_4HandEl");
extern "C" OutputPose observe_pose(const void *self, Hand hand, long ns) {
    assert(current && depth == 1 && current->request == ns && current->device == int(hand) + 1);
    current->hand = hand;
    depth = 2;
    auto o = pose(self, hand, ns);
    assert(depth == 3);
    depth = 4;
    return o;
}

extern "C" bool pico4_ctrack_get_aim(pico4_ctrack *t, int device, long ns, xrt_space_relation *out) {
    long begin = now_ns();
    assert(!current && !pending && !depth && (device == 1 || device == 2));
    unsigned i = __atomic_fetch_add(&count, 1, __ATOMIC_RELAXED);
    assert(i < 32768);
    auto &r = rows[i];
    current = &r;
    r.enter = begin;
    r.device = device;
    r.request = ns;
    depth = 1;
    bool ok = aim(t, device, ns, out);
    assert(depth == 4 && ok == (r.valid && r.placed));
    if (ok) {
        r.flags = out->relation_flags;
        auto p = out->pose.position;
        auto q = out->pose.orientation;
        double a[] = {p.x,p.y,p.z,q.w,q.x,q.y,q.z};
        memcpy(r.aim, a, sizeof(a));
    }
    depth = 0;
    current = nullptr;
    pending = device;
    r.leave = now_ns();
    __atomic_fetch_add(&completed, 1, __ATOMIC_RELEASE);
    return ok;
}

static unsigned matched;
extern "C" void pair_callback(unsigned role) {
    if (!pending) return; // disconnected or provider callback without a hand query
    assert(role == unsigned(pending));
    pending = 0;
    __atomic_fetch_add(&matched, 1, __ATOMIC_RELAXED);
}
extern "C" void set_origin(long ns) { __atomic_store_n(&origin, ns, __ATOMIC_RELEASE); }
extern "C" void bind_observer(void *plugin) {
    memset(rows, 0, sizeof(rows));
    auto resolve = [&](const char *name, void *wrapper) {
        void *p = dlsym(plugin, name);
        assert(p && p != wrapper && dlsym(RTLD_DEFAULT, name) == wrapper);
        return p;
    };
    predict = (decltype(predict))resolve(predictor, (void *)&predict_output);
    pose = (decltype(pose))resolve(lookup, (void *)&observe_pose);
    aim = (decltype(aim))resolve("pico4_ctrack_get_aim", (void *)&pico4_ctrack_get_aim);
    packet = (decltype(packet))resolve("pico4_ctrack_push_packet", (void *)&pico4_ctrack_push_packet);
    frames = (decltype(frames))resolve("pico4_ctrack_push_frames", (void *)&pico4_ctrack_push_frames);
    // Known forward/backward, invalid and stale controls, including nonzero rotation.
    long cost[2]{};
    for (long dt : {-41000000L, 0L, 9000000L, 1100000000L}) {
        OutputPose o{};
        o.valid = dt != 0;
        o.t_unpredicted_ns = 2000000000;
        o.t_ns = o.t_unpredicted_ns + 41000000;
        o.T_WM.t = Vec3(.1, .2, -.3);
        o.v = Vec3(.2, -.1, .3);
        o.omega = Vec3(0, 1, 0);
        long at = o.t_ns + dt;
        for (int n = 0; n < 128; ++n) {
            Reading r{};
            r.request = at;
            current = &r;
            depth = 2;
            long begin = now_ns();
            auto a = predict(o, at);
            long mid = now_ns();
            auto b = predict_output(o, at);
            long end = now_ns();
            cost[0] += mid - begin;
            cost[1] += end - mid;
            assert(depth == 3 && r.sample == o.t_unpredicted_ns && r.stamp == o.t_ns);
            assert(a.t_ns == (o.valid ? at : o.t_ns) && a.t_ns == b.t_ns && a.valid == b.valid);
            assert(a.T_WM.t == b.T_WM.t && a.T_WM.q.coeffs() == b.T_WM.q.coeffs());
            double advance = o.valid && dt < 1000000000 ? dt * 1e-9 : 0;
            assert((a.T_WM.t - o.T_WM.t - advance * o.v).norm() < 1e-10);
            assert(fabs(a.T_WM.q.y() - sin(advance / 2)) < 1e-10);
            current = nullptr;
            depth = 0;
        }
    }
    printf("AGE abi %zu %ld %ld\n", sizeof(OutputPose), cost[0]/512, cost[1]/512);
}

extern "C" void export_age(void) {
    printf("AGE capture %ld %u %u %u %u %u %u %ld %ld %ld\n", origin, count, completed,
           matched, heads, images, packets, max_skew, max_image, max_imu);
    assert(count && count == completed && completed == matched && heads && images && packets);
    // Transfer after teardown only. Fixed-size records and footer detect truncation.
    static const char hex[] = "0123456789abcdef";
    char line[sizeof(Reading)*2 + 1];
    for (unsigned n = 0; n < count; ++n) {
        const auto *bytes = reinterpret_cast<const unsigned char *>(&rows[n]);
        for (size_t j = 0; j < sizeof(Reading); ++j) {
            line[2*j] = hex[bytes[j] >> 4];
            line[2*j+1] = hex[bytes[j] & 15];
        }
        line[sizeof(line)-1] = 0;
        printf("Q %s\n", line);
    }
    printf("AGE end %u\n", count);
}
