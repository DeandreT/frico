// SPDX-License-Identifier: MIT
// No provider, worker or clock reads. Generated values remain in memory.
#include <cassert>
#include <cstring>
#include <memory>
#include "motion.inc"
#include "aim.inc"
#include "replay.inc"
#include "axes.inc"
#include "pico4_blemcu.h"

constexpr int64_t start = 320000000, epoch = 96000000;
constexpr int64_t origin = 4800000000, base_offset = -200000000;
using Hands = std::array<Pose, 2>;
using Pixels = std::vector<uint8_t>;

static int64_t ns(int64_t t) { return t * 1000000000 / 19200000; }

static Truth stimulus(int h, int64_t at) {
    // Only the cycle phase is local. Retain the continuous absolute stamp.
    auto x = truth(h, at < origin + start ? 0 : at - origin - start, at < origin + start ? 0 : 3);
    x.sample.t_ns = at;
    return x;
}

// An alternative construction: Rodrigues matrices, sin² displacement and
// model-frame specific force. No quaternion or IMU output from truth().
static Mat3 rotate(Vec3 axis, double angle) {
    axis.normalize();
    Mat3 k;
    k << 0, -axis.z(), axis.y(), axis.z(), 0, -axis.x(), -axis.y(), axis.x(), 0;
    return Mat3::Identity() + std::sin(angle) * k + (1 - std::cos(angle)) * k * k;
}
struct Reference {
    Mat3 R;
    Vec3 position, velocity, omega, force;
};
static Reference reference(int h, int64_t relative) {
    const int side = h ? -1 : 1;
    const double s = relative < start ? 0 : side;
    const double a = (relative - start) * M_PI / 1e9;
    const double f = s * std::pow(std::sin(a / 2), 2);
    const double v = s * M_PI * std::sin(a) / 2;
    const Vec3 d(0.035, 0.075, -0.025), axis(3, 10, -5);
    const Mat3 R = rotate(Vec3::UnitX(), side * .20) * rotate(Vec3::UnitY(), .38) *
                   rotate(Vec3::UnitZ(), side * .23) * rotate(axis, .25 * f);
    const Vec3 p(h ? -.13 : -.10, side * .16, h ? -.50 : -.46);
    return {R, p + d * f, d * v, axis.normalized() * (.25 * v),
            R.transpose() * (Vec3(9.8065, 0, 0) + d * (s * M_PI * M_PI * std::cos(a) / 2))};
}

static bool pose_matches(const Pose &p, const Reference &r) {
    return (p.t - r.position).norm() < 1e-12 && (p.q.toRotationMatrix() - r.R).norm() < 1e-12;
}

using Packet = std::array<uint8_t, 200>;
struct Pair {
    int64_t ticks, times[2];
    Packet bytes;
};
static Pair generate(int n) {
    Pair p{};
    p.ticks = epoch + 19200 + n * 76800;
    p.bytes[0] = 0x5a;
    p.bytes[1] = 1;
    uint64_t us = p.ticks * 10 / 192;
    std::memcpy(p.bytes.data() + 4, &us, 8);
    p.bytes[12] = 42;
    for (int h : {0, 1}) {
        auto x = stimulus(h, origin + n * tick + h * 250000);
        p.times[h] = x.sample.t_ns;
        auto *record = p.bytes.data() + 13 + 21 * h;
        record[0] = 21;
        record[2] = 0x80 | (h + 1);
        int16_t words[9]{};
        words[0] = 1000 - 250 * h;
        for (int j = 0; j < 3; ++j) {
            words[1 + j] = std::lround(x.sample.gyro[j] * 180 / pi * 8.192);
            words[4 + j] = std::lround(x.sample.accel[j] * 1024 / 9.80665);
        }
        words[7] = std::lround((x.sample.temperature - 25) * 132.48);
        words[8] = n + 1000 * h;
        std::memcpy(record + 3, words, sizeof(words));
    }
    return p;
}

static bool valid_pair(const Pair &p, int n) {
    pico4_blemcu_packet parsed{};
    if (p.ticks != epoch + (1 + 4 * n) * 19200 ||
        !pico4_blemcu_parse(p.bytes.data(), p.bytes.size(), &parsed) || parsed.imu_count != 2 ||
        parsed.station_time_us != uint64_t(p.ticks) * 1000000 / 19200000)
        return false;
    for (int h : {0, 1}) {
        const auto &m = parsed.imu[h];
        if (m.device != h + 1 || m.counter != n + 1000 * h || m.offset_us != unsigned(1000 - 250 * h) ||
            m.temperature != 662 || p.times[h] != ns(p.ticks) + base_offset - 1000 * m.offset_us)
            return false;
        const auto r = reference(h, p.times[h] - origin);
        // Compare exact integer codes in model axes. Quantization is symmetric.
        Vec3 gyro, accel;
        for (int j = 0; j < 3; ++j) {
            gyro[j] = m.gyro[j];
            accel[j] = m.accel[j];
        }
        gyro = sensor_to_model(gyro);
        accel = sensor_to_model(accel);
        for (int j = 0; j < 3; ++j) {
            if (gyro[j] != std::round(r.omega[j] * (180 * PICO4_BLEMCU_GYRO_LSB_PER_DPS / M_PI)) ||
                accel[j] != std::round(r.force[j] * (PICO4_BLEMCU_ACCEL_LSB_PER_G / 9.80665)))
                return false;
        }
    }
    return true;
}

static bool radio_ok(const std::vector<Pair> &pairs) {
    if (pairs.size() != 251)
        return false;
    for (int n = 0; n <= 250; ++n)
        if (!valid_pair(pairs[n], n))
            return false;
    return true;
}

static void radio_checks() {
    std::vector<Pair> pairs;
    for (int n = 0; n <= 250; ++n)
        pairs.push_back(generate(n));
    assert(radio_ok(pairs));
    Pair bad = pairs[185];
    bad.bytes[15] = 0x82;
    assert(!valid_pair(bad, 185));
    bad = pairs[185];
    bad.times[1] = bad.times[0];
    assert(!valid_pair(bad, 185));
    bad = pairs[185];
    ++bad.ticks;
    assert(!valid_pair(bad, 185));
    bad = pairs[185];
    ++bad.bytes[18];
    assert(!valid_pair(bad, 185));
    for (int h : {0, 1}) {
        bad = pairs[185];
        std::copy_n(pairs[0].bytes.begin() + 18 + 21 * h, 14, bad.bytes.begin() + 18 + 21 * h);
        assert(!valid_pair(bad, 185));
    }
    bad = pairs.back();
    for (int h : {0, 1})
        std::copy_n(pairs[249].bytes.begin() + 18 + 21 * h, 14, bad.bytes.begin() + 18 + 21 * h);
    assert(!valid_pair(bad, 250)); // keep the correct header, offsets and counters
    pairs.pop_back();
    assert(!radio_ok(pairs));
    puts("251 staggered pairs: analytic tail, wire identity, quantization and rejection controls passed");
}

// Independently reconstruct the raster using the pinned camera projection
// and the matrix trajectory. Check the entire background as well as LEDs.
static Pixels raster(const Camera &cam, const Models &models, int64_t time) {
    Pixels image(640 * 480, 4);
    const Mat3 inverse = cam.T_HC.q.toRotationMatrix().transpose();
    for (int h : {0, 1}) {
        const auto r = reference(h, time);
        for (int l = 0; l < kLeds; ++l) {
            Vec3 p = inverse * (r.position + r.R * models[h].position[l] - cam.T_HC.t);
            Vec3 normal = inverse * r.R * models[h].normal[l];
            Vec2 uv;
            if (p.z() <= 0 || normal.dot(p.normalized()) > -.3 || !cam.world2cam(p, uv))
                continue;
            for (int y = int(uv.y()) - 4; y <= int(uv.y()) + 4; ++y)
                for (int x = int(uv.x()) - 4; x <= int(uv.x()) + 4; ++x) {
                    if (x < 0 || x >= 640 || y < 0 || y >= 480)
                        continue;
                    auto &b = image[y * 640 + x];
                    double radius = (uv - Vec2(x, y)).squaredNorm();
                    b = std::min(255, int(b) + int(320 * std::exp(-radius / (2 * .9 * .9))));
                }
        }
    }
    return image;
}

struct View {
    int pulse, slot, factory;
    int64_t sof, at;
    Pixels pixels;
};
using Views = std::array<View, 4>;
static bool images_ok(const Views &views, int i, const Rig &rig, const Models &models) {
    unsigned mask = 0;
    for (const auto &v : views) {
        if (v.slot != &v - views.data())
            return false;
        if (v.pulse != 2 * i + 1 || unsigned(v.slot) >= 4 || (mask & (1u << v.slot)) ||
            v.factory != (v.slot % 2) * 2 + v.slot / 2)
            return false;
        mask |= 1u << v.slot;
        const int64_t counter = epoch + (36 + 40 * i) * 19200 + 7223;
        const int64_t time = ns(counter) - ns(epoch) - 376173;
        if (v.sof != counter || v.at != origin + time || v.pixels != raster(rig[v.factory], models, time))
            return false;
    }
    return mask == 15;
}

static void images(const Rig &rig, const Models &models) {
    constexpr int factory[] = {0, 2, 1, 3};
    std::array<Pixels, 4> previous;
    for (int i = 0; i < 25; ++i) {
        const int pulse = 2 * i + 1;
        const int64_t sof = epoch + 307200 + pulse * 384000 + (376173 * 12 + 312) / 625;
        const int64_t at = sof * 625 / 12 + base_offset - 376173;
        Hands poses{stimulus(0, at).pose, stimulus(1, at).pose};
        Exposure e(rig, models, poses, 3);
        Views views;
        for (int j = 0; j < 4; ++j) {
            int k = factory[j];
            views[j] = {pulse, j, k, sof, at, e.pixels[k]};
            auto count = std::count_if(e.pixels[k].begin(), e.pixels[k].end(), [](int b) { return b != 4; });
            assert(count > 0 && count <= 4096);
            for (int a = 0; a < j; ++a)
                assert(views[a].pixels != views[j].pixels);
        }
        assert(images_ok(views, i, rig, models));
        if (i >= 8)
            assert(e.pixels != previous);
        previous = e.pixels;
        if (i == 16) {
            auto bad = views;
            std::swap(bad[0], bad[1]);
            assert(!images_ok(bad, i, rig, models));
            bad = views;
            bad[1] = bad[0];
            assert(!images_ok(bad, i, rig, models));
            bad = views;
            std::swap(bad[0].pixels, bad[1].pixels);
            assert(!images_ok(bad, i, rig, models));
            bad = views;
            ++bad[2].sof;
            assert(!images_ok(bad, i, rig, models));
            poses[1] = stimulus(1, origin + i * frame + 9 * tick + 250000).pose;
            Exposure staggered(rig, models, poses, 3);
            bad = views;
            for (auto &v : bad)
                v.pixels = staggered.pixels[v.factory];
            assert(!images_ok(bad, i, rig, models));
        }
    }
    puts("25 shared LED exposures: 100 factory views and independent full raster checks passed");
}

static Pose convert(const OutputPose &o, int hand, const Levers &lever) {
    struct Wrapper {
        Levers lever;
    } state{lever};
    auto *t = &state;
#include "convert.inc"
    return T_XR_A;
}

static bool close_aim(const Pose &a, const Pose &b) {
    return (a.t - b.t).norm() * 1000 <= .01 && a.q.angularDistance(b.q) * 180 / pi <= .001;
}

static void transforms(const Levers &lever, const Levers &xyz) {
    Pose head(Quat::Identity(), Vec3(-.052f, -.025f, .040f));
    Pose body = Pose(kQ_W_XR, Vec3::Zero()) * head * Pose(kQ_BH, kP_BH).inverse();
    assert(body.t.norm() < 1e-8 && body.q.angularDistance(Quat::Identity()) < 1e-12);
    for (int h : {0, 1}) {
        assert((lever[h] - xyz[h]).norm() < 1e-10);
        auto rest = stimulus(h, origin).pose;
        for (int n = 0; n <= 250; ++n) {
            auto at = origin + n * tick + h * 250000;
            auto x = stimulus(h, at);
            auto ref = reference(h, at - origin);
            assert(pose_matches(x.pose, ref));
            assert((sensor_to_model(x.sample.accel) - ref.force).norm() < 1e-12);
            assert((sensor_to_model(x.sample.gyro) - ref.omega).norm() < 1e-12);
            OutputPose o{};
            o.T_WM = x.pose;
            assert(close_aim(convert(o, h, lever), aim_truth(x.pose, xyz[h])));
            if (n == 249) {
                assert((x.pose.t - rest.t).norm() > .06 && x.pose.q.angularDistance(rest.q) > .18);
                assert(!pose_matches(rest, ref) && !pose_matches(stimulus(1 - h, at).pose, ref));
                assert(!close_aim(convert(o, h, lever), aim_truth(x.pose, Vec3::Zero())));
            }
        }
        // Construct a moving predictor input. This is not a fusion publication.
        OutputPose o{};
        o.valid = o.has_position = true;
        o.is_3dof = false;
        o.optical_state = 1;
        o.status = OutputStatus::kTracked;
        o.t_unpredicted_ns = origin + 720000000 + h * 250000;
        o.t_ns = o.t_unpredicted_ns + 41000000;
        o.T_WM = stimulus(h, o.t_ns).pose;
        const auto r = reference(h, o.t_ns - origin);
        o.v = r.velocity;
        o.omega = r.omega;
        o.startup_seconds = .008;
        for (int64_t dt : {-41000000, -33000000, 0, 9000000, 1000000001}) {
            const auto request = o.t_ns + dt;
            auto got = convert(predict_output(o, request), h, lever);
            assert(close_aim(got, signed_replay(o, request, xyz[h], .008)));
            if (dt < 0) {
                assert(!close_aim(got, signed_replay(o, o.t_ns - dt, xyz[h], .008)));
                assert(!close_aim(got, signed_replay(o, request, xyz[h], 0)));
            }
        }
    }
    puts("Stationary body, moving truth, calibrated aims and signed predictor controls passed");
}

#ifndef FRAME_LIVE
int main(int argc, char **argv) {
    assert(argc == 2);
    radio_checks();
    fs::path root(argv[1]);
    Models models;
    Levers lever;
    std::string error;
    assert(load_led_models(root / "led-models.json", models[0], models[1], error));
    assert(load_lever_arms(root / "lever-arm.json", lever, error));
    transforms(lever, read_xyz(root / "lever-arm.json"));
    images(cameras(), models);
}
#endif
