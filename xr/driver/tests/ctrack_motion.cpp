// SPDX-License-Identifier: MIT
// Offline family-model qualification. Never print inputs, images or pose samples.
#include "pico4_ctrack_calib.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>

using namespace pico4::ctrack;
extern "C" int check_grips(const char *json);
namespace fs = std::filesystem;
using Rig = std::array<Camera, kCameras>;
using Models = std::array<LedModel, 2>;
using Turn = Eigen::AngleAxisd;
constexpr int64_t frame = 40'000'000, tick = 4'000'000;
constexpr double pi = 3.141592653589793;

// W = stationary head, +X up, +Y left, -Z forward. Camera axes right, down, forward.
static Rig cameras() {
    Rig rig;
    Mat3 axes;
    axes << 0, -1, 0, -1, 0, 0, 0, 0, -1;
    for (int k = 0; k < 4; ++k) {
        double side = k % 2 ? 1 : -1;
        Mat3 R = Turn(side * .32, Vec3::UnitX()) * Turn(k < 2 ? .06 : .46, Vec3::UnitY()) * axes;
        Vec3 t(k < 2 ? .025 : -.025, side * .055, 0);
        auto path = fs::path("pvr/mav0") / ("cam" + std::to_string(k));
        fs::create_directories(path);
        std::ofstream yaml(path / "sensor.yaml");
        yaml << std::setprecision(17)
             << "camera_model: omni\ndistortion_model: radtan\nresolution: [640,480]\n"
                "intrinsics: [0.9,420,420,320,240]\ndistortion_coefficients: [0,0,0,0]\nT_BS:\n  data: [";
        for (int i = 0; i < 3; ++i)
            yaml << R(i, 0) << ',' << R(i, 1) << ',' << R(i, 2) << ',' << t[i] << ',';
        yaml << "0,0,0,1]\n";
    }
    std::string error;
    if (!load_cameras(".", rig, error))
        throw std::runtime_error("synthetic camera calibration rejected");
    return rig;
}

// A smooth out-and-back cycle every two seconds. No filter estimates enter the stimulus.
struct Truth {
    Pose pose;
    ImuSample sample;
};

static Truth truth(int h, int64_t ns, int moving) {
    const double side = h ? -1 : 1;
    const Vec3 start(h ? -.13 : -.10, side * .16, h ? -.50 : -.46);
    const Quat rest(Turn(side * .20, Vec3::UnitX()) * Turn(.38, Vec3::UnitY()) *
                    Turn(side * .23, Vec3::UnitZ()));
    const double phase = pi * (ns % (50 * frame)) * 1e-9;
    const double scale = (moving & (1 << h)) ? side : 0;
    const double f = scale * .5 * (1 - std::cos(phase));
    const double df = scale * .5 * pi * std::sin(phase);
    const double ddf = scale * .5 * pi * pi * std::cos(phase);
    const Vec3 delta(.035, .075, -.025);
    const Vec3 spin = Vec3(.3, 1, -.5).normalized() * .25;
    Pose p(rest * Turn(spin.norm() * f, spin.normalized()), start + delta * f);
    // Invert the public raw-to-model axis map. Specific force excludes gravity.
    auto raw = [](Vec3 v) { return Vec3(-v.y(), v.z(), -v.x()); };
    ImuSample s;
    s.t_ns = ns;
    s.accel = raw(p.q.conjugate() * (delta * ddf + Vec3(9.8065, 0, 0)));
    s.gyro = raw(spin * df);
    s.temperature = 30;
    return {p, s};
}

// Independent omni projection and Gaussian rasterizer. Both hands share each exposure.
struct Exposure {
    std::array<std::vector<uint8_t>, 4> pixels;
    std::array<ImageView, 4> views;
    Exposure(const Rig &rig, const Models &models, const std::array<Pose, 2> &poses, int lit) {
        for (int k = 0; k < 4; ++k) {
            auto &buf = pixels[k];
            buf.assign(640 * 480, 4);
            views[k] = {buf.data(), 640, 480, 640};
            const auto &cam = rig[k].T_HC;
            for (int h = 0; h < 2; ++h) {
                if (!(lit & (1 << h)))
                    continue;
                const Mat3 R = (cam.q.conjugate() * poses[h].q).toRotationMatrix();
                const Vec3 center = cam.q.conjugate() * (poses[h].t - cam.t);
                for (int i = 0; i < kLeds; ++i) {
                    Vec3 p = center + R * models[h].position[i];
                    if (p.z() <= 0 || p.dot(R * models[h].normal[i]) > -.3 * p.norm())
                        continue;
                    double focal = 420 / (p.z() + .9 * p.norm());
                    double u = 320 + p.x() * focal, v = 240 + p.y() * focal;
                    for (int y = std::max(0, int(v) - 4); y <= std::min(479, int(v) + 4); ++y)
                        for (int x = std::max(0, int(u) - 4); x <= std::min(639, int(u) + 4); ++x) {
                            double r2 = (x - u) * (x - u) + (y - v) * (y - v);
                            auto &b = buf[y * 640 + x];
                            b = std::min(255, b + int(320 * std::exp(-r2 / 1.62)));
                        }
                }
            }
        }
    }
};

struct Score {
    int tracked = 0, lost = 0, updates = 0, coast = 0, held = 0, fallback = 0, changed = 0;
    int still = 0, wrong_time = 0, six = 0;
    double fallback_mm = 0, fallback_deg = 0;
    int scored = 0, accepted = 0, bad = 0, first = -1, loss = -1, solves = 0;
    double mm = 0, deg = 0, span = 0, turn = 0, optical_mm = 0, optical_deg = 0;
};

static double angle(Quat a, Quat b) {
    return a.angularDistance(b) * 180 / pi;
}

struct Trial {
    const Rig &rig;
    const Models &models;
    Tracker engine;
    std::array<Vec3, 2> previous{};
    bool positioned[2]{};
    int64_t now = 2'000'000'000;
    bool ok = true;

    Trial(const Rig &r, const Models &m) : rig(r), models(m), engine(r, m[0], m[1]) {}

    void run(const char *name, int frames, int lit, int moving, int acquire, int occluded = 0) {
        Score scores[2];
        Pose head;
        for (int i = 0; i < frames; ++i) {
            std::array<Pose, 2> expected;
            for (int j = 0; j < frame / tick; ++j, now += tick)
                for (Hand h : {kLeft, kRight}) {
                    auto input = truth(h, now, moving);
                    engine.add_imu(h, input.sample, &head);
                    expected[h] = input.pose;
                }
            const int64_t t = now - tick;
            Exposure image(rig, models, expected, lit);
            engine.process_frame(t, head, image.views);
            for (Hand h : {kLeft, kRight}) {
                const auto &st = engine.stats(h);
                const auto out = engine.pose_at(h, t);
                auto &s = scores[h];
                bool on = lit & (1 << h), acquiring = acquire & (1 << h);
                if (st.tracked_after && s.first < 0)
                    s.first = i;
                if (st.tracked_before && !st.tracked_after && s.loss < 0)
                    s.loss = i;
                s.tracked += st.tracked_after;
                s.lost += st.tracked_before && !st.tracked_after;
                s.updates += st.accepted;
                s.solves += st.method >= 0;
                s.coast += st.tracked_before && st.tracked_after && !st.accepted;
                if (out.valid && out.has_position) {
                    const Vec3 pos = out.T_WM_unpredicted.t;
                    if (out.is_3dof) {
                        if (positioned[h] && (pos - previous[h]).norm() < 1e-9)
                            ++s.held;
                        else
                            ++s.changed;
                        s.still += out.still;
                        if (on) {
                            s.fallback_mm = std::max(s.fallback_mm, 1000 * (pos - expected[h].t).norm());
                            s.fallback_deg =
                                std::max(s.fallback_deg, angle(out.T_WM_unpredicted.q, expected[h].q));
                        }
                    }
                    previous[h] = pos;
                    positioned[h] = true;
                }
                s.fallback += out.valid && out.is_3dof && !out.has_position;
                s.wrong_time += out.valid && out.t_unpredicted_ns != t;
                s.six += out.valid && !out.is_3dof && out.has_position;
                if (!on) {
                    if (st.accepted || (s.loss >= 0 && st.tracked_after))
                        ++s.bad;
                    continue;
                }
                if ((!acquiring || s.first >= 0) && !st.tracked_after)
                    ++s.bad;
                if (acquiring && (s.first < 0 || i <= s.first + 5))
                    continue;
                ++s.scored;
                s.accepted += st.accepted;
                if (st.accepted) {
                    s.optical_mm = std::max(s.optical_mm, 1000 * (st.T_WM.t - expected[h].t).norm());
                    s.optical_deg = std::max(s.optical_deg, angle(st.T_WM.q, expected[h].q));
                }
                const auto &p = out.T_WM_unpredicted;
                if (!out.valid || !out.has_position || out.is_3dof || out.t_unpredicted_ns != t ||
                    !p.t.allFinite() || !(std::abs(p.q.norm() - 1) < 1e-5)) {
                    ++s.bad;
                    continue;
                }
                const Pose rest = truth(h, t, 0).pose;
                s.span = std::max(s.span, 1000 * (p.t - rest.t).norm());
                s.turn = std::max(s.turn, angle(p.q, rest.q));
                s.mm = std::max(s.mm, 1000 * (p.t - expected[h].t).norm());
                s.deg = std::max(s.deg, angle(p.q, expected[h].q));
            }
        }
        for (Hand h : {kLeft, kRight}) {
            auto &s = scores[h];
            bool pass = s.bad == 0;
            if (lit & (1 << h)) {
                if (acquire & (1 << h))
                    pass &= s.first >= 2 && s.first < 30;
                pass &= s.scored > 0 && 10 * s.accepted >= 9 * s.scored && s.mm < 5 && s.deg < 2;
            } else {
                pass &= (occluded & (1 << h)) ? s.loss >= 0 && s.lost == 1 : s.tracked == 0;
            }
            std::printf(
                "%s %c %s first=%d loss=%d tracked=%d/%d exits=%d solves=%d updates=%d coast=%d "
                "held=%d changed=%d orientation=%d score=%d/%d bad=%d peak=%.3fmm/%.3fdeg err=%.3fmm/%.3fdeg "
                "optical=%.3fmm/%.3fdeg\n",
                name, h ? 'R' : 'L', pass ? "PASS" : "FAIL", s.first, s.loss, s.tracked, frames, s.lost,
                s.solves, s.updates, s.coast, s.held, s.changed, s.fallback, s.accepted, s.scored, s.bad,
                s.span, s.turn, s.mm, s.deg, s.optical_mm, s.optical_deg);
            std::printf("six=%d still_fallback=%d clock_mismatch=%d lit_fallback_error=%.3fmm/%.3fdeg\n",
                        s.six, s.still, s.wrong_time, s.fallback_mm, s.fallback_deg);
            ok &= pass;
        }
    }
};

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    const fs::path root(argv[1]);
    Models models;
    std::array<Vec3, 2> lever;
    std::string error;
    if (!load_led_models(root / "led-models.json", models[0], models[1], error) ||
        !load_lever_arms(root / "lever-arm.json", lever, error))
        return 2;
    std::ifstream file(root / "aim-to-grip.json");
    const std::string json(std::istreambuf_iterator<char>(file), {});
    if (!check_grips(json.c_str()))
        return 2;
    for (Hand h : {kLeft, kRight}) {
        if (!lever[h].allFinite() || lever[h].norm() >= .2)
            return 2;
        for (int i = 0; i < kLeds; ++i)
            if (!models[h].position[i].allFinite() || !(std::abs(models[h].normal[i].norm() - 1) < .001))
                return 2;
    }
    const auto rig = cameras();
    std::puts("readers OK; 25 Hz exposures, 250 Hz per hand, ns simulation clock");
    Trial left(rig, models), right(rig, models), both(rig, models);
    left.run("left-lit", 50, 1, 0, 1);
    right.run("right-lit", 50, 2, 0, 2);
    both.run("rest", 50, 3, 0, 3);
    both.run("left", 50, 3, 1, 0);
    both.run("right", 50, 3, 2, 0);
    both.run("opposed", 50, 3, 3, 0);
    both.run("occluded", 100, 2, 3, 0, 1);
    both.run("restore", 50, 3, 3, 1);
    return left.ok && right.ok && both.ok ? 0 : 1;
}
