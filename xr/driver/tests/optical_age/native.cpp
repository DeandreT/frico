// SPDX-License-Identifier: MIT
// Use the frozen analytic trajectory, projection and independent XYZ lever reader.
#include "wire.h"
// The original aim test renames the motion test's main internally. The launcher
// renames its own entry point in the isolated include copy.
#include "aim.inc"
#include <cassert>

static int moving(long t) {
    return t < 2000000000L ? 0 : t < 4000000000L ? 1 : t < 6000000000L ? 2 : 3;
}
static Truth stimulus(int h, long t) {
    return truth(h, 2000000000L + t, moving(t));
}

static void generate(int sets, const fs::path &root) {
    Models models;
    std::string error;
    assert(load_led_models(root / "led-models.json", models[0], models[1], error));
    auto rig = cameras();
    FILE *led = fopen("led", "wb"), *imu = fopen("imu", "wb");
    assert(led && imu && fwrite(&sets, 4, 1, imu) == 1);
    for (int i = 0; i < sets; ++i) {
        std::array<Pose, 2> pose;
        for (int j = 0; j < 10; ++j) {
            for (int h = 0; h < 2; ++h) {
                auto v = stimulus(h, i * frame + j * tick);
                pose[h] = v.pose;
                int16_t data[7];
                for (int k = 0; k < 3; ++k) {
                    data[k] = lround(v.sample.gyro[k] * 180 / pi * 8.192);
                    data[k+3] = lround(v.sample.accel[k] * 1024 / 9.80665);
                    assert(fabs(data[k] * pi / (180 * 8.192) - v.sample.gyro[k]) < .00107);
                    assert(fabs(data[k+3] * 9.80665 / 1024 - v.sample.accel[k]) < .0048);
                }
                data[6] = lround((v.sample.temperature - 25) * 132.48);
                assert(fwrite(data, sizeof(data), 1, imu) == 1);
            }
        }
        Exposure e(rig, models, pose, i >= 200 && i < 300 ? 2 : 3);
        for (int k : {0,2,1,3}) {
            std::vector<uint32_t> pixels;
            for (unsigned p = 0; p < e.pixels[k].size(); ++p)
                if (e.pixels[k][p] != 4) pixels.push_back((p << 8) | e.pixels[k][p]);
            uint32_t n = pixels.size();
            assert(n <= 4096 && fwrite(&n, 4, 1, led) == 1 && fwrite(pixels.data(), 4, n, led) == n);
        }
    }
    assert(!fclose(led) && !fclose(imu));
}

static Pose unpack(const double a[7]) {
    Quat q(a[3], a[4], a[5], a[6]);
    Vec3 v(a[0], a[1], a[2]);
    assert(v.allFinite() && fabs(q.norm()-1) < 1e-5);
    return {q, v};
}

int main(int argc, char **argv) {
    assert(argc == 3);
    fs::path path(argv[1]);
    auto xyz = read_xyz(path / "lever-arm.json");
    std::string error;
    Levers lever;
    assert(load_lever_arms(path / "lever-arm.json", lever, error));
    for (int h : {0,1}) assert((xyz[h]-lever[h]).norm() < 1e-10);
    int sets = atoi(argv[2]);
    if (sets) {
        assert(sets == 25 || sets == 350);
        Pose probe(Quat::Identity(), Vec3(1,2,3));
        assert(aim_truth(probe, Vec3::Zero()).t == Vec3(-2,1,3));
        assert((aim_truth(probe, Vec3::Zero()).t - probe.t).norm() > 1);
        generate(sets, path);
        return 0;
    }
    int64_t origin;
    assert(fread(&origin, 8, 1, stdin) == 1);
    Reading r;
    Error replay, motion[2][6];
    unsigned count[2][6]{}, misses[2][6]{};
    while (fread(&r, sizeof(r), 1, stdin) == 1) {
        int h = r.hand;
        long t = r.request - origin;
        assert(h >= 0 && h < 2 && r.device == h+1 && t >= 0 && t < 350 * frame);
        OutputPose p{};
        p.valid = r.valid;
        p.t_ns = r.stamp;
        p.T_WM = unpack(r.model);
        p.v = Eigen::Map<Vec3>(r.velocity);
        p.omega = Eigen::Map<Vec3>(r.omega);
        auto returned = unpack(r.aim);
        auto predicted = predict_output(p, r.request);
        replay.add(returned, aim_truth(predicted.T_WM, xyz[h]));
        auto target = aim_truth(stimulus(h,t).pose, xyz[h]);
        int phase = t < 8000000000L ? t / 2000000000L : (t < 12000000000L ? 4 : 5);
        Error e;
        e.add(returned, target);
        motion[h][phase].add(returned, target);
        ++count[h][phase];
        misses[h][phase] += e.mm > 5 || e.deg > 2;
    }
    assert(feof(stdin));
    printf("Replay maximum %.6f mm %.6f deg\n", replay.mm, replay.deg);
    assert(replay.mm <= .01 && replay.deg <= .001);
    for (int h : {0,1})
        for (int i = 0; i < 6; ++i)
            if (count[h][i])
                printf("hand=%d phase=%d scored=%u misses=%u peak=%.4fmm/%.4fdeg\n",
                       h, i, count[h][i], misses[h][i], motion[h][i].mm, motion[h][i].deg);
}
