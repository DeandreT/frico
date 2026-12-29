// SPDX-License-Identifier: MIT
#define FRAME_LIVE
#include "frame_moving.cpp"
#include "wire.h"

// Q(epoch + delta) - Q(epoch) has two values for the LED SOF.
// Serialize both possible rasters; the guest selects using its real epoch.
static void serialize(const Rig &rig, const Models &models) {
    FILE *imu = fopen("imu", "wb");
    int sets = 25;
    assert(imu && fwrite(&sets, 4, 1, imu) == 1);
    for (int n = 0; n <= 250; ++n) {
        auto pair = generate(n);
        assert(valid_pair(pair, n));
        for (int h : {0, 1})
            assert(fwrite(pair.bytes.data() + 18 + 21 * h, 14, 1, imu) == 1);
    }
    assert(!fclose(imu));
    for (int variant : {0, 1}) {
        const char *name = variant ? "led1" : "led";
        FILE *file = fopen(name, "w+b");
        assert(file);
        for (int i = 0; i < sets; ++i) {
            long delta = (36 + i * 40) * 19200L + 7223;
            long time = delta * 625 / 12 - 376173 + variant;
            for (long e = epoch; e < epoch + 12; ++e)
                if ((e % 12 != 0) == variant)
                    assert(ns(e + delta) - ns(e) - 376173 == time);
            Hands poses{stimulus(0, origin + time).pose, stimulus(1, origin + time).pose};
            Exposure exposure(rig, models, poses, 3);
            for (int k : {0, 2, 1, 3}) {
                std::vector<uint32_t> sparse;
                const auto &pixels = exposure.pixels[k];
                for (unsigned j = 0; j < pixels.size(); ++j)
                    if (pixels[j] != 4)
                        sparse.push_back((j << 8) | pixels[j]);
                uint32_t n = sparse.size();
                assert(n && n <= 4096 && fwrite(&n, 4, 1, file) == 1 &&
                       fwrite(sparse.data(), 4, n, file) == n);
            }
        }
        rewind(file);
        for (int i = 0; i < sets; ++i) {
            long e = epoch + variant;
            long time = ns(e + 307200 + (2 * i + 1) * 384000 + 7223) - ns(e) - 376173;
            for (int slot = 0; slot < 4; ++slot) {
                uint32_t n, v;
                Pixels actual(640 * 480, 4);
                assert(fread(&n, 4, 1, file) == 1 && n <= 4096);
                while (n--) {
                    assert(fread(&v, 4, 1, file) == 1 && (v >> 8) < actual.size());
                    actual[v >> 8] = v & 255;
                }
                assert(actual == raster(rig[(slot % 2) * 2 + slot / 2], models, time));
            }
        }
        assert(fgetc(file) == EOF && !ferror(file) && !fclose(file));
    }
    puts("Serialized slot order, full content and all epoch residues verified");
}

static Pose unpack(const double *v) {
    Pose p(Quat(v[3], v[4], v[5], v[6]), Vec3(v[0], v[1], v[2]));
    assert(p.t.allFinite() && fabs(p.q.norm() - 1) < 1e-5);
    return p;
}
struct Peak {
    unsigned count = 0, misses = 0;
    double mm = 0, deg = 0;
    void add(Pose actual, Pose target, bool replay = false) {
        double d = (actual.t - target.t).norm() * 1000;
        double a = actual.q.angularDistance(target.q) * 180 / pi;
        assert(std::isfinite(d) && std::isfinite(a));
        ++count;
        misses += replay ? d > .01 || a > .001 : d > 5 || a > 2;
        mm = std::max(mm, d);
        deg = std::max(deg, a);
    }
    void report(int h, const char *label) const {
        printf("hand=%d %s count=%u misses=%u peak=%.7fmm/%.7fdeg\n", h, label, count, misses, mm, deg);
    }
};
static int score(const Levers &xyz) {
    long zero;
    assert(fread(&zero, 8, 1, stdin) == 1);
    Peak source[2], request[2], replay[2];
    unsigned signs[2][3]{};
    Reading r;
    while (fread(&r, 1, sizeof r, stdin) == sizeof r) {
        int h = r.hand;
        assert(unsigned(h) < 2 && r.request - zero >= start && r.request - zero < 1000000000);
        auto target = [&](long stamp) {
            auto x = reference(h, stamp - zero);
            return aim_truth(Pose(Quat(x.R), x.position), xyz[h]);
        };
        source[h].add(aim_truth(unpack(r.unpredicted), xyz[h]), target(r.sample));
        auto aim = unpack(r.aim);
        request[h].add(aim, target(r.request));
        OutputPose o{};
        o.t_ns = r.stamp;
        o.T_WM = unpack(r.model);
        o.v = Eigen::Map<Vec3>(r.velocity);
        o.omega = Eigen::Map<Vec3>(r.omega);
        ++signs[h][1 + (r.request > r.stamp) - (r.request < r.stamp)];
        replay[h].add(aim, signed_replay(o, r.request, xyz[h], r.startup), true);
    }
    assert(feof(stdin));
    bool ok = true;
    for (int h : {0, 1}) {
        printf("hand=%d signed negative/zero/positive %u/%u/%u\n", h, signs[h][0], signs[h][1], signs[h][2]);
        source[h].report(h, "source");
        request[h].report(h, "request");
        replay[h].report(h, "independent replay");
        ok &= request[h].count && !request[h].misses && !replay[h].misses && !source[h].misses;
    }
    return ok ? 0 : 1;
}
#include "frame_callback_score.inc"
#ifndef CALLBACK_CONTROLS
int main(int argc, char **argv) {
    assert(argc == 3);
    fs::path root(argv[1]);
    auto xyz = read_xyz(root / "lever-arm.json");
    if (!strcmp(argv[2], "callbacks")) {
        long zero, count;
        assert(fread(&zero, 8, 1, stdin) == 1 && fread(&count, 8, 1, stdin) == 1 && count > 0 &&
               count <= 32768);
        std::vector<Selection> queries(count);
        assert(fread(queries.data(), sizeof(Selection), count, stdin) == size_t(count));
        Delivery hands[2];
        return score_callbacks(stdin, queries, zero, xyz, hands, true) ? 0 : 1;
    }
    if (!strcmp(argv[2], "0"))
        return score(xyz);
    assert(!strcmp(argv[2], "25"));
    Models models;
    Levers lever;
    std::string error;
    assert(load_led_models(root / "led-models.json", models[0], models[1], error));
    assert(load_lever_arms(root / "lever-arm.json", lever, error));
    radio_checks();
    transforms(lever, xyz);
    auto rig = cameras();
    images(rig, models);
    serialize(rig, models);
}
#endif
