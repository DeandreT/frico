// SPDX-License-Identifier: MIT
// Real pinned solver and Runner; deliberately empty images prove negative
// discovery. The callback re-enters pose_at after unlock, before returning.
#include "pico4_ctrack_runner.hpp"
#include "wire.h"
#include <cassert>
#include <cstdio>
#include <future>
using namespace pico4::ctrack;
static thread_local Reading *current;
#include "frame_runner.inc"

int main() {
    std::array<Camera, 4> cameras{};
    LedModel model{};
    for (int j = 0; j < kLeds; ++j) {
        model.position[j] = Vec3(.01 * (j % 5), .01 * (j / 5), .001 * (j % 3));
        model.normal[j] = Vec3::UnitZ();
    }
    Runner *owner = nullptr;
    std::promise<void> completed;
    auto observe = [&](long t, const Pose &, const HandFrameStats *, const OutputPose *) {
        if (!t)
            return;
        Reading q{};
        q.request = t;
        current = &q;
        owner->pose_at(kLeft, t);
        current = nullptr;
        completed.set_value();
    };
    Runner worker(cameras, model, model, [](long, Pose &p) { p = Pose{}; return true; }, {}, observe);
    owner = &worker;
    static uint8_t pixels[640 * 480];
    std::array<ImageView, 4> images;
    images.fill({pixels, 640, 480, 640});
    for (int i = 0; i <= 10; ++i)
        for (Hand h : {kLeft, kRight}) {
            ImuSample s{};
            s.t_ns = 2000000000L + i * 4000000L + int(h) * 250000;
            s.accel = Vec3(0, 0, -9.8065);
            worker.push_imu(h, s);
        }
    worker.push_frames(2036000024L, images);
    assert(completed.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    worker.stop();
    assert(worker.stats().solved == 1 && used_events == 2 * generation + 1);
    long selections = 0;
    for (long i = 2; i < used_events; ++i) {
        auto &e = journal[i];
        if (e.query < 0)
            continue;
        const auto &left = journal[i - 2];
        assert(left.frame == 2036000024L && left.body && left.init && left.camera == -1 &&
               left.method == -1 && !left.before && !left.after && !left.accepted && !left.bodies);
        assert(e.generation == left.generation && e.source == left.source && e.state == left.state);
        ++selections;
    }
    assert(selections == 1);
    export_locked();
}
