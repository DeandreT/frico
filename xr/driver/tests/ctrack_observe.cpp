// SPDX-License-Identifier: MIT
#include "ctrack_observe.hpp"

namespace observation {
// Linux x86-64 SysV: the implicit object is the first argument after
// any hidden result pointer. Separate translation unit, no LTO.
extern "C" OutputPose observe_pose(const Runner *self, Hand h, int64_t t) {
    if (!active || active->stage || active->request != t)
        std::abort();
    active->selected = h;
    active->stage = 1;
    auto result = self->pose_at(h, t);
    if (active->stage != 2)
        std::abort();
    active->stage = 3;
    return result;
}
extern "C" OutputPose observe_prediction(OutputPose o, int64_t t) {
    if (!active || active->stage != 1 || active->request != t)
        std::abort();
    auto start = now();
    active->input = o;
    active->stage = 2;
    active->copy_ns = now() - start;
    return predict_output(o, t);
}
extern "C" void observe_sample(Tracker *self, Hand h, const ImuSample &s, const Pose *head) {
    if ((h != kLeft && h != kRight) || counts[h] >= 3500)
        std::abort();
    auto &r = consumed[h][counts[h]++];
    r.sample = s;
    r.begin = now();
    self->add_imu(h, s, head);
    r.end = now();
    r.output = self->output(h);
}
extern "C" void observe_solve(Tracker *self, int64_t t, const Pose &head,
                              const std::array<ImageView, kCameras> &images) {
    if (solved >= 350)
        std::abort();
    auto &s = solves[solved++];
    s.stamp = t;
    s.before[0] = counts[0];
    s.before[1] = counts[1];
    s.begin = now();
    self->process_frame(t, head, images);
    s.end = now();
}
} // namespace observation
