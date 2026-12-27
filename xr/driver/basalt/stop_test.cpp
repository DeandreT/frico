// SPDX-License-Identifier: MIT
// Direct VIT library test. Run each case in its own process.
#define VIT_INTERFACE_IMPLEMENTATION
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vit_interface.h>

#define CHECK(expr)                                                                                          \
  do {                                                                                                       \
    if (!(expr)) {                                                                                           \
      std::fprintf(stderr, "failed: %s\n", #expr);                                                           \
      std::exit(1);                                                                                          \
    }                                                                                                        \
  } while (0)

static vit_tracker_t *start(unsigned cameras, double rate) {
  vit_tracker_t *tracker = nullptr;
  vit_config_t config{nullptr, cameras, 1, false};
  CHECK(vit_tracker_create(&config, &tracker) == VIT_SUCCESS);
  vit_tracker_extension_set_t enabled{};
  CHECK(vit_tracker_get_enabled_extensions(tracker, &enabled) == VIT_SUCCESS);
  if (!enabled.has_add_camera_calibration)
    CHECK(vit_tracker_enable_extension(tracker, VIT_TRACKER_EXTENSION_ADD_CAMERA_CALIBRATION, true) ==
          VIT_SUCCESS);
  if (!enabled.has_add_imu_calibration)
    CHECK(vit_tracker_enable_extension(tracker, VIT_TRACKER_EXTENSION_ADD_IMU_CALIBRATION, true) ==
          VIT_SUCCESS);
  for (unsigned i = 0; i < cameras; ++i) {
    double offset = cameras == 2 ? (i - 0.5) * 0.13 : (i - 1.5) * 0.04;
    vit_camera_calibration_t cam{i,     640,   480,
                                 25,    375,   375,
                                 319.5, 239.5, VIT_CAMERA_DISTORTION_NONE,
                                 0,     {},    {1, 0, 0, offset, 0, 0, 1, 0, 0, -1, 0, 0, 0, 0, 0, 1}};
    CHECK(vit_tracker_add_camera_calibration(tracker, &cam) == VIT_SUCCESS);
  }
  vit_imu_calibration_t imu{0,
                            rate,
                            {{1, 0, 0, 0, 1, 0, 0, 0, 1}, {}, {.001, .001, .001}, {.016, .016, .016}},
                            {{1, 0, 0, 0, 1, 0, 0, 0, 1}, {}, {.0001, .0001, .0001}, {.0016, .0016, .0016}}};
  CHECK(vit_tracker_add_imu_calibration(tracker, &imu) == VIT_SUCCESS);
  CHECK(vit_tracker_start(tracker) == VIT_SUCCESS);
  return tracker;
}

static void gravity(vit_tracker_t *tracker, int64_t t) {
  vit_imu_sample_t sample{t, 0, 0, 9.81f, 0, 0, 0};
  CHECK(vit_tracker_push_imu_sample(tracker, &sample) == VIT_SUCCESS);
}

static void motion(vit_tracker_t *tracker) {
  // A textured plane with 24 px stereo disparity moves one pixel per pair.
  static uint8_t pixels[2][640 * 480];
  constexpr int64_t epoch = 1000000000;
  int64_t imu = epoch;
  float first = 0;
  for (unsigned frame = 0; frame < 12; ++frame) {
    int64_t t = epoch + (frame + 1) * 40000000LL;
    for (; imu <= t + 5000000; imu += 5000000)
      gravity(tracker, imu);
    for (unsigned c = 0; c < 2; ++c) {
      for (unsigned y = 0; y < 480; ++y) {
        for (unsigned x = 0; x < 640; ++x) {
          unsigned h = ((x + frame + 24 * c) / 5) * 0x9e3779b1u ^ (y / 5) * 0x85ebca77u;
          h = (h ^ (h >> 16)) * 0x7feb352du;
          pixels[c][640 * y + x] = 32 + ((h >> 16) % 192);
        }
      }
      vit_img_sample_t image{c, t, pixels[c], 640, 480, 640, 640 * 480, VIT_IMAGE_FORMAT_L8, 0, nullptr};
      CHECK(vit_tracker_push_img_sample(tracker, &image) == VIT_SUCCESS);
    }
    vit_pose_t *pose = nullptr;
    while (!pose) {
      CHECK(vit_tracker_pop_pose(tracker, &pose) == VIT_SUCCESS);
      if (!pose)
        usleep(1000);
    }
    vit_pose_data_t p{};
    CHECK(vit_pose_get_data(pose, &p) == VIT_SUCCESS);
    vit_pose_destroy(pose);
    CHECK(p.timestamp == t && std::isfinite(p.px));
    if (!frame)
      first = p.px;
    if (frame == 11) {
      std::printf("12 poses, dx=%.5f m\n", p.px - first);
      CHECK(std::abs((p.px - first) - 11 * 0.13 / 24) < 0.015);
    }
  }
}

int main(int argc, char **argv) {
  setbuf(stdout, nullptr);
  CHECK(argc == 2);
  bool moving = !std::strcmp(argv[1], "motion");
  int count = std::atoi(argv[1]);
  CHECK(moving || !std::strcmp(argv[1], "empty") || count == 300 || count == 301);
  auto *tracker = start(moving ? 2 : 4, moving ? 200 : 512);
  if (moving)
    motion(tracker);
  // Without images the estimator pops just one IMU sample before waiting.
  for (int i = 0; i < count; ++i) {
    gravity(tracker, 1000000000LL + i * 1953125LL);
    if (!i)
      usleep(250000);
  }
  usleep(250000);
  std::printf("%s: calling stop\n", argv[1]);
  alarm(5); // Test watchdog only, same bound as the original reproducer.
  CHECK(vit_tracker_stop(tracker) == VIT_SUCCESS);
  puts("stop returned");
  vit_tracker_destroy(tracker);
  puts("destroy returned");
  alarm(0);
}
