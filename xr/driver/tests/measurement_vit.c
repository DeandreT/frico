// SPDX-License-Identifier: MIT
// Guest-only public VIT input source. No image estimator or OpenVR interface.
#define VIT_INTERFACE_IMPLEMENTATION
#include "vit_interface.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

struct vit_pose {
  vit_pose_data_t data;
};
struct vit_tracker {
  pthread_mutex_t lock;
  FILE *trace;
  vit_pose_data_t input[64];
  unsigned count, next, cameras, images;
  int64_t epoch, latest;
  bool imu, running;
};

static int64_t now(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts))
    abort();
  return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

vit_result_t vit_api_get_version(uint32_t *a, uint32_t *b, uint32_t *c) {
  *a = VIT_HEADER_VERSION_MAJOR;
  *b = VIT_HEADER_VERSION_MINOR;
  *c = VIT_HEADER_VERSION_PATCH;
  return VIT_SUCCESS;
}

vit_result_t vit_tracker_create(const vit_config_t *config,
                                vit_tracker_t **out) {
  *out = NULL;
  if (getuid() != 1000 || access("/run/pico-test", F_OK) ||
      config->cam_count != 4)
    return VIT_ERROR_INVALID_VALUE;
  FILE *file = fopen("/run/measurements.txt", "r");
  if (!file)
    return VIT_ERROR_INVALID_VALUE;
  vit_tracker_t *t = calloc(1, sizeof(*t));
  if (!t) {
    fclose(file);
    return VIT_ERROR_ALLOCATION_FAILURE;
  }
  while (t->count < 64) {
    vit_pose_data_t *p = &t->input[t->count];
    int n =
        fscanf(file, "%ld%f%f%f%f%f%f%f%f%f%f", &p->timestamp, &p->px, &p->py,
               &p->pz, &p->ox, &p->oy, &p->oz, &p->ow, &p->vx, &p->vy, &p->vz);
    if (n == EOF)
      break;
    if (n != 11 || p->timestamp <= 0 ||
        (t->count && p->timestamp <= t->input[t->count - 1].timestamp)) {
      fclose(file);
      free(t);
      return VIT_ERROR_INVALID_VALUE;
    }
    t->count++;
  }
  fclose(file);
  if (!t->count || t->count == 64 || pthread_mutex_init(&t->lock, NULL)) {
    free(t);
    return VIT_ERROR_INVALID_VALUE;
  }
  t->trace = fopen("/run/user/1000/measurement.trace", "wx");
  if (!t->trace) {
    pthread_mutex_destroy(&t->lock);
    free(t);
    return VIT_ERROR_INVALID_VALUE;
  }
  setvbuf(t->trace, NULL, _IOLBF, 0);
  fprintf(t->trace, "create %ld %u\n", now(), t->count);
  *out = t;
  return VIT_SUCCESS;
}

vit_result_t vit_tracker_has_image_format(const vit_tracker_t *t,
                                          vit_image_format_t f, bool *v) {
  *v = f == VIT_IMAGE_FORMAT_L8;
  return VIT_SUCCESS;
}
vit_result_t
vit_tracker_get_supported_extensions(const vit_tracker_t *t,
                                     vit_tracker_extension_set_t *e) {
  *e = (vit_tracker_extension_set_t){true, true, false, false};
  return VIT_SUCCESS;
}
vit_result_t
vit_tracker_get_enabled_extensions(const vit_tracker_t *t,
                                   vit_tracker_extension_set_t *e) {
  return vit_tracker_get_supported_extensions(t, e);
}
vit_result_t vit_tracker_enable_extension(vit_tracker_t *t,
                                          vit_tracker_extension_t ext,
                                          bool value) {
  return (ext == VIT_TRACKER_EXTENSION_ADD_CAMERA_CALIBRATION ||
          ext == VIT_TRACKER_EXTENSION_ADD_IMU_CALIBRATION) &&
                 value
             ? VIT_SUCCESS
             : VIT_ERROR_NOT_SUPPORTED;
}
vit_result_t
vit_tracker_add_camera_calibration(vit_tracker_t *t,
                                   const vit_camera_calibration_t *c) {
  if (c->camera_index >= 4)
    return VIT_ERROR_INVALID_VALUE;
  t->cameras |= 1u << c->camera_index;
  return VIT_SUCCESS;
}
vit_result_t vit_tracker_add_imu_calibration(vit_tracker_t *t,
                                             const vit_imu_calibration_t *c) {
  t->imu = c->imu_index == 0;
  return t->imu ? VIT_SUCCESS : VIT_ERROR_INVALID_VALUE;
}
vit_result_t vit_tracker_start(vit_tracker_t *t) {
  if (!t->imu || t->cameras != 15)
    return VIT_ERROR_INVALID_VALUE;
  fprintf(t->trace, "start %ld\n", now());
  __atomic_store_n(&t->running, true, __ATOMIC_RELEASE);
  return VIT_SUCCESS;
}
vit_result_t vit_tracker_is_running(const vit_tracker_t *t, bool *v) {
  *v = __atomic_load_n(&t->running, __ATOMIC_ACQUIRE);
  return VIT_SUCCESS;
}
vit_result_t vit_tracker_push_imu_sample(vit_tracker_t *t,
                                         const vit_imu_sample_t *s) {
  pthread_mutex_lock(&t->lock);
  if (__atomic_load_n(&t->running, __ATOMIC_ACQUIRE)) {
    if (!t->epoch) {
      t->epoch = s->timestamp;
      fprintf(t->trace, "epoch %ld %ld\n", now(), t->epoch);
    }
    t->latest = s->timestamp;
  }
  pthread_mutex_unlock(&t->lock);
  return VIT_SUCCESS;
}
vit_result_t vit_tracker_push_img_sample(vit_tracker_t *t,
                                         const vit_img_sample_t *s) {
  if (s->format != VIT_IMAGE_FORMAT_L8 || s->cam_index >= 4)
    return VIT_ERROR_INVALID_VALUE;
  if (__atomic_load_n(&t->running, __ATOMIC_ACQUIRE))
    __atomic_add_fetch(&t->images, 1, __ATOMIC_RELAXED);
  return VIT_SUCCESS;
}

// Release only from the declared input, paced by the unscaled sensor stream.
vit_result_t vit_tracker_pop_pose(vit_tracker_t *t, vit_pose_t **out) {
  if (out)
    *out = NULL;
  pthread_mutex_lock(&t->lock);
  if (__atomic_load_n(&t->running, __ATOMIC_ACQUIRE) && t->epoch &&
      t->next < t->count &&
      t->latest - t->epoch >= t->input[t->next].timestamp + 40000000) {
    vit_pose_data_t p = t->input[t->next];
    p.timestamp += t->epoch;
    if (out) {
      *out = malloc(sizeof(**out));
      if (!*out) {
        pthread_mutex_unlock(&t->lock);
        return VIT_ERROR_ALLOCATION_FAILURE;
      }
      (*out)->data = p;
    }
    fprintf(t->trace, "pop %ld %ld %ld\n", now(), p.timestamp, t->latest);
    t->next++;
  }
  pthread_mutex_unlock(&t->lock);
  return VIT_SUCCESS;
}
vit_result_t vit_pose_get_data(const vit_pose_t *p, vit_pose_data_t *d) {
  *d = p->data;
  return VIT_SUCCESS;
}
void vit_pose_destroy(vit_pose_t *p) { free(p); }
vit_result_t vit_tracker_reset(vit_tracker_t *t) {
  fprintf(t->trace, "reset %ld\n", now());
  return VIT_ERROR_NOT_SUPPORTED;
}
vit_result_t vit_tracker_stop(vit_tracker_t *t) {
  pthread_mutex_lock(&t->lock);
  __atomic_store_n(&t->running, false, __ATOMIC_RELEASE);
  fprintf(t->trace, "stop %ld %u %u\n", now(), t->next,
          __atomic_load_n(&t->images, __ATOMIC_RELAXED));
  pthread_mutex_unlock(&t->lock);
  return VIT_SUCCESS;
}
void vit_tracker_destroy(vit_tracker_t *t) {
  fprintf(t->trace, "destroy %ld\n", now());
  fclose(t->trace);
  pthread_mutex_destroy(&t->lock);
  free(t);
}
vit_result_t vit_tracker_get_timing_titles(const vit_tracker_t *t,
                                           vit_tracker_timing_titles *titles) {
  return VIT_ERROR_NOT_SUPPORTED;
}
vit_result_t vit_pose_get_timing(const vit_pose_t *p,
                                 vit_pose_timing_t *timing) {
  return VIT_ERROR_NOT_SUPPORTED;
}
vit_result_t vit_pose_get_features(const vit_pose_t *p, uint32_t i,
                                   vit_pose_features_t *features) {
  return VIT_ERROR_NOT_SUPPORTED;
}
