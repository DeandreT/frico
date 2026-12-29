// SPDX-License-Identifier: MIT
// Guest-only sensor transport. Reuse the frozen inert motor and epoch reader.
#define pico4_station_get_controller unused_controller
#define pico4_ssc_read unused_read
#include "hand_transport.c"
#undef pico4_station_get_controller
#undef pico4_ssc_read
#include "pico4_cam.h"
#include "pico4_blemcu.h"
#include <stdlib.h>

static int sets;
static int16_t samples[3500][2][7];
static unsigned views, delivered;
static FILE *images;
static long worst_cam, worst_radio;
static int token;

void prepare_inputs(void) {
    FILE *f = fopen("/imu", "rb");
    assert(f && fread(&sets, sizeof(sets), 1, f) == 1 && (sets == 25 || sets == 350));
    assert(fread(samples, sizeof(samples[0]), sets * 10, f) == sets * 10 && fgetc(f) == EOF);
    fclose(f);
    images = fopen("/led", "rb");
    assert(images);
}

void pico4_station_get_controller(struct pico4_station *s, enum pico4_station_hand hand,
                                  struct pico4_station_controller *out) {
    bool connected = epoch() != 0;
    *out = (struct pico4_station_controller){
        .connected = connected, .paired = true, .connects = connected};
}

int pico4_station_get_calibration(struct pico4_station *s, enum pico4_station_hand hand,
                                  uint8_t data[PICO4_STATION_CALIBRATION_CHUNKS][PICO4_STATION_CALIBRATION_CHUNK]) {
    return -ENODATA;
}

void check_packet(const struct pico4_blemcu_packet *p, unsigned n) {
    assert(n < sets * 10 && p->imu_count == 2);
    for (int h = 0; h < 2; ++h) {
        const struct pico4_blemcu_imu *m = &p->imu[h];
        assert(m->device == h+1 && m->counter == n && m->offset_us == 1000);
        assert(!memcmp(m->gyro, samples[n][h], 6) && !memcmp(m->accel, samples[n][h]+3, 6));
        assert(m->temperature == samples[n][h][6]);
    }
}

int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *out, int count) {
    static long next;
    usleep(1800);
    long start = epoch(), t = ticks();
    if (!next) next = t;
    int n = 0;
    while (n + 2 <= count && next <= t) {
        out[n++] = (struct pico4_ssc_sample){.suid={1,0}, .ticks=next, .values={9.81f,0,0}, .count=3};
        out[n++] = (struct pico4_ssc_sample){.suid={2,0}, .ticks=next, .count=3};
        next += HZ / 1024;
    }
    while (start && delivered < sets * 10 && n < count) {
        long event = start + delivered * (HZ / 250) + HZ / 1000;
        if (event > t) break;
        struct pico4_ssc_sample *v = &out[n++];
        *v = (struct pico4_ssc_sample){.suid={3,0}, .ticks=event, .count=3, .raw_len=200};
        uint8_t *p = v->raw;
        p[0] = 0x5a;
        p[1] = 1;
        uint64_t us = event * 10 / 192;
        memcpy(p + 4, &us, 8);
        for (int h = 0; h < 2; ++h) {
            record(p + 13 + p[12], h + 1, delivered, 0);
            memcpy(p + 18 + p[12], samples[delivered][h], 14);
            p[12] += 21;
        }
        if (t - event > worst_radio) worst_radio = t - event;
        ++delivered;
    }
    return n;
}

int pico4_cam_open(struct pico4_cam **cam, const struct pico4_cam_config *cfg) {
    assert(cfg->slots == 15);
    *cam = (struct pico4_cam *)&token;
    return 0;
}
int pico4_cam_start(struct pico4_cam *cam) { return 0; }
int pico4_cam_stop(struct pico4_cam *cam) { return 0; }
int pico4_cam_release(struct pico4_cam *cam, const struct pico4_cam_frame *f) { return 0; }
void pico4_cam_close(struct pico4_cam *cam) {}
int pico4_station_camera_start(struct pico4_station *s) { return 0; }
int pico4_station_camera_stop(struct pico4_station *s) { return 0; }
int pico4_station_camera_set_exposure(struct pico4_station *s, unsigned lines, unsigned gain) { return 0; }
int pico4_station_camera_set_each(struct pico4_station *s, const struct pico4_station_exposure scene[4]) { return 0; }

// Each LED image is sparse on a uniform background. Verify the non-background
// pixels again after the driver's RAW10 conversion and factory permutation.
static const int factory[] = {0,2,1,3};
static uint32_t pixels[4][4096], lengths[4];
void check_images(const uint8_t *const image[4], uint32_t stride) {
    assert(stride == 640 && views % 8 == 0);
    for (int k = 0; k < 4; ++k) {
        assert(image[k][0] == 4);
        for (int j = 0; j < lengths[k]; ++j) {
            uint32_t v = pixels[k][j];
            assert(image[k][v >> 8] == (v & 255));
        }
    }
}

int pico4_cam_next(struct pico4_cam *cam, struct pico4_cam_frame *out, int timeout) {
    static uint16_t raw[481 * 640];
    long start = epoch();
    if (!start || views >= sets * 8) {
        usleep(3000);
        return -EINTR;
    }
    unsigned pulse = views / 4, slot = views % 4, k = factory[slot];
    bool led = pulse & 1;
    unsigned lines = led ? 20 : 200;
    long middle = start + 16 * (HZ / 1000) + pulse * (HZ / 50);
    long sof = middle + ((185483L + 19069L * lines / 2) * 12 + 312) / 625;
    long remaining = sof - ticks();
    if (remaining > 0) usleep((remaining * 10 + 191) / 192);
    raw[4] = 16 << 2;
    raw[7] = lines << 2;
    raw[82] = (led ? PICO4_CAM_PHASE_LEDS : PICO4_CAM_PHASE_SCENE) << 2;
    uint16_t *data = raw + 640;
    for (int i = 0; i < 640 * 480; ++i) data[i] = led ? 16 : 384;
    if (led) {
        assert(fread(&lengths[k], 4, 1, images) == 1 && lengths[k] <= 4096);
        assert(fread(pixels[k], 4, lengths[k], images) == lengths[k]);
        for (unsigned i = 0; i < lengths[k]; ++i) {
            uint32_t v = pixels[k][i];
            assert((v >> 8) < 640 * 480);
            data[v >> 8] = (v & 255) << 2;
        }
    }
    long lag = ticks() - middle;
    if (lag > worst_cam) worst_cam = lag;
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    long mono = ts.tv_sec * 1000000000L + ts.tv_nsec - (ticks() - sof) * 625 / 12;
    *out = (struct pico4_cam_frame){.slot=slot, .frame_id=pulse, .sof_qtimer_ns=sof*625/12,
        .sof_monotonic_ns=mono, .sof_boottime_ns=mono, .width=640, .height=480,
        .lines=481, .stride=1280, .meta=raw, .data=data, .size=sizeof(raw)};
    ++views;
    return 0;
}

int duration_ms(void) { return sets * 40 + 400; }
void finish_inputs(void) {
    printf("AGE inputs %d %u %u %ld %ld\n", sets, views, delivered,
           worst_cam * 625 / 12, worst_radio * 625 / 12);
    assert(views == sets * 8 && delivered == sets * 10 && fgetc(images) == EOF);
    fclose(images);
}
