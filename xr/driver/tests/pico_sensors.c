// SPDX-License-Identifier: MIT
// Hardware boundary for a disposable ARM64 virt guest. No OpenVR symbols.
#include "pico4_ssc.h"
#include "pico4_station.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int sensor, station;

int pico4_ssc_open(struct pico4_ssc **out, int timeout) {
    if (getuid() != 1000 || access("/run/pico-test", F_OK) ||
        !access("/run/user/1000/lost", F_OK))
        return -ENODEV;
    *out = (struct pico4_ssc *)&sensor;
    fprintf(stderr, "FIXTURE SSC open\n");
    return 0;
}
void pico4_ssc_close(struct pico4_ssc **out) {
    *out = NULL;
    fprintf(stderr, "FIXTURE SSC close\n");
}
int pico4_ssc_find(struct pico4_ssc *s, const char *name, struct pico4_ssc_suid *out, int timeout) {
    int id = !strcmp(name, "accel") ? 1 : !strcmp(name, "gyro") ? 2 :
             !strcmp(name, "ble_mcu") ? 3 : 0;
#ifdef FRICO_TEST_PROXIMITY
    if (!strcmp(name, "proximity")) id = 4;
#endif
    if (!id)
        return -ENOENT;
    *out = (struct pico4_ssc_suid){id, 0};
    fprintf(stderr, "FIXTURE SSC found %s\n", name);
    return 0;
}
int pico4_ssc_enable(struct pico4_ssc *s, const struct pico4_ssc_suid *id, float rate) {
    return 0;
}
int pico4_ssc_disable(struct pico4_ssc *s, const struct pico4_ssc_suid *id) { return 0; }
#ifdef FRICO_TEST_PROXIMITY
static bool enabled;
static int previous;

int pico4_ssc_enable_on_change(struct pico4_ssc *s, const struct pico4_ssc_suid *id) {
    enabled = id->low == 4 && !id->high;
    return enabled ? 0 : -EINVAL;
}
int pico4_ssc_disable_on_change(struct pico4_ssc *s, const struct pico4_ssc_suid *id) {
    enabled = false;
    return 0;
}

// Send one indication per command. Acknowledge only on the next transport
// read, after the production IMU thread has handled the previous sample.
static bool proximity(struct pico4_ssc_sample *sample, uint64_t ticks) {
    static bool pending;
    if (pending) {
        FILE *ack = fopen("/run/user/1000/proximity-ack", "w");
        if (ack) {
            fputc(previous, ack);
            fclose(ack);
        }
        pending = false;
    }
    FILE *input = fopen("/run/user/1000/proximity-input", "r");
    if (!input) return false;
    int command = fgetc(input);
    fclose(input);
    if (command == previous || (command != 'L' && command != 'F' && command != 'N'))
        return false;
    previous = command;
    pending = true;
    *sample = (struct pico4_ssc_sample){.suid = {4, 0}, .ticks = ticks,
        .values = {command == 'N', 210, command == 'L' ? 2 : 3}, .count = 3, .proximity = true};
    return true;
}
#endif
// Keep the reconnect transaction inside the same synthetic transport. A real
// subscription must never consume the fixture's opaque client as a QRTR socket.
int pico4_ssc_subscribe(struct pico4_ssc **out, const char *const *names,
                        struct pico4_ssc_suid *ids, int count, float rate, int timeout) {
    int result = pico4_ssc_open(out, timeout);
    for (int i = 0; !result && i < count; i++)
        result = pico4_ssc_find(*out, names[i], &ids[i], timeout);
    return result;
}
int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *samples, int count) {
    usleep(4000);
    if (!access("/run/user/1000/lost", F_OK))
        return -ECONNRESET;
    if (count < 2)
        return -EINVAL;
    uint64_t ticks;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    // Raw X is headset up. Alternate yaw every two seconds after warmup.
    float yaw = (ticks / 38400000) % 2 ? .45f : -.45f;
    samples[0] = (struct pico4_ssc_sample){.suid = {1, 0}, .ticks = ticks,
                                          .values = {9.81f, 0, 0}, .count = 3};
    samples[1] = (struct pico4_ssc_sample){.suid = {2, 0}, .ticks = ticks,
                                          .values = {yaw, 0, 0}, .count = 3};
#ifdef FRICO_TEST_PROXIMITY
    if (enabled && count >= 3 && proximity(&samples[2], ticks)) return 3;
#endif
    return 2;
}
int pico4_station_open(struct pico4_station **out, const char *path) {
    *out = (struct pico4_station *)&station;
    fprintf(stderr, "FIXTURE station open\n");
    return 0;
}
void pico4_station_close(struct pico4_station *s) { fprintf(stderr, "FIXTURE station close\n"); }
void pico4_station_set_camera_hz(struct pico4_station *s, unsigned hz) {}
int pico4_station_reset(struct pico4_station *s) { return 0; }
int pico4_station_sleep(struct pico4_station *s) { return 0; }
int pico4_station_poll(struct pico4_station *s, int timeout) { usleep(10000); return 0; }
int pico4_station_keep_paired(struct pico4_station *s, const char *path) { return 0; }
struct pico4_station_ops pico4_station_ops(struct pico4_station *s) {
    return (struct pico4_station_ops){0};
}
int pico4_station_control_open(struct pico4_station_control **out, const char *path,
                               struct pico4_station_ops ops) { return -ENODEV; }
void pico4_station_get_controller(struct pico4_station *s, enum pico4_station_hand hand,
                                  struct pico4_station_controller *out) {
    *out = (struct pico4_station_controller){0};
    out->connected = hand == PICO4_STATION_HAND_LEFT && !access("/run/user/1000/hand", F_OK);
}
