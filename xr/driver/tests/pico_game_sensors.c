// SPDX-License-Identifier: MIT
// Reuse the isolated SSC and station fixture. Only the sensor stream and
// connected hands differ. No OpenVR symbols or client synchronization.
#define pico4_ssc_read inertial_read
#define pico4_station_get_controller idle_controller
#include "pico_sensors.c"
#undef pico4_station_get_controller
#undef pico4_ssc_read

void pico4_station_get_controller(struct pico4_station *s, enum pico4_station_hand hand,
                                  struct pico4_station_controller *out) {
    *out = (struct pico4_station_controller){.connected = true};
}

int pico4_station_motor(struct pico4_station *s, enum pico4_station_hand hand,
                        unsigned level, unsigned duration_ms) {
    if (!access("/run/pico-haptics", F_OK)) {
        // Terminal sink only. No transport, device access or acknowledgement.
        fprintf(stderr, "INERT-MOTOR %d %d %u %u\n", getpid(),
                s == (struct pico4_station *)&station ? (int)hand : -1, level, duration_ms);
    }
    return -ENODEV;
}

int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *samples, int count) {
    if (count < 3) return -EINVAL;
    int n = inertial_read(s, timeout, samples, count);
    if (n != 2) return n;
    uint64_t ticks = samples[0].ticks;
    // 750 ms each: idle, left X, idle, right A. Each key packet includes
    // both hands so a release always traverses the real PICO decoder.
    unsigned phase = (ticks / 14400000) % 4;
    struct pico4_ssc_sample *keys = &samples[2];
    *keys = (struct pico4_ssc_sample){
        .suid = {3, 0}, .ticks = ticks, .count = 3, .raw_len = 31,
        .raw = {0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 18,
                9, 1, 1, phase == 1 ? 102 : 0, 128, 128, 0, phase == 1 ? 4 : 0, 0,
                9, 1, 2, phase == 3 ? 204 : 0, 128, 128, 0, phase == 3 ? 4 : 0, 0},
    };
    return 3;
}
