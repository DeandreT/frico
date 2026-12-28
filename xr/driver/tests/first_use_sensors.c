// SPDX-License-Identifier: MIT
// Only the guest transport changes. Reuse #658's two-hand key packet.
#define pico4_ssc_read base_read
#define pico4_station_get_controller base_controller
#include "pico_sensors.c"
#undef pico4_station_get_controller
#undef pico4_ssc_read

void pico4_station_get_controller(struct pico4_station *s, enum pico4_station_hand hand,
                                 struct pico4_station_controller *out) {
    *out = (struct pico4_station_controller){
        .connected = !access(hand == PICO4_STATION_HAND_LEFT ?
            "/run/user/1000/left" : "/run/user/1000/right", F_OK)};
}

int pico4_ssc_read(struct pico4_ssc *s, int timeout, struct pico4_ssc_sample *samples, int count) {
    if (count < 3) return -EINVAL;
    int n = base_read(s, timeout, samples, count);
    if (n != 2) return n;
    bool left = !access("/run/user/1000/press-left", F_OK);
    bool right = !access("/run/user/1000/press-right", F_OK);
    // Trigger travel and the separate physical trigger bit, no face buttons.
    samples[2] = (struct pico4_ssc_sample){
        .suid = {3, 0}, .ticks = samples[0].ticks, .count = 3, .raw_len = 31,
        .raw = {0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 18,
                9, 1, 1, left ? 255 : 0, 128, 128, 0, left ? 128 : 0, 0,
                9, 1, 2, right ? 255 : 0, 128, 128, 0, right ? 128 : 0, 0},
    };
    return 3;
}
