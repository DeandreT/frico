// SPDX-License-Identifier: MIT
// Two nine-second passes: primary left, secondary right. 125 events per phase.
static bool wake_link(int phase) {
    return phase < 36 && phase % 18 != 0 && phase % 18 != 16;
}

static void wake_packet(uint8_t *p, int sample, int64_t event, void (*imu)(uint8_t *, int, int, int)) {
    int phase = sample / 125 % 18, target = sample / 2250 + 1;
    if (!wake_link(phase) || phase == 17) return;
    p[0] = 0x5a;
    p[1] = 1;
    uint64_t us = event * 10 / 192;
    memcpy(p + 4, &us, sizeof(us));
    for (int hand = 1; hand <= 2; hand++) {
        bool test = hand == target;
        if (phase >= 2 && !(test && (phase == 5 || phase == 6 || phase == 9 || phase == 11))) {
            imu(p + 13 + p[12], hand, sample, phase == 2 ? 0 : hand == 1 ? -128 : 128);
            p[12] += 21;
        }
        if (test && (phase == 9 || phase == 10)) continue;
        bool isolated = test && sample % 125 < 90; // 140 ms neutral before next control
        bool down = test ? phase == 1 || phase == 4 || phase == 5 || phase == 8 ||
                           phase == 11 || (phase == 12 && isolated) || phase == 15 : phase == 5;
        uint8_t key[] = {9, 1, hand, down || (isolated && phase == 13) ? 255 : 0,
                         128, 128, 0, down || (isolated && phase == 14) ? 128 : 0, 0};
        memcpy(p + 13 + p[12], key, sizeof(key));
        p[12] += sizeof(key);
    }
}
