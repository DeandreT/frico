// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// AArch64 ABI and contract math verification for PICO 4 tracking/controller bridge
// (executed natively on ARM64 under qemu-aarch64).

#include "frico_pico4_contract.h"

#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL [aarch64-contract]: %s\n", msg);
        g_failures++;
    }
}

static int near(double a, double b) {
    return fabs(a - b) <= 1e-4;
}

int main(void) {
    printf("AArch64 PICO4 contract ABI: sizeof(SlamFeedImu)=%zu sizeof(SlamFeedPose)=%zu "
           "offsetof(poses_written)=%zu offsetof(room_state)=%zu\n",
           sizeof(FricoPico4SlamFeedImu),
           sizeof(FricoPico4SlamFeedPose),
           offsetof(FricoPico4SlamFeed, poses_written),
           offsetof(FricoPico4SlamFeed, room_state));

    check(sizeof(FricoPico4SlamFeedImu) == 40u, "SlamFeedImu == 40 bytes");
    check(sizeof(FricoPico4SlamFeedPose) == 136u, "SlamFeedPose == 136 bytes");
    check(offsetof(FricoPico4SlamFeed, poses_written) == 32u, "poses_written offset == 32");
    check(offsetof(FricoPico4SlamFeed, room_state) == 48u, "room_state offset == 48");

    // Verify stock_to_openxr coordinate conversion on ARM64
    FricoPico4SlamFeedPose p;
    memset(&p, 0, sizeof(p));
    p.ts_ns = 1000000000LL;
    p.position[0] = 1.25;
    p.position[1] = -0.30;
    p.position[2] = 0.50;
    p.orientation[0] = 1.0;
    p.confidence = 1u;

    FricoXrPoseRelation rel;
    check(frico_pico4_slam_to_xr_pose(&p, NULL, 1005000000LL, FRICO_PICO4_SLAM_STALE_NS, 250000000LL, &rel),
          "slam_to_xr_pose succeeded");
    check(near(rel.position.x, 0.30) && near(rel.position.y, 1.25) && near(rel.position.z, 0.50),
          "ARM64 position transform (-y, x, z)");
    check(rel.sample_age_ns == 5000000LL && rel.applied_predict_ns == FRICO_PICO4_MAX_PREDICT_NS,
          "ARM64 sample_age_ns and clamped applied_predict_ns recorded");
    check(!frico_pico4_slam_to_xr_pose(&p, NULL, 999000000LL, FRICO_PICO4_SLAM_STALE_NS, 0, &rel),
          "ARM64 future head sample rejected");
    check(!frico_pico4_slam_to_xr_pose(&p, NULL, 1500000000LL, FRICO_PICO4_SLAM_STALE_NS, 0, &rel),
          "ARM64 stale head sample rejected");

    // Verify ble_mcu parsing & SteamVR input mapping on ARM64
    uint8_t raw[200];
    memset(raw, 0, sizeof(raw));
    raw[0] = FRICO_PICO4_BLEMCU_MAGIC;
    raw[4] = 0x10;
    raw[5] = 0x27; // station_time_us = 10000
    raw[12] = 13;  // 9 (keys) + 4 (battery)
    raw[13] = 9;
    raw[14] = 1; // TYPE_KEYS
    raw[15] = FRICO_PICO4_BLEMCU_LEFT;
    raw[16] = 255; // trigger
    raw[17] = 255; // stick_y
    raw[18] = 0;   // stick_x
    raw[19] = 0;   // grip
    raw[20] = (uint8_t)(FRICO_PICO4_BTN_AX | FRICO_PICO4_BTN_APP);
    raw[21] = (uint8_t)FRICO_PICO4_TOUCH_AX;
    raw[22] = 4;
    raw[23] = 2; // TYPE_BATTERY
    raw[24] = FRICO_PICO4_BLEMCU_LEFT;
    raw[25] = 5;

    FricoPico4BlePacket pkt;
    check(frico_pico4_blemcu_parse(raw, sizeof(raw), &pkt), "ble_mcu parse succeeded");
    check(pkt.station_time_us == 10000u && pkt.key_count == 1 && pkt.battery_count == 1,
          "ble_mcu fields parsed on ARM64");

    FricoPico4ControllerInputState st;
    frico_pico4_keys_to_steamvr(true, true, &pkt.keys[0], &st);
    check(st.x_click && st.system_click && near(st.joystick_y, 1.0) && near(st.joystick_x, -1.0),
          "ARM64 SteamVR controller mapping verified");

    float batt = 0.0f;
    check(frico_pico4_battery_fraction(pkt.battery[0].level, &batt) && near(batt, 1.0),
          "ARM64 battery 5/5 -> 1.0");

    if (g_failures > 0) {
        fprintf(stderr, "AArch64 PICO4 contract failed (%d failure(s))\n", g_failures);
        return 1;
    }
    printf("ALL AARCH64 PICO4 CONTRACT CHECKS PASSED\n");
    return 0;
}
