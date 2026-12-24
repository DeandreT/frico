// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

#ifndef FRICO_FIXTURE_REPLAY_H
#define FRICO_FIXTURE_REPLAY_H

#include "frico_pico4_contract.h"

// Private static-link contract. No OpenVR objects, borrowed buffers or callbacks.
struct FricoFixtureReplayDecision {
    FricoPico4SampleOrder order;
    uint64_t accepted_imu;
    int64_t packet_ns; // zero means no pose publication or liveness refresh
    uint8_t keys;      // masks select original records in wire order
    uint8_t battery;
};

struct FricoFixtureReplayClock {
    int64_t last_rx_ns;
    int64_t last_packet_ns;
    uint8_t expired;
};

extern "C" FricoFixtureReplayDecision frico_fixture_replay_packet(
    FricoPico4BlePacket packet, FricoPico4SampleOrder order, uint64_t accepted_imu,
    int device, int64_t last_packet_ns, int64_t now_ns);

// A positive packet_ns commits reception after key/battery callbacks. Zero ages
// the current clocks, including a frame on which the feed returned no packet.
extern "C" FricoFixtureReplayClock frico_fixture_replay_clock(
    int64_t last_rx_ns, int64_t last_packet_ns, int64_t now_ns, int64_t packet_ns);

static_assert(sizeof(FricoPico4BlePacket) == 256 && alignof(FricoPico4BlePacket) == 8);
static_assert(offsetof(FricoPico4BlePacket, imu) == 12);
static_assert(offsetof(FricoPico4BlePacket, keys) == 208);
static_assert(offsetof(FricoPico4BlePacket, battery) == 236);
static_assert(sizeof(FricoFixtureReplayDecision) == 40 && alignof(FricoFixtureReplayDecision) == 8);
static_assert(offsetof(FricoFixtureReplayDecision, accepted_imu) == 16);
static_assert(offsetof(FricoFixtureReplayDecision, packet_ns) == 24);
static_assert(offsetof(FricoFixtureReplayDecision, keys) == 32);
static_assert(offsetof(FricoFixtureReplayDecision, battery) == 33);
static_assert(sizeof(FricoFixtureReplayClock) == 24 && alignof(FricoFixtureReplayClock) == 8);
static_assert(offsetof(FricoFixtureReplayClock, last_packet_ns) == 8);
static_assert(offsetof(FricoFixtureReplayClock, expired) == 16);

#endif
