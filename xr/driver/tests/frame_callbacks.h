// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>

// Scalar-only little-endian transfer. Never transmit DriverPose_t padding.
struct Callback {
    int64_t entry, index, role, ordinal, query, late, result, state;
    double offset, world[7], head[7], pose[7], linear[3], angular[3], accel[3], alpha[3];
    double returned_linear[3], returned_angular[3];
};
static_assert(sizeof(Callback) == 384);

extern "C" void pair_callback(Callback *);
