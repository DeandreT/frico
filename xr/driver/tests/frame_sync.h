/* SPDX-License-Identifier: MIT */
#pragma once
#include "frame_first.h"

/* Private, single-queue trace. Never put these pointers in a trace slot. */
struct frame_targets {
   const void *sync[8];
   unsigned count;
};

int frame_sync_selected(uint64_t queue);
void frame_sync_wait(uint64_t call, uint64_t queue, const void *sync);
void frame_sync_execute(struct first_job job, const struct frame_targets *targets);
