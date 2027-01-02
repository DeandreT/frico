// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdint.h>

static struct { int64_t result; } records[1];
static struct { typeof(records[0]) *records; } log_data = {records}, *frame_log = &log_data;
static int frame_in_draw, scene_cursor = 1, draw_header = 1, scene_anchor = 6;
static struct { int queue, serial; } scene_job = {1, 83};
static unsigned slots;

static uint64_t
frame_event(int kind, int chain, int call, int queue, int serial, int result)
{
   assert(kind == 58 && chain == 1 && call == 6 && queue == 1 && serial == 83);
   assert(!result && !slots);
   return ++slots;
}

#include "frame_cache_impl.h"

int
main(void)
{
   frame_cache_sample(0, 1, 0);
   assert(!slots);
   frame_in_draw = 1;
   frame_cache_sample(0, 2, 0);
   frame_cache_sample(1, 1, 0);
   frame_cache_sample(1, 0, 1);
   assert(records[0].result == 1 + (INT64_C(1) << 40) + (INT64_C(1) << 50));
   frame_cache_sample(1, 1, 1);
   frame_cache_sample(1, 0, 1);
   assert(records[0].result == -1);
}
