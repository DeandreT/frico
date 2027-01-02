// SPDX-License-Identifier: MIT
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>
#include "frame_cache_origin.h"

static struct { int64_t result; } records[12];
static struct { typeof(records[0]) *records; } log_data = {records}, *frame_log = &log_data;
static int frame_in_draw, scene_cursor = 1, draw_header = 1, scene_anchor = 6;
static struct { int queue, serial; } scene_job = {1, 83};
static unsigned slots;
static uint64_t draw_sequence;

static uint64_t
frame_event(int kind, int chain, int call, int queue, int serial, int64_t result)
{
   assert(kind == 58 && chain == 1 && call == 6 && queue == 1 && serial == 83);
   assert(slots < 12);
   records[slots].result = result;
   return ++slots;
}

#include "frame_cache_impl.h"

int
main(void)
{
   /* The runner supplies an empty temporary working directory. */
   int original = open("live-key", O_RDWR | O_CREAT | O_EXCL, 0600);
   assert(original >= 0 && !link("live-key", "seed-key"));
   assert(frame_origin(original, "live-key", "live-", "seed-") == 2);
   assert(!unlink("live-key"));
   assert(frame_origin(original, "live-key", "live-", "seed-") == 2);
   int replacement = open("live-key", O_RDWR | O_CREAT | O_EXCL, 0600);
   assert(replacement >= 0);
   assert(frame_origin(original, "live-key", "live-", "seed-") == 2);
   assert(frame_origin(replacement, "live-key", "live-", "seed-") == 1);
   assert(!unlink("live-key") && !link("seed-key", "live-key"));
   assert(frame_origin(replacement, "live-key", "live-", "seed-") == 1);
   assert(!frame_origin(-1, "live-key", "live-", "seed-"));
   assert(!frame_origin(original, "wrong-key", "live-", "seed-"));
   close(original);
   close(replacement);
   assert(!unlink("live-key") && !unlink("seed-key"));

   frame_cache_sample(1, 2);
   assert(!slots);
   frame_in_draw = 1;
   for (unsigned i = 0; i < 36; ++i) {
      draw_sequence = 8 + 5 * i;
      unsigned result = i == 0 ? frame_outcome(0, 2) :
                        i == 1 ? frame_outcome(3, 3) : 0;
      frame_cache_sample(1 + i % 2, result);
   }
   assert(frame_outcome(2, 3) == 5 && frame_outcome(2, 2) == 5);
   assert(slots == 12);
   assert(records[0].result == ((8LL << 6 | 18) | ((13LL << 6 | 37) << 20) |
                                ((18LL << 6 | 16) << 40)));
   frame_cache_sample(1, 1);
   assert(records[11].result == -1);
}
