// SPDX-License-Identifier: MIT
// Feed the real recorder a deterministic clock and exercise replacement.
#include <assert.h>
#include <stdio.h>
#include <time.h>
#include "frame_draw.h"

static struct frame_record { uint64_t ns; int64_t result; } records[33];
static struct { struct frame_record *records; } log_data = {records}, *frame_log = &log_data;
static uint64_t scene_anchor = 6, ticks, slots;
static int64_t engine;
static struct first_job scene_job = {1, 83};
_Thread_local int64_t *scene_cursor;
_Thread_local uint64_t scene_commands;

static int
tick(clockid_t clock, struct timespec *ts)
{
   assert(clock == CLOCK_MONOTONIC);
   *ts = (struct timespec){0, 123 + 1000 * ++ticks};
   return 0;
}

static uint64_t
frame_event(unsigned kind, unsigned chain, unsigned call, unsigned queue,
            unsigned serial, int64_t value)
{
   assert(chain == 1 && call == 6 && queue == 1 && serial == 83);
   if (kind == 59) {
      assert(!engine);
      engine = value;
      return 34;
   }
   assert(slots < 33 && kind == (slots ? 57 : 56));
   records[slots] = (struct frame_record){123 + 1000 * ticks, value};
   return ++slots;
}

#define clock_gettime tick
#include "frame_draw_impl.h"
#include "frame_codegen_impl.h"

int
main(void)
{
   frame_draw_begin();
   assert(!slots);
   int64_t cursor = 0;
   scene_cursor = &cursor;
   frame_draw_begin();
   for (scene_commands = 1; scene_commands <= 8; scene_commands++) {
      frame_draw_nested(FD_FRAGMENT);
      frame_draw_mark(FD_DRAW);
      frame_draw_mark(FD_STATE_READY);
      frame_draw_mark(FD_SUBMIT);
      frame_draw_nested(FD_GEOMETRY);
      frame_draw_nested(FD_GEOMETRY_DONE);
      frame_draw_mark(FD_SUBMIT_DONE);
      frame_draw_mark(FD_RETURN);
   }
   assert(slots == 33 && ticks == 56 && records[0].result == 56);
   for (unsigned i = 0; i < slots; i++)
      printf("%llu %lld\n", (unsigned long long)records[i].ns,
             (long long)records[i].result);
   frame_codegen(2);
   frame_draw_mark(FD_DRAW);
   frame_codegen(2);
   assert(!engine);
   frame_draw_nested(FD_FRAGMENT);
   frame_draw_nested(FD_VARIANT);
   frame_draw_nested(FD_LLVM);
   frame_codegen(0);
   frame_codegen(2);
   assert(engine == (FD_FRAGMENT << 4));
   scene_commands = 32768;
   frame_draw_mark(FD_PROGRESS);
   assert(!draw_header && records[0].result == -1);
}
