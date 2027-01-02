/* SPDX-License-Identifier: MIT
 * One submit worker, no raster thread writes. Keep the last 32 transitions.
 * The reservation clock stays immutable. Each replacement is one aligned
 * word: sequence:14, command ordinal:15, phase:5, elapsed microseconds:29.
 */
#include "frame_draw.h"

_Thread_local int frame_in_draw;
static _Thread_local struct frame_record *draw_header;
static _Thread_local int64_t *draw_words[32];
static _Thread_local uint64_t draw_sequence;

void
frame_draw_begin(void)
{
   if (!scene_cursor)
      return;
   const uint64_t slot = frame_event(56, 1, scene_anchor, scene_job.queue,
                                     scene_job.serial, 0);
   if (slot)
      draw_header = &frame_log->records[slot - 1];
}

void
frame_draw_mark(enum frame_draw_phase phase)
{
   if (!draw_header || !scene_cursor)
      return;
   if (phase == FD_DRAW || phase == FD_INDEXED)
      frame_in_draw = 1;
   if (phase == FD_RETURN)
      frame_in_draw = 0;

   struct timespec ts;
   if (draw_sequence >= 16383 || scene_commands >= 32768 ||
       clock_gettime(CLOCK_MONOTONIC, &ts))
      goto invalid;
   const uint64_t now = (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
   const uint64_t us = (now - draw_header->ns) / 1000;
   if (us >= (1ull << 29))
      goto invalid;
   unsigned index = draw_sequence % 32;
   uint64_t seq = ++draw_sequence;
   int64_t word = (seq << 49) | (scene_commands << 34) |
                  ((uint64_t)phase << 29) | us;
   if (!draw_words[index]) {
      uint64_t slot = frame_event(57, 1, scene_anchor, scene_job.queue,
                                  scene_job.serial, word);
      if (!slot)
         goto invalid;
      draw_words[index] = &frame_log->records[slot - 1].result;
   } else {
      __atomic_store_n(draw_words[index], word, __ATOMIC_RELEASE);
   }
   __atomic_store_n(&draw_header->result, seq, __ATOMIC_RELEASE);
   return;

invalid:
   __atomic_store_n(&draw_header->result, -1, __ATOMIC_RELEASE);
   draw_header = NULL;
   frame_in_draw = 0;
}
