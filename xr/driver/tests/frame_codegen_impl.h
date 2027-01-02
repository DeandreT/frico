/* SPDX-License-Identifier: MIT
 * First uncached engine created inside a direct draw on the selected worker.
 * Read the three most recent phases while this same writer owns the ring.
 */
void
frame_codegen(unsigned level)
{
   static _Thread_local int recorded;
   if (!frame_in_draw || !draw_header || !scene_cursor || recorded || draw_sequence < 3)
      return;
   const unsigned stage = (*draw_words[(draw_sequence - 3) % 32] >> 29) & 31;
   if (stage < FD_FRAGMENT || stage > FD_VERTEX ||
       ((*draw_words[(draw_sequence - 2) % 32] >> 29) & 31) != FD_VARIANT ||
       ((*draw_words[(draw_sequence - 1) % 32] >> 29) & 31) != FD_LLVM)
      return;
   recorded = 1;
   frame_event(59, 1, scene_anchor, scene_job.queue, scene_job.serial,
               (stage << 4) | level);
}
