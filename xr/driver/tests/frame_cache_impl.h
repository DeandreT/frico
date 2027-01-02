/* SPDX-License-Identifier: MIT
 * One atomic word for the selected worker, independent of timing ring wrap.
 * Each stage has three 10-bit counts: carried object, other object, compiled.
 */
void
frame_cache_sample(unsigned vertex, unsigned delivered, unsigned compiled)
{
   static _Thread_local int64_t *word;
   static _Thread_local int64_t counts;
   if (!frame_in_draw || !scene_cursor || !draw_header || counts < 0)
      return;
   if (!word) {
      uint64_t slot = frame_event(58, 1, scene_anchor, scene_job.queue,
                                  scene_job.serial, 0);
      if (!slot)
         return;
      word = &frame_log->records[slot - 1].result;
   }
   unsigned shift = 30 * vertex + (compiled ? 20 : delivered == 2 ? 0 : 10);
   if (!!delivered == !!compiled || ((counts >> shift) & 1023) == 1023)
      counts = -1;
   else
      counts += INT64_C(1) << shift;
   __atomic_store_n(word, counts, __ATOMIC_RELEASE);
}
