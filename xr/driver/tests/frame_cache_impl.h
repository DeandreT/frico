/* SPDX-License-Identifier: MIT
 * Three 20-bit samples per atomic word. Each names the LLVM_DONE sequence,
 * stage (1 fragment, 2 vertex), and outcome. Never overwrite earlier samples.
 */
void
frame_cache_sample(unsigned stage, unsigned outcome)
{
   static _Thread_local int64_t *word;
   static _Thread_local unsigned count;
   if (!frame_in_draw || !scene_cursor || !draw_header || count > 36)
      return;
   if (count == 36) {
      __atomic_store_n(word, -1, __ATOMIC_RELEASE);
      count++;
      return;
   }
   unsigned shift = (count % 3) * 20;
   int64_t sample = (draw_sequence << 6) | (stage << 4) | outcome;
   if (!shift) {
      uint64_t slot = frame_event(58, 1, scene_anchor, scene_job.queue,
                                  scene_job.serial, sample);
      if (!slot)
         return;
      word = &frame_log->records[slot - 1].result;
   } else {
      __atomic_fetch_or(word, sample << shift, __ATOMIC_RELEASE);
   }
   count++;
}
