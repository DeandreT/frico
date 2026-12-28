/* SPDX-License-Identifier: MIT
 * Included once in wsi_common.c after frame_trace.h. Chain 1 only.
 */
#include "frame_first.h"

_Thread_local struct first_job first_worker;
_Thread_local uint64_t first_submit;
_Thread_local uint64_t first_display;

static uint64_t first_acquire, first_queues[2];
static unsigned first_paths, first_jobs;

void
first_stop(void)
{
   __atomic_store_n(&first_acquire, 0, __ATOMIC_RELEASE);
}

/* Reserve independent last slots for explicit loss markers. A worker burst
 * must never consume the display budget. Recorder overflow remains separate. */
void
first_path(unsigned stage, uint64_t call, uint64_t x, uint64_t y, int result)
{
   if (!call)
      return;
   unsigned n = __atomic_fetch_add(&first_paths, 1, __ATOMIC_RELAXED);
   if (n < 21)
      frame_event(stage, 1, call, x, y, result);
   else if (n == 21)
      frame_event(FIRST_PATH_CUT, 1, call, stage, 0, 0);
}

void
first_work(unsigned stage, struct first_job job, int detail)
{
   uint64_t call = __atomic_load_n(&first_acquire, __ATOMIC_ACQUIRE);
   if (!call || !job.queue ||
       (job.queue != first_queues[0] && job.queue != first_queues[1]))
      return;
   unsigned n = __atomic_fetch_add(&first_jobs, 1, __ATOMIC_RELAXED);
   if (n < 17)
      frame_event(stage, 1, call, job.queue, job.serial, detail);
   else if (n == 17)
      frame_event(FIRST_WORK_CUT, 1, call, stage, 0, 0);
}

static void
first_arm(struct vk_device *dev, uint64_t call)
{
   unsigned i = 0;
   vk_foreach_queue(q, dev) {
      if (i < 2)
         first_queues[i++] = q->first_id;
   }
   __atomic_store_n(&first_acquire, call, __ATOMIC_RELEASE);
   vk_foreach_queue(q, dev) {
      /* Worker publishes the serial and its last stage as one sample. */
      uint64_t state = __atomic_load_n(&q->first_state, __ATOMIC_ACQUIRE);
      first_path(FIRST_SNAPSHOT, call, q->first_id, state >> 8, state & 255);
   }
}
