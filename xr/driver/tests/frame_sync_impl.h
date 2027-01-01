/* SPDX-License-Identifier: MIT
 * Included once after frame_first_impl.h. Only the selected queue's submit
 * worker and first present participate. Neither holds this lock across Mesa.
 */
#include <pthread.h>
#include "frame_sync.h"

static pthread_mutex_t relation_lock = PTHREAD_MUTEX_INITIALIZER;
static const struct frame_targets *executing;
static const void *waiting;
static uint64_t wait_call, executing_serial;
static int compared;

int
frame_sync_selected(uint64_t queue)
{
   return __atomic_load_n(&first_acquire, __ATOMIC_ACQUIRE) &&
          queue && queue == first_queues[0] && !first_queues[1];
}

/* Either side can arrive first. Both borrow scopes must still be open.
 * Consume the single sample even when a target is unsupported or repeated.
 */
static void
compare_live(uint64_t queue)
{
   if (compared || !waiting || !executing)
      return;
   compared = 1;
   unsigned matches = 0;
   for (unsigned i = 0; i < executing->count; i++) {
      if (!executing->sync[i])
         return;
      for (unsigned j = 0; j < i; j++)
         if (executing->sync[i] == executing->sync[j])
            return;
      matches += executing->sync[i] == waiting;
   }
   if (executing->count)
      frame_event(32, 1, wait_call, queue, executing_serial, matches);
}

void
frame_sync_wait(uint64_t call, uint64_t queue, const void *sync)
{
   pthread_mutex_lock(&relation_lock);
   wait_call = call;
   waiting = sync;
   compare_live(queue);
   pthread_mutex_unlock(&relation_lock);
}

void
frame_sync_execute(struct first_job job, const struct frame_targets *targets)
{
   pthread_mutex_lock(&relation_lock);
   executing_serial = job.serial;
   executing = targets;
   compare_live(job.queue);
   pthread_mutex_unlock(&relation_lock);
}
