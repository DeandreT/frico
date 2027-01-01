// SPDX-License-Identifier: MIT
// Generated identities only. Exercise both arrival orders on separate threads.
#include <assert.h>
#include <pthread.h>
#include "frame_sync.h"

static uint64_t first_acquire, first_queues[2] = {7, 0};
static unsigned records;
static int expected;

static void
frame_event(unsigned stage, uint64_t chain, uint64_t call,
            uint64_t queue, uint64_t serial, int result)
{
   assert(stage == 32 && chain == 1 && call == 16);
   assert(queue == 7 && serial == 83 && result == expected);
   records++;
}

#include "frame_sync_impl.h"

static int a, b, c;
static struct first_job job = {7, 83};
static pthread_barrier_t step;

static void *
worker(void *arg)
{
   struct frame_targets targets = {{&a, &b}, 2};
   pthread_barrier_wait(&step);
   frame_sync_execute(job, &targets);
   pthread_barrier_wait(&step);
   pthread_barrier_wait(&step);
   frame_sync_execute(job, NULL);
   return arg;
}

int
main(void)
{
   assert(!frame_sync_selected(7));
   first_acquire = 8;
   assert(frame_sync_selected(7) && !frame_sync_selected(8));
   first_queues[1] = 8;
   assert(!frame_sync_selected(7));
   first_queues[1] = 0;

   struct frame_targets targets = {{&a}, 1};
   frame_sync_execute(job, &targets);
   frame_sync_execute(job, NULL);
   frame_sync_wait(16, 7, &a);
   frame_sync_wait(16, 7, NULL);
   frame_sync_execute(job, &targets);
   frame_sync_execute(job, NULL);
   assert(!records && !compared);

   for (int i = 0; i < 3; i++) {
      targets.count = i ? 2 : 0;
      targets.sync[1] = i == 2 ? &a : NULL;
      frame_sync_wait(16, 7, &a);
      frame_sync_execute(job, &targets);
      frame_sync_execute(job, NULL);
      frame_sync_wait(16, 7, NULL);
      assert(!records && compared);
      compared = 0;
   }
   assert(!pthread_barrier_init(&step, NULL, 2));
   for (int early = 0; early <= 1; early++) {
      for (expected = 0; expected <= 1; expected++) {
         pthread_t thread;
         const void *sync = expected ? &b : &c;
         assert(!pthread_create(&thread, NULL, worker, NULL));
         if (early)
            frame_sync_wait(16, 7, sync);
         pthread_barrier_wait(&step);
         pthread_barrier_wait(&step);
         if (!early)
            frame_sync_wait(16, 7, sync);
         frame_sync_wait(16, 7, NULL);
         frame_sync_wait(16, 7, sync);
         frame_sync_wait(16, 7, NULL);
         pthread_barrier_wait(&step);
         assert(!pthread_join(thread, NULL));
         assert(records == 1 && !executing && !waiting);
         records = compared = 0;
      }
   }
   pthread_barrier_destroy(&step);
   return 0;
}
