// SPDX-License-Identifier: MIT
// Exercise the actual diagnostic budgets with a generated event sink only.
#include <assert.h>
#include <stdint.h>
#include "frame_first.h"

struct vk_queue {
   uint64_t first_id, first_state;
};
struct vk_device {
   struct vk_queue queues[2];
};
#define vk_foreach_queue(q, dev) \
   for (struct vk_queue *q = (dev)->queues; q != (dev)->queues + 2; ++q)

static unsigned records, path_cut, work_cut;

static void
frame_event(unsigned stage, uint64_t chain, uint64_t call,
            uint64_t x, uint64_t y, int result)
{
   assert(chain == 1 && call);
   if (stage == FIRST_SNAPSHOT && x == 7)
      assert(y == 22 && result == FIRST_EXECUTE);
   if (stage == FIRST_PATH_CUT) {
      assert(x == FIRST_ATOMIC);
      path_cut++;
   }
   if (stage == FIRST_WORK_CUT) {
      assert(x == FIRST_BIN);
      work_cut++;
   }
   records++;
}

#include "frame_first_impl.h"

int
main(void)
{
   struct vk_device dev = { .queues = {{7, 0}, {8, 0}} };
   first_worker = (struct first_job){7, 22};
   FIRST_PHASE(&dev.queues[0], FIRST_EXECUTE, 1);
   first_path(FIRST_ATOMIC, 0, 0, 0, 0); // test/cleanup, no present token
   assert(records == 0);
   first_arm(&dev, 6);
   first_work(FIRST_BIN, (struct first_job){9, 22}, 1);
   assert(records == 2);
   for (unsigned i = 0; i < 100; ++i)
      first_work(FIRST_BIN, first_worker, 1);
   assert(records == 20 && work_cut == 1 && path_cut == 0);
   first_stop();
   assert(!first_acquire);
   for (unsigned i = 0; i < 100; ++i)
      first_path(FIRST_ATOMIC, 12, 3, 1, 0);
   assert(records == 40 && path_cut == 1 && work_cut == 1);
   return 0;
}
