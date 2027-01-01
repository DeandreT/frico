// SPDX-License-Identifier: MIT
// Generated slot storage and a delayed raster publication after worker return.
#include <assert.h>
#include <pthread.h>
#include "frame_scene.h"

static uint64_t first_acquire = 6;
_Thread_local struct first_job first_worker = {7, 83};
static struct {
   struct { int64_t result; } records[12];
} storage, *frame_log = &storage;
static unsigned kinds[12], calls[12], n;

static uint64_t
frame_event(unsigned kind, unsigned chain, unsigned call, uint64_t queue,
            uint64_t serial, int64_t result)
{
   assert(chain == 1 && queue == 7 && serial == 83 && n < 12);
   kinds[n] = kind;
   calls[n] = call;
   storage.records[n].result = result;
   return ++n;
}

#include "frame_scene_impl.h"

static void *
late(void *arg)
{
   assert(!scene_issue());
   scene_complete(4);
   return arg;
}

int
main(void)
{
   assert(!scene_issue());
   scene_begin();
   for (unsigned i = 1; i <= 4; ++i) {
      scene_commands++;
      scene_phase_set(SCENE_FLUSH);
      assert(scene_issue() == i);
      assert(kinds[n - 1] == 52 && calls[n - 1] == i);
      scene_phase_set(SCENE_FINISH);
      if (i < 4)
         scene_complete(i);
   }
   assert(!scene_issue() && !scene_issue());
   assert(kinds[n - 1] == 55);
   scene_return();
   first_worker.serial++;
   scene_begin();
   assert(!scene_cursor);
   pthread_t thread;
   assert(!pthread_create(&thread, NULL, late, NULL));
   assert(!pthread_join(thread, NULL));
   assert(n == 11 && kinds[0] == 51 && kinds[9] == 54 && kinds[10] == 53);
   assert(calls[10] == 4 && storage.records[0].result == 4 * 16 + SCENE_RETURN);
   assert(storage.records[10].result == storage.records[0].result);
}
