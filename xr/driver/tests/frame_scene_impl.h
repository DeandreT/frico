/* SPDX-License-Identifier: MIT
 * Included once after frame_sync_impl.h. Never recycle the selected job or
 * its cursor: a raster worker may still report after the submitter resumes.
 */
#include "frame_scene.h"

_Thread_local int64_t *scene_cursor;
_Thread_local uint64_t scene_commands;
_Thread_local int scene_tail;
static struct first_job scene_job;
static int64_t *scene_sample;
static uint64_t scene_anchor;
static unsigned scene_count;

void
scene_begin(void)
{
   if (scene_anchor)
      return;
   scene_anchor = __atomic_load_n(&first_acquire, __ATOMIC_ACQUIRE);
   if (!scene_anchor)
      return;
   scene_job = first_worker;
   uint64_t slot = frame_event(51, 1, scene_anchor, scene_job.queue,
                               scene_job.serial, SCENE_SETUP);
   if (slot)
      scene_cursor = scene_sample = &frame_log->records[slot - 1].result;
}

void
scene_return(void)
{
   if (!scene_cursor)
      return;
   scene_phase_set(SCENE_RETURN);
   frame_event(54, 1, scene_anchor, scene_job.queue, scene_job.serial,
               scene_commands);
   scene_cursor = NULL;
}

unsigned
scene_issue(void)
{
   if (!scene_cursor || scene_count > 4)
      return 0;
   unsigned ticket = ++scene_count;
   frame_event(ticket <= 4 ? 52 : 55, 1, ticket, scene_job.queue,
               scene_job.serial, __atomic_load_n(scene_cursor, __ATOMIC_RELAXED));
   return ticket <= 4 ? ticket : 0;
}

void
scene_complete(unsigned ticket)
{
   /* Published through the scene queue. No scene or fence access here. */
   if (ticket)
      frame_event(53, 1, ticket, scene_job.queue, scene_job.serial,
                  __atomic_load_n(scene_sample, __ATOMIC_RELAXED));
}
