/* SPDX-License-Identifier: MIT */
#pragma once
#include "frame_first.h"

enum scene_phase {
   SCENE_SETUP = 1, SCENE_COMMAND, SCENE_DRAW, SCENE_BARRIER,
   SCENE_FLUSH, SCENE_FINISH, SCENE_RELEASE, SCENE_RESUME,
   SCENE_UNBIND, SCENE_TAIL_FLUSH, SCENE_TAIL_FINISH, SCENE_TAIL_RELEASE,
   SCENE_CLEANUP, SCENE_RETURN, SCENE_EVENTS
};

/* One writer. Only the aligned result word changes after slot reservation.
 * Its timestamp is the start of observation, never the last update time. */
extern _Thread_local int64_t *scene_cursor;
extern _Thread_local uint64_t scene_commands;
extern _Thread_local int scene_tail;

static inline void
scene_phase_set(enum scene_phase phase)
{
   if (scene_cursor)
      __atomic_store_n(scene_cursor, (int64_t)(scene_commands * 16 + phase),
                       __ATOMIC_RELAXED);
}

void scene_begin(void);
void scene_return(void);
unsigned scene_issue(void);
void scene_complete(unsigned ticket);
