/* SPDX-License-Identifier: MIT */
#pragma once
#include "frame_scene.h"

enum frame_draw_phase {
   FD_PROGRESS = 1, FD_DRAW, FD_INDEXED, FD_STATE_READY, FD_SUBMIT,
   FD_DERIVED, FD_DERIVED_DONE, FD_GEOMETRY, FD_GEOMETRY_DONE,
   FD_SUBMIT_DONE, FD_RETURN, FD_FRAGMENT, FD_SETUP, FD_VERTEX,
   FD_VARIANT, FD_LLVM, FD_LLVM_DONE, FD_VARIANT_DONE, FD_BUFFER_DONE
};

void frame_draw_begin(void);
void frame_draw_mark(enum frame_draw_phase phase);

/* Only synchronous work inside a selected direct or indexed draw. */
extern _Thread_local int frame_in_draw;
static inline void
frame_draw_nested(enum frame_draw_phase phase)
{
   if (frame_in_draw)
      frame_draw_mark(phase);
}
