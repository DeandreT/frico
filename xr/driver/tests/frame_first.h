/* SPDX-License-Identifier: MIT
 * Private Lavapipe build only. No Vulkan handles or addresses in records.
 */
#pragma once
#include <stdint.h>

enum first_stage {
   FIRST_BACKEND = 10, FIRST_SNAPSHOT, FIRST_PRESENT,
   FIRST_SUBMIT, FIRST_SUBMITTED, FIRST_PENDING, FIRST_PENDING_DONE,
   FIRST_PUSH, FIRST_FENCE, FIRST_FENCE_DONE, FIRST_DISPLAY,
   FIRST_COPY, FIRST_COPIED, FIRST_LOCKED, FIRST_QUEUED,
   FIRST_ATOMIC, FIRST_COMMIT, FIRST_FLIP, FIRST_IDLE, FIRST_RETURN,
   FIRST_RELEASE, FIRST_PATH_CUT,
   FIRST_ENQUEUE = 40, FIRST_WAIT, FIRST_DISPATCH, FIRST_COMPLETE_WAIT,
   FIRST_EXECUTE, FIRST_FLUSH, FIRST_SIGNAL, FIRST_DONE,
   FIRST_BIN, FIRST_SCENE_DONE, FIRST_WORK_CUT,
};

struct first_job {
   uint64_t queue, serial;
};

extern _Thread_local struct first_job first_worker;
extern _Thread_local uint64_t first_submit;
extern _Thread_local uint64_t first_display;
void first_path(unsigned stage, uint64_t call, uint64_t x, uint64_t y, int result);
void first_work(unsigned stage, struct first_job job, int detail);
void first_stop(void);

#define FIRST_PHASE(q, stage, detail) do {                             \
   __atomic_store_n(&(q)->first_state,                                 \
                    (first_worker.serial << 8) | (stage),              \
                    __ATOMIC_RELEASE);                                \
   first_work(stage, first_worker, detail);                            \
} while (0)
