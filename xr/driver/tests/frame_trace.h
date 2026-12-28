// SPDX-License-Identifier: MIT
// Disposable ARM64 guest only. Shared tmpfs slots survive an aborted writer.
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct frame_record {
   uint64_t kind, ns, pid, chain, call, x, y;
   int64_t result;
};

struct frame_log {
   uint64_t attempts;
   struct frame_record records[128];
};

static struct frame_log *frame_log;
static pthread_once_t frame_once = PTHREAD_ONCE_INIT;

static void
frame_init(void)
{
   struct stat st;
   int fd = open("/run/user/1000/frame-wsi", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
   if (fd >= 0) {
      if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() &&
          st.st_size == sizeof(struct frame_log)) {
         void *p = mmap(NULL, sizeof(struct frame_log), PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
         if (p != MAP_FAILED)
            frame_log = p;
      }
      close(fd);
   }
   if (!frame_log)
      fprintf(stderr, "DIRECT-WSI trace unavailable\n");
}

// One-based reservation numbers double as anonymous chain and call IDs.
// Commit kind last: a writer dying mid-event leaves a detectable gap.
static uint64_t
frame_event(uint64_t kind, uint64_t chain, uint64_t call,
            uint64_t x, uint64_t y, int64_t result)
{
   if (!chain && kind != 1)
      return 0;
   pthread_once(&frame_once, frame_init);
   if (!frame_log)
      return 0;
   uint64_t i = __atomic_fetch_add(&frame_log->attempts, 1, __ATOMIC_RELAXED);
   if (i >= ARRAY_SIZE(frame_log->records))
      return 0;
   struct timespec ts;
   if (clock_gettime(CLOCK_MONOTONIC, &ts))
      return 0;
   struct frame_record *r = &frame_log->records[i];
   r->ns = (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
   r->pid = getpid();
   r->chain = chain ? chain : i + 1;
   r->call = call ? call : i + 1;
   r->x = x;
   r->y = y;
   r->result = result;
   __atomic_store_n(&r->kind, kind, __ATOMIC_RELEASE);
   return i + 1;
}
