/* SPDX-License-Identifier: MIT */
#pragma once
#ifndef __cplusplus
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* Synchronous disk_cache_get only. Other backends leave origin unknown. */
extern _Thread_local unsigned *frame_read_origin;

static inline unsigned
frame_origin(int fd, const char *filename, const char *live, const char *seed)
{
   struct stat object, link;
   char path[256];
   size_t n = strlen(live);
   if (strncmp(filename, live, n) || fstat(fd, &object) || !S_ISREG(object.st_mode))
      return 0;
   int len = snprintf(path, sizeof(path), "%s%s", seed, filename + n);
   if (len < 0 || (size_t)len >= sizeof(path))
      return 0;
   /* Seed links remain private and fixed until the guest exits. Evicting
    * the live name can drop st_nlink to one while fd still reads the seed. */
   if (lstat(path, &link))
      return errno == ENOENT ? 1 : 0;
   if (!S_ISREG(link.st_mode))
      return 0;
   return object.st_dev == link.st_dev && object.st_ino == link.st_ino ? 2 : 1;
}

#endif

static inline unsigned
frame_outcome(unsigned previous, unsigned next)
{
   return previous ? 5 : next;
}
