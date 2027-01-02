/* SPDX-License-Identifier: MIT */
/* Minimal host stubs to compile patched input-compat and evdev helpers under CONFIG_64BIT, !CONFIG_COMPAT. */
#ifndef FRICO_COMPAT_INPUT_HOST_STUBS_H
#define FRICO_COMPAT_INPUT_HOST_STUBS_H

#define __KERNEL__ 1
#define CONFIG_64BIT 1
#undef CONFIG_COMPAT
#define __user

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef uint8_t __u8;
typedef int16_t __s16;
typedef uint16_t __u16;
typedef int32_t __s32;
typedef uint32_t __u32;
typedef int64_t __s64;
typedef uint64_t __u64;
typedef unsigned long __kernel_ulong_t;

typedef int32_t compat_long_t;
typedef uint32_t compat_ulong_t;
typedef uint32_t compat_uptr_t;

#define EXPORT_SYMBOL_GPL(sym)
#define BITS_PER_LONG (sizeof(unsigned long) * 8)
#define BITS_TO_LONGS(nr) ((((nr) - 1) / BITS_PER_LONG) + 1)
#define COMPAT_USE_64BIT_TIME 0
#define max(a, b) ((a) > (b) ? (a) : (b))

struct task_struct {
	bool compat_input;
};

static struct task_struct g_task = { .compat_input = false };
static struct task_struct *current = &g_task;

static bool g_fail_user_copy = false;

static inline bool in_compat_syscall(void)
{
	return false;
}

static inline void __user *compat_ptr(compat_uptr_t uptr)
{
	return (void __user *)(unsigned long)uptr;
}

static inline unsigned long copy_from_user(void *to, const void __user *from, unsigned long n)
{
	if (g_fail_user_copy || !from)
		return n;
	memcpy(to, from, n);
	return 0;
}

static inline unsigned long copy_to_user(void __user *to, const void *from, unsigned long n)
{
	if (g_fail_user_copy || !to)
		return n;
	memcpy(to, from, n);
	return 0;
}

#include "uapi/linux/input.h"

#endif /* FRICO_COMPAT_INPUT_HOST_STUBS_H */
