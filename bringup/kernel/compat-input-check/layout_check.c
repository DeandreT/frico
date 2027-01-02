/* SPDX-License-Identifier: MIT */
/* Cross-target UAPI and patched input-compat.h struct layout assertions. */

#include <stddef.h>
#include <stdint.h>

#if defined(CHECK_KERNEL_COMPAT_NO_CONFIG_COMPAT)

#define __KERNEL__ 1
#define CONFIG_64BIT 1
#undef CONFIG_COMPAT
#define __user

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

#ifndef bool
typedef _Bool bool;
#define true 1
#define false 0
#endif

struct task_struct {
	bool compat_input;
};
extern struct task_struct *current;

#define COMPAT_USE_64BIT_TIME 0
static inline bool in_compat_syscall(void) { return false; }

#include "uapi/linux/input.h"
#include "drivers/input/input-compat.h"

_Static_assert(sizeof(long) == 8, "expected 64-bit LP64 target");
_Static_assert(sizeof(struct input_event) == 24, "native 64-bit input_event must be 24 bytes");
_Static_assert(sizeof(struct input_event_compat) == 16, "compat input_event must be 16 bytes");
_Static_assert(offsetof(struct input_event_compat, sec) == 0, "compat sec offset");
_Static_assert(offsetof(struct input_event_compat, usec) == 4, "compat usec offset");
_Static_assert(offsetof(struct input_event_compat, type) == 8, "compat type offset");
_Static_assert(offsetof(struct input_event_compat, code) == 10, "compat code offset");
_Static_assert(offsetof(struct input_event_compat, value) == 12, "compat value offset");

_Static_assert(sizeof(struct ff_effect) == 48, "native 64-bit ff_effect must be 48 bytes");
_Static_assert(sizeof(struct ff_effect_compat) == 44, "compat ff_effect must be 44 bytes");
_Static_assert(offsetof(struct ff_effect_compat, type) == offsetof(struct ff_effect, type), "ff type offset");
_Static_assert(offsetof(struct ff_effect_compat, id) == offsetof(struct ff_effect, id), "ff id offset");
_Static_assert(offsetof(struct ff_effect_compat, id) == 2, "ff id must be at offset 2");
_Static_assert(offsetof(struct ff_effect_compat, direction) == offsetof(struct ff_effect, direction), "ff direction");
_Static_assert(offsetof(struct ff_effect_compat, trigger) == offsetof(struct ff_effect, trigger), "ff trigger");
_Static_assert(offsetof(struct ff_effect_compat, replay) == offsetof(struct ff_effect, replay), "ff replay");
_Static_assert(offsetof(struct ff_effect_compat, u.periodic.custom_len) ==
               offsetof(struct ff_effect, u.periodic.custom_len), "ff custom_len offset");
_Static_assert(offsetof(struct ff_effect_compat, u.periodic.custom_len) == 36, "ff custom_len at 36");
_Static_assert(offsetof(struct ff_effect_compat, u.periodic.custom_data) ==
               offsetof(struct ff_effect, u.periodic.custom_data), "ff custom_data offset");
_Static_assert(offsetof(struct ff_effect_compat, u.periodic.custom_data) == 40, "ff custom_data at 40");
_Static_assert(sizeof(struct input_mask) == 16, "input_mask must be 16 bytes");

#else /* Userspace UAPI checks (i386 time32, i386 time64, aarch64) */

#define __user

#if defined(__LP64__)
#define __BITS_PER_LONG 64
#else
#define __BITS_PER_LONG 32
#endif

typedef uint8_t __u8;
typedef int16_t __s16;
typedef uint16_t __u16;
typedef int32_t __s32;
typedef uint32_t __u32;
typedef int64_t __s64;
typedef uint64_t __u64;
typedef unsigned long __kernel_ulong_t;

struct timeval {
	long tv_sec;
	long tv_usec;
};

#include "uapi/linux/input.h"

#if defined(CHECK_UAPI_I386_TIME32)
_Static_assert(__BITS_PER_LONG == 32, "expected i386 32-bit long");
_Static_assert(sizeof(struct input_event) == 16, "i386 time32 input_event must be 16 bytes");
_Static_assert(offsetof(struct input_event, input_event_sec) == 0, "i386 time32 sec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_sec) == 4, "i386 time32 sec size");
_Static_assert(offsetof(struct input_event, input_event_usec) == 4, "i386 time32 usec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_usec) == 4, "i386 time32 usec size");
_Static_assert(offsetof(struct input_event, type) == 8, "i386 time32 type offset");
_Static_assert(offsetof(struct input_event, code) == 10, "i386 time32 code offset");
_Static_assert(offsetof(struct input_event, value) == 12, "i386 time32 value offset");
_Static_assert(sizeof(struct ff_effect) == 44, "i386 ff_effect must be 44 bytes");
_Static_assert(offsetof(struct ff_effect, id) == 2, "i386 ff id offset");
_Static_assert(offsetof(struct ff_effect, u.periodic.custom_len) == 36, "i386 ff custom_len");
_Static_assert(offsetof(struct ff_effect, u.periodic.custom_data) == 40, "i386 ff custom_data");
_Static_assert(sizeof(struct input_mask) == 16, "i386 input_mask must be 16 bytes");

#elif defined(CHECK_UAPI_I386_TIME64)
_Static_assert(__BITS_PER_LONG == 32, "expected i386 32-bit long");
_Static_assert(sizeof(struct input_event) == 16, "i386 time64 input_event must remain 16 bytes");
_Static_assert(offsetof(struct input_event, input_event_sec) == 0, "i386 time64 sec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_sec) == 4, "i386 time64 __sec is 32-bit");
_Static_assert(offsetof(struct input_event, input_event_usec) == 4, "i386 time64 usec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_usec) == 4, "i386 time64 __usec is 32-bit");
_Static_assert(offsetof(struct input_event, type) == 8, "i386 time64 type offset");
_Static_assert(offsetof(struct input_event, code) == 10, "i386 time64 code offset");
_Static_assert(offsetof(struct input_event, value) == 12, "i386 time64 value offset");
_Static_assert(sizeof(struct ff_effect) == 44, "i386 time64 ff_effect must be 44 bytes");
_Static_assert(sizeof(struct input_mask) == 16, "i386 time64 input_mask must be 16 bytes");

#elif defined(CHECK_UAPI_AARCH64)
_Static_assert(__BITS_PER_LONG == 64, "expected aarch64 64-bit long");
_Static_assert(sizeof(struct input_event) == 24, "aarch64 input_event must be 24 bytes");
_Static_assert(offsetof(struct input_event, input_event_sec) == 0, "aarch64 sec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_sec) == 8, "aarch64 sec size");
_Static_assert(offsetof(struct input_event, input_event_usec) == 8, "aarch64 usec offset");
_Static_assert(sizeof(((struct input_event *)0)->input_event_usec) == 8, "aarch64 usec size");
_Static_assert(offsetof(struct input_event, type) == 16, "aarch64 type offset");
_Static_assert(offsetof(struct input_event, code) == 18, "aarch64 code offset");
_Static_assert(offsetof(struct input_event, value) == 20, "aarch64 value offset");
_Static_assert(sizeof(struct ff_effect) == 48, "aarch64 ff_effect must be 48 bytes");
_Static_assert(offsetof(struct ff_effect, id) == 2, "aarch64 ff id offset");
_Static_assert(offsetof(struct ff_effect, u.periodic.custom_len) == 36, "aarch64 ff custom_len");
_Static_assert(offsetof(struct ff_effect, u.periodic.custom_data) == 40, "aarch64 ff custom_data");
_Static_assert(sizeof(struct input_mask) == 16, "aarch64 input_mask must be 16 bytes");

#else
#error "Select one CHECK_* mode"
#endif

#endif
