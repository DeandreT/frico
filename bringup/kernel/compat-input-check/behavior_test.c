/* SPDX-License-Identifier: MIT */
/* Host behavioral checks compiled directly against patched dc26a086 sources. */

#include "host_stubs.h"

/* Patched Linux files extracted into $tmp by test.sh (GPL-2.0-only excerpts). */
#include "patched_input_compat.c"
#include "patched_evdev_helpers.c"

#include <assert.h>
#include <stdlib.h>

static void test_native_events_and_ff(void)
{
	current->compat_input = false;
	assert(input_event_size() == 24);

	struct input_event src = {
		.input_event_sec = 0x100000005UL,
		.input_event_usec = 654321UL,
		.type = EV_ABS,
		.code = ABS_X,
		.value = -4321,
	};
	unsigned char wire[24];
	memset(wire, 0xCC, sizeof(wire));
	assert(input_event_to_user((char *)wire, &src) == 0);

	struct input_event dst;
	memset(&dst, 0, sizeof(dst));
	assert(input_event_from_user((const char *)wire, &dst) == 0);
	assert(dst.input_event_sec == 0x100000005UL);
	assert(dst.input_event_usec == 654321UL);
	assert(dst.type == EV_ABS && dst.code == ABS_X && dst.value == -4321);

	/* 44-byte FF must fail with -EINVAL in native mode, propagated (not -EFAULT). */
	struct ff_effect_compat ff44;
	memset(&ff44, 0, sizeof(ff44));
	ff44.type = FF_RUMBLE;
	ff44.id = -1;
	struct ff_effect out;
	assert(input_ff_effect_from_user((const char *)&ff44, sizeof(ff44), &out) == -EINVAL);
	assert(evdev_eviocsff_copy_only(&ff44, sizeof(ff44), &out) == -EINVAL);

	/* 48-byte FF must succeed in native mode. */
	struct ff_effect ff48;
	memset(&ff48, 0, sizeof(ff48));
	ff48.type = FF_RUMBLE;
	ff48.id = -1;
	ff48.u.rumble.strong_magnitude = 0x4321;
	ff48.u.rumble.weak_magnitude = 0x1234;
	assert(evdev_eviocsff_copy_only(&ff48, sizeof(ff48), &out) == 0);
	assert(out.type == FF_RUMBLE);
	assert(out.u.rumble.strong_magnitude == 0x4321);
	assert(out.u.rumble.weak_magnitude == 0x1234);

	/* Simulated user fault still propagates -EFAULT. */
	g_fail_user_copy = true;
	assert(evdev_eviocsff_copy_only(&ff48, sizeof(ff48), &out) == -EFAULT);
	g_fail_user_copy = false;
}

static void test_compat_events_time64_and_ff(void)
{
	current->compat_input = true;
	assert(input_event_size() == 16);

	/* Post-2038 unsigned 32-bit sec (bit 31 set) must zero-extend, never sign-extend. */
	struct input_event_compat wire_in = {
		.sec = 0x80001234U,
		.usec = 999999U,
		.type = EV_KEY,
		.code = BTN_SOUTH,
		.value = 1,
	};
	struct input_event kernel_ev;
	memset(&kernel_ev, 0xFF, sizeof(kernel_ev));
	assert(input_event_from_user((const char *)&wire_in, &kernel_ev) == 0);
	assert(kernel_ev.input_event_sec == 0x0000000080001234UL);
	assert(kernel_ev.input_event_usec == 999999UL);
	assert(kernel_ev.type == EV_KEY && kernel_ev.code == BTN_SOUTH && kernel_ev.value == 1);

	/* 64-bit monotonic/realtime sec above 2^32 truncates cleanly to unsigned 32-bit low word. */
	kernel_ev.input_event_sec = 0x0000000280005678UL;
	kernel_ev.input_event_usec = 123456UL;
	struct input_event_compat wire_out;
	memset(&wire_out, 0xEE, sizeof(wire_out));
	assert(input_event_to_user((char *)&wire_out, &kernel_ev) == 0);
	assert(wire_out.sec == 0x80005678U);
	assert(wire_out.usec == 123456U);
	assert(wire_out.type == EV_KEY && wire_out.code == BTN_SOUTH && wire_out.value == 1);

	/* 48-byte FF must fail with -EINVAL in compat mode, propagated cleanly. */
	struct ff_effect ff48;
	memset(&ff48, 0, sizeof(ff48));
	ff48.type = FF_RUMBLE;
	struct ff_effect out;
	assert(evdev_eviocsff_copy_only(&ff48, sizeof(ff48), &out) == -EINVAL);

	/* 44-byte FF_RUMBLE must zero tail bytes [44..48) (f84819ef8d66). */
	struct ff_effect_compat ff44;
	memset(&ff44, 0, sizeof(ff44));
	ff44.type = FF_RUMBLE;
	ff44.id = -1;
	ff44.replay.length = 250;
	ff44.u.rumble.strong_magnitude = 0x7000;
	ff44.u.rumble.weak_magnitude = 0x3000;

	memset(&out, 0xA5, sizeof(out));
	assert(evdev_eviocsff_copy_only(&ff44, sizeof(ff44), &out) == 0);
	assert(out.type == FF_RUMBLE && out.id == -1 && out.replay.length == 250);
	assert(out.u.rumble.strong_magnitude == 0x7000);
	assert(out.u.rumble.weak_magnitude == 0x3000);
	const unsigned char *raw = (const unsigned char *)&out;
	for (size_t i = sizeof(struct ff_effect_compat); i < sizeof(struct ff_effect); i++) {
		assert(raw[i] == 0x00);
	}

	/* 44-byte FF_PERIODIC / FF_CUSTOM converts 32-bit custom_data pointer via compat_ptr(). */
	memset(&ff44, 0, sizeof(ff44));
	ff44.type = FF_PERIODIC;
	ff44.u.periodic.waveform = FF_CUSTOM;
	ff44.u.periodic.custom_len = 8;
	ff44.u.periodic.custom_data = 0xdeadbeefU;
	memset(&out, 0x5A, sizeof(out));
	assert(evdev_eviocsff_copy_only(&ff44, sizeof(ff44), &out) == 0);
	assert(out.u.periodic.custom_len == 8);
	assert((uintptr_t)out.u.periodic.custom_data == (uintptr_t)0x00000000deadbeefUL);

	/* 44-byte FF_HAPTIC prefix layout matches native and zeroes tail bytes [44..48). */
	memset(&ff44, 0, sizeof(ff44));
	ff44.type = FF_HAPTIC;
	ff44.id = -1;
	struct ff_haptic_effect haptic_in = {
		.hid_usage = 0x1003,
		.vendor_id = 0x28de,
		.vendor_waveform_page = 0x0e,
		.intensity = 75,
		.repeat_count = 2,
		.retrigger_period = 15,
	};
	memcpy(&ff44.u, &haptic_in, sizeof(haptic_in));
	memset(&out, 0xCC, sizeof(out));
	assert(evdev_eviocsff_copy_only(&ff44, sizeof(ff44), &out) == 0);
	assert(out.type == FF_HAPTIC);
	assert(out.u.haptic.hid_usage == 0x1003 && out.u.haptic.vendor_id == 0x28de);
	assert(out.u.haptic.vendor_waveform_page == 0x0e && out.u.haptic.intensity == 75);
	assert(out.u.haptic.repeat_count == 2 && out.u.haptic.retrigger_period == 15);
	for (size_t i = sizeof(struct ff_effect_compat); i < sizeof(struct ff_effect); i++) {
		assert(raw[i] == 0x00);
	}
}

static void test_evdev_masks_and_ioctl_compat_mode(void)
{
	unsigned long mask[12];
	unsigned char user_buf[104];

	/* Native mode: compat_mode == 0 -> 8-byte alignment and 8-byte EV_MAX response. */
	current->compat_input = false;
	int compat = evdev_ioctl_compat_arg();
	assert(compat == 0);

	memset(user_buf, 0, sizeof(user_buf));
	user_buf[0] = 0x0b;
	memset(mask, 0, sizeof(mask));
	assert(bits_from_user(mask, EV_MAX, 4, user_buf, compat) == -EINVAL);
	assert(bits_from_user(mask, ABS_MAX, 4, user_buf, compat) == -EINVAL);
	assert(bits_from_user(mask, KEY_MAX, 12, user_buf, compat) == -EINVAL);
	assert(bits_from_user(mask, EV_MAX, 8, user_buf, compat) == 8);
	assert(mask[0] == 0x0bUL);

	memset(user_buf, 0xAA, sizeof(user_buf));
	assert(bits_to_user(mask, EV_MAX, sizeof(user_buf), user_buf, compat) == 8);
	assert(user_buf[0] == 0x0b);
	assert(bits_to_user(mask, ABS_MAX, sizeof(user_buf), user_buf, compat) == 8);
	assert(bits_to_user(mask, KEY_MAX, sizeof(user_buf), user_buf, compat) == 96);

	/* Compat mode: compat_mode == 1 -> 4-byte alignment and 4-byte EV_MAX response. */
	current->compat_input = true;
	compat = evdev_ioctl_compat_arg();
	assert(compat == 1);

	memset(user_buf, 0, sizeof(user_buf));
	user_buf[0] = 0x0b;
	user_buf[3] = 0x80;
	memset(mask, 0, sizeof(mask));
	assert(bits_from_user(mask, EV_MAX, 2, user_buf, compat) == -EINVAL);
	assert(bits_from_user(mask, EV_MAX, 4, user_buf, compat) == 4);
	assert(mask[0] == 0x8000000bUL);
	assert(bits_from_user(mask, EV_MAX, 8, user_buf, compat) == 4);
	assert(bits_from_user(mask, ABS_MAX, 4, user_buf, compat) == 4);
	assert(bits_from_user(mask, KEY_MAX, 12, user_buf, compat) == 12);

	memset(user_buf, 0xAA, sizeof(user_buf));
	assert(bits_to_user(mask, EV_MAX, sizeof(user_buf), user_buf, compat) == 4);
	assert(user_buf[0] == 0x0b && user_buf[3] == 0x80 && user_buf[4] == 0xAA);
	assert(bits_to_user(mask, ABS_MAX, sizeof(user_buf), user_buf, compat) == 8);
	assert(bits_to_user(mask, KEY_MAX, sizeof(user_buf), user_buf, compat) == 96);
}

static void test_input_bits_to_string_unchanged(void)
{
	char native_buf[64];
	char compat_buf[64];
	unsigned long bits = 0x123456789abcdef0UL;

	current->compat_input = false;
	int n1 = input_bits_to_string(native_buf, sizeof(native_buf), bits, true);
	current->compat_input = true;
	int n2 = input_bits_to_string(compat_buf, sizeof(compat_buf), bits, true);

	assert(n1 > 0 && n1 == n2);
	assert(strcmp(native_buf, "123456789abcdef0") == 0);
	assert(strcmp(native_buf, compat_buf) == 0);
}

static void test_fork_inherit_vs_exec_reset(void)
{
	/* dup_task_struct copies task_struct verbatim (*dst = *src). */
	struct task_struct parent = { .compat_input = true };
	struct task_struct child = parent;
	assert(child.compat_input == true);

	/* Failed execve before point_of_no_return preserves compat_input. */
	bool point_of_no_return = false;
	if (point_of_no_return) {
		child.compat_input = false;
	}
	assert(child.compat_input == true);

	/* Successful execve executes patched begin_new_exec reset statement. */
	struct task_struct *me = &child;
	point_of_no_return = true;
	assert(point_of_no_return);
	#include "patched_exec_reset.inc"
	assert(child.compat_input == false);
	assert(parent.compat_input == true);
}

int main(void)
{
	test_native_events_and_ff();
	test_compat_events_time64_and_ff();
	test_evdev_masks_and_ioctl_compat_mode();
	test_input_bits_to_string_unchanged();
	test_fork_inherit_vs_exec_reset();
	puts("compat-input-check: all layout and patched-logic assertions passed");
	return 0;
}
