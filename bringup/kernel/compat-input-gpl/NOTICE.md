# Isolated Opt-In GPL-2.0-only Phoenix Input Compatibility Patch Series

This directory is segregated from MIT-licensed Frico tooling and documentation
under the project licensing rules (`CONTRIBUTING.md`, `docs/kernel-rust-policy.md`).

All patch files in this directory are licensed under **GPL-2.0-only**, matching
the target Linux kernel source tree (`overpressure/linux` tag `phoenix/7.2-15`,
commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f`).

## Patch Series

1. `0001-input-zero-ff-effect-before-compat-copy.patch`
   - Upstream Linux mainline commit `f84819ef8d66931ee3998fee3c4f03230f4cb6cc`
     ("Input: zero ff_effect before compat copy in input_ff_effect_from_user"),
     author Iván Ezequiel Rodriguez, signed off by Dmitry Torokhov.
   - Zeroes the native `struct ff_effect` before copying the smaller 44-byte
     `struct ff_effect_compat` prefix so kernel stack tail bytes cannot leak
     through `UI_BEGIN_FF_UPLOAD`.

2. `0002-input-evdev-propagate-eviocsff-copy-errors.patch`
   - Upstream Linux mainline commit `009e03ec884263204e128375ba55c382d74e10c1`
     ("Input: evdev - propagate EVIOCSFF copy errors correctly"),
     author Iván Ezequiel Rodriguez, signed off by Dmitry Torokhov.
   - Returns the error code from `input_ff_effect_from_user()` instead of
     rewriting `-EINVAL` size mismatches into `-EFAULT`.

3. `0003-input-enable-compat-input-under-64bit-and-reset-on-exec.patch`
   - Opt-in `GPL-2.0-only` patch against `overpressure/linux` `dc26a086` with
     `CONFIG_COMPAT=n`:
     - Enables `current->compat_input` conversions for 16-byte `input_event`
       (matching i386 under both time32 and `_TIME_BITS=64`), 44-byte
       `ff_effect_compat`, and 32-bit `evdev` bitmask sizing under
       `CONFIG_64BIT` without enabling AArch32 `CONFIG_COMPAT`.
     - Passes `current->compat_input` from `evdev_ioctl()` instead of
       hardcoding `compat_mode = 0`.
     - Resets `me->compat_input = false` on `execve()` in `begin_new_exec()`
       after the point of no return, while preserving `fork()`/`clone()`
       inheritance via `dup_task_struct()`.
     - Leaves shared `input_bits_to_string()` unchanged.

## Boundaries

- These patches are strictly opt-in for isolated offline candidate evaluation.
- Released `phoenix/7.2-15` kernel pins, manifests, and production defaults
  remain unmodified.
- Original Frico builders, tests, and documentation outside this directory
  remain MIT-licensed (`LICENSE`).
