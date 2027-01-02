# Isolated `compat_input` Layout and Patched-Logic Control Check

Offline host verification for the segregated `GPL-2.0-only` patch series in
[`../compat-input-gpl/`](../compat-input-gpl/).

Run from the repository root with either the pinned `phoenix-source.tar.gz`
archive or an extracted `overpressure/linux` `dc26a086` tree:

```sh
sh bringup/kernel/compat-input-check/test.sh /path/to/phoenix-source.tar.gz
```

## What this verifies

1. **Exact upstream source pin and zero-fuzz patch application:** checks the
   SHA-256 of each extracted `dc26a086` source file and applies the three
   patches in `../compat-input-gpl/` with `--fuzz=0`.
2. **Cross-target ABI layout (`clang` `/usr/lib/llvm21`):**
   - `i386-linux-gnu` without `_TIME_BITS=64`: 16-byte `struct input_event`,
     44-byte `struct ff_effect`, 16-byte `struct input_mask`.
   - `i386-linux-gnu` with `__USE_TIME_BITS64` (`_TIME_BITS=64`): still
     16-byte `struct input_event` via two 32-bit `__kernel_ulong_t` words.
   - `aarch64-linux-gnu` native: 24-byte `struct input_event`, 48-byte
     `struct ff_effect`, 16-byte `struct input_mask`.
   - `aarch64-linux-gnu` patched kernel `drivers/input/input-compat.h` with
     `CONFIG_64BIT=1` and `CONFIG_COMPAT` unset: 16-byte `input_event_compat`
     and 44-byte `ff_effect_compat` matching i386 field-for-field and sharing
     the native `ff_effect` prefix offsets `[0..40)`.
3. **Compiled patched-source behavior (`CONFIG_64BIT=1`, `CONFIG_COMPAT` unset):**
   - Ordinary mode (`compat_input=0`): 24-byte events, 48-byte `ff_effect`,
     `-EINVAL` propagation for 44-byte `EVIOCSFF` (not `-EFAULT`), 8-byte
     evdev bitmask alignment/sizing.
   - Compat mode (`compat_input=1`): 16-byte events with unsigned 32-bit
     `sec` zero-extension (post-2038 safe), 44-byte `ff_effect_compat`,
     zeroing of native tail bytes `[44..48)` (`f84819ef8d66`), `FF_CUSTOM`
     32-bit pointer conversion, `-EINVAL` propagation for 48-byte `EVIOCSFF`
     (`009e03ec8842`), 4-byte evdev bitmask alignment/sizing, and `evdev_ioctl`
     passing `current->compat_input`.
   - `input_bits_to_string()` unchanged regardless of `current->compat_input`.
   - `fs/exec.c` `begin_new_exec()` resets `me->compat_input = false` after
     `bprm->point_of_no_return = true`, while `kernel/fork.c` preserves
     `fork()`/`clone()` inheritance.

## Licensing and boundary

This harness and script are MIT-licensed ([`../../../LICENSE`](../../../LICENSE)).
Temporary extracted Linux files and patched translation units compiled during a
run retain `GPL-2.0-only` and are removed on exit.

Host compilation and stubbed execution prove struct layout and patched C logic
only. Real syscall dispatch, `prctl`, `uinput` FF round-trip, and `fork`/`exec`
behavior on ARM64 require booting the compiled candidate kernel in an isolated
ARM64 QEMU `virt` guest.
