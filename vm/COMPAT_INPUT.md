# Phoenix `PR_SET_COMPAT_INPUT` and `evdev` ABI diagnostic

This diagnostic measures how the pinned unmodified `overpressure/linux`
`phoenix/7.2-15` kernel handles `PR_GET_COMPAT_INPUT` / `PR_SET_COMPAT_INPUT`
against a task-owned virtual `/dev/uinput` gamepad inside an isolated,
network-free, diskless ARM64 QEMU `virt` guest.

## Scope and boundaries

- Uses only the unmodified pinned `phoenix-7.2-15` kernel archive from
  `vm/manifests/holo_core_aarch64_preview.json` (verified before and after
  decompression).
- Boots a single static ARM64 Rust PID 1 binary (`vm/compat-input-init`) with
  `-nic none`, `-display none`, `-nodefaults`, and `-no-reboot`. It touches no
  host input devices, physical hardware, or persistent storage.
- Measures kernel `prctl` state separately from actual `evdev` ABI behavior
  across three phases (`disabled_initial`, `enabled`, `disabled_restored`):
  - real `PR_SET_COMPAT_INPUT` / `PR_GET_COMPAT_INPUT` return values and errnos;
  - known injected `(EV_KEY/BTN_SOUTH, EV_ABS/ABS_X, EV_SYN/SYN_REPORT)` values
    under a 16-byte short `read()` control and a 512-byte multi-event `read()`,
    decoded at both 24-byte (`aarch64`) and 16-byte (`i386`, time32 and time64)
    strides;
  - `EVIOCSFF` rumble upload with both 44-byte (`i386`) and 48-byte (`aarch64`)
    `struct ff_effect` payloads, backed by an in-guest `uinput` FF worker thread
    held at `compat_input=0` (or `EINVAL` when unsupported) across all phases,
    verifying uploaded rumble fields and IDs, playback start/stop events, and
    `EVIOCRMFF` erase; wrong-size `EVIOCSFF` recognizes both `EFAULT`
    (pre-`009e03ec8842`) and `EINVAL` (mainline error propagation);
  - 16-byte vs 24-byte `EV_FF` `write()` controls;
  - 4-byte vs 8-byte `EVIOCSMASK` alignment on an independent `evdev` descriptor.
- Distinguishes four verdicts:
  - `accepted_noop`: `PR_SET_COMPAT_INPUT` returns success and
    `PR_GET_COMPAT_INPUT` reports `1` while the producer remains at `0`, and
    `evdev` still enforces 24-byte events, 48-byte `ff_effect`, and 8-byte
    `EVIOCSMASK` (rejecting 4-byte masks with `EINVAL`).
  - `effective`: `PR_SET_COMPAT_INPUT` switches the enabled phase to 16-byte
    `evdev` reads/writes, 44-byte `EVIOCSFF`, and 4-byte `EVIOCSMASK` (with
    verified `uinput` FF upload fields/IDs, playback, and erase, and producer
    held at `0`), then restores 24-byte ABI when disabled.
  - `unsupported`: `PR_GET_COMPAT_INPUT` and `PR_SET_COMPAT_INPUT` consistently
    return `EINVAL` across main and producer threads in all phases while native
    24-byte ABI holds across all phases.
  - `unexpected`: any inconsistent state, producer drift, missing FF evidence,
    or partial transition (such as 16-byte events without 4-byte `EVIOCSMASK`).
- Claims are limited to the tested kernel `prctl` / `evdev` / `uinput` ABI. The
  diagnostic makes no claims about specific game titles, closed-source Steam or
  FEX builds, or physical headset controllers.

## Running offline

Requires cached nightly Rust (`aarch64-unknown-linux-musl`), `qemu-system-aarch64`,
the pinned `phoenix-7.2-15-Image.gz` archive, and a caller-owned private scratch
directory outside the checkout:

```sh
PYTHONPATH=vm python3 -m frico_vm.compat_input \
  --kernel-gzip /abs/path/to/phoenix-7.2-15-Image.gz \
  --scratch /abs/path/to/private-scratch
```

Add `--json` for structured machine-readable output.
