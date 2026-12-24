# Direct Basalt VIT software diagnostic

This opt-in test drives the released ARM64 `pico4-basalt-2.0.1-3` library through VIT 2.0.1 in isolated `qemu-aarch64`. It checks that the estimator can recover translation and rotation on an invented camera rig using its published PICO 4 settings. It does not exercise Monado, any PICO 4 driver, headset tracking, or hardware. No headset, media, firmware, per-unit calibration, display stack, or proprietary software is needed.

## Local inputs

Use the `base/` directory from the [offline `pico4-runtime` build](../../system/base/README.md#cli--python-api) and a [target stage](../../target/README.md) that includes `pico4-basalt` (the `--packages pico4-basalt` subset is sufficient). Use the project-pinned FOSS package versions. The diagnostic verifies the size and SHA-256 of each of the 23 ARM64 base libraries and two target files in [its pin manifest](manifests/pico4_basalt_vit.json), then stages only those files and their pinned SONAME links.

Stage the exact [VIT `vit_interface.h`](https://github.com/Nyabsi/monado-starvr/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/external/vit_includes/vit/vit_interface.h) from the Monado `v25.1.0` commit used by the PICO 4 package, licensed **BSL-1.0**. The file must be **15,679 bytes**, SHA-256 `5b15713785fcba7892032ca97910d34fa1be2d2bf8993e76828d493e023b2d86` (Git blob `c53e5a1547397cc0c6e103016a6843f8cbdfaf59`). The diagnostic never fetches it.

On x86-64 Linux, use pre-provisioned `/usr/bin` host tools: Cargo and Rustup with nightly `rust-src` (including its vendored standard-library sources), Zig, GNU `readelf`, `ldd` and `timeout`, `taskset`, `bwrap`, and `qemu-aarch64`. The workspace's Rust dependencies must already be cached for an offline host build. The input roots cannot select the tools. Create an existing caller-owned `0700` work directory disjoint from the repository and inputs; allow up to 4 GiB for the temporary guest build and fixtures.

```bash
cargo +nightly run --manifest-path rust/Cargo.toml --offline --locked --release \
  --bin vit-diagnostic -- \
  --base-root /path/to/clean-base/base \
  --target-stage /path/to/pico4-stage \
  --vit-header /path/to/vit_interface.h \
  --work-dir /path/to/private-work
```

The existing `PYTHONPATH=xr/driver python3 -B -m frico_xr_driver.basalt_vit` invocation forwards the same arguments to Cargo. Append `--verify-only` to verify the inputs and ELF closure without building or launching the ARM64 probe.

Rust generates the stereo/IMU fixture, calls VIT in the ARM64 guest, and scores the transcript on the host. Zig checks the Rust ABI layouts and function signatures against the pinned header and links the probe against the AArch64 glibc 2.34 ABI. The generated C file contains compile-time assertions only. The QEMU namespace has no network, host device binds, or host filesystem roots. Only specific host emulator dependencies, verified guest bytes, the probe, and one synthetic sensor stream are mounted read-only. The sole writable evidence bind is a private bounded report file, separate from tracker logs. The diagnostic removes its temporary work directory; Cargo's host build output stays in the configured Cargo target directory.

## What the test checks

- A short run checks creation, both camera calibrations, IMU calibration, start, L8 samples, pose release, stop and destruction. The published VIO JSON is loaded unchanged via `PICO4_BASALT_VIO_CONFIG` with `vit_config_t.file = NULL`. Capability-query results for L8 are reported separately; the pinned build can return `-2`/`false` even when Monado’s documented direct L8 input path works.
- The generator renders deterministic 640×480 L8 stereo at 25 Hz using synthetic pinhole intrinsics (`fx = fy = 375 px`), a 130 mm baseline and three textured depths. The rig yaws in both runs and translates at constant velocity in one. Both receive the same 721 IMU samples at 200 Hz, including gravity and body gyro rates, on the same integer nanosecond clock. Reference poses are never mounted in the guest.
- Each run must return and release 90 fresh poses with at most 1 ms absolute timestamp error. The 61 scored poses at 1.04–3.44 s must also match their expected timing relative to the actual 0.80 s anchor pose within 1 ms. Pose errors are measured relative to that anchor, without trajectory fitting. Limits: 25 mm RMS / 50 mm peak position error and 1.5° RMS / 3° peak rotation error. The moving and stationary-translation endpoints must differ by at least 220 mm with identical IMU. Missing frames, invalid or duplicate poses, and absent shutdown evidence fail the diagnostic.

The result is a synthetic estimator check, not a calibration, timing-performance, or physical tracking claim.
