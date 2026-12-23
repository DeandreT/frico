# Frico

Frico is an independent, MIT-licensed experimental port of Valve's ARM64 Steam Frame OS to the standard consumer **PICO 4** (`A8110` / `phoenix`). Newly written Frico Linux kernel modules must be written in Rust.

> **Safety Notice:** Frico has no headset installer, has not been tested on a physical PICO 4, and provides no verified way back to stock PICO OS once replaced. Read the [PICO 4 backup and restore guide](docs/pico4-backup.md) before changing anything on a headset.

On a Linux host today, Frico boots a community PICO 4 kernel in QEMU on a read-only virtual `ext4` disk with FOSS Steam Frame `systemd`, a curated PICO 4 overlay, and OpenXR client checks. It also builds a clean SteamOS XR `ext4` filesystem, reproduces the community kernel DTB offline, and runs a headless simulated Monado session with poses via the null compositor and Lavapipe (Lavapipe is for emulation only).

Physical headset boot, Adreno 650 rendering and panel scanout, a rendered VR frame loop, live camera/IMU tracking, and a VR-capable installation remain unverified.

## Quickstart

### 1. Core Offline Tests (No Network, No Headset)

Runs the core isolated Python suites (`root`, `board`, `native`, `steamframe`, `system`, `target`, `vm`):

```bash
make test
```

Separate offline component suites under `system/` and `xr/driver/`, plus `make test-xr` and `make test-graphics`, live in the component guides below.

### 2. Optional Online Staging (Opt-In)

Default commands stay offline, and pinned files may be supplied manually. Fetch the pinned public FOSS inputs for the joint QEMU boot into a **new** private directory outside this repo (add `--dry-run` for zero network I/O):

```bash
make fetch-inputs INPUTS=/tmp/frico-steamframe-inputs EXTRA_ARGS="--steamframe"
```

Pick **one** profile per fresh directory (existing paths are never overwritten). Other single-run profiles for separate fresh directories:

- Turnip ICD: `EXTRA_ARGS="--steamframe --include turnip"`
- Monado diagnostic + Turnip (Lavapipe is for emulation only): `EXTRA_ARGS="--steamframe --include xr-service --include turnip"`
- Native bundle inputs only: `make fetch-inputs INPUTS=/tmp/frico-native-inputs EXTRA_ARGS="--native"`

### 3. Offline Virtual Boot & Local Checks

Using `/tmp/frico-steamframe-inputs` staged above (`qemu-system-aarch64`, `zig`, `e2fsprogs`):

```bash
make vm-verify INPUTS=/tmp/frico-steamframe-inputs EXTRA_ARGS="--steamframe"
make vm-boot INPUTS=/tmp/frico-steamframe-inputs EXTRA_ARGS="--steamframe"
```

- **Non-flashable native bundle** (`/tmp/frico-native-inputs`): `make native-build INPUTS=/tmp/frico-native-inputs OUTPUT=/tmp/frico-native-bundle` and `make native-verify OUTPUT=/tmp/frico-native-bundle`.
- **Owner-authorized USB probe:** read-only, never run by tests; see [docs/first-device-procedure.md](docs/first-device-procedure.md).
- **Prerequisites:** Python 3.11+ (`zstd` or Python 3.14+ for `.zst` archives), optional `make`, and toolchains listed in each guide (`make help`).

## Guides & Components

- [docs/pico4-backup.md](docs/pico4-backup.md) — Official PICO 4 backup, restore, and stock OS limits
- [docs/first-device-procedure.md](docs/first-device-procedure.md) — Owner-authorized read-only USB probe and safety stops
- [docs/investigation.md](docs/investigation.md) — Primary sources, community findings, and hardware blockers
- [docs/kernel-rust-policy.md](docs/kernel-rust-policy.md) — Rust requirement for newly written kernel modules
- [CONTRIBUTING.md](CONTRIBUTING.md) — Issue/PR workflow, checks, licensing, and privacy rules
- [vm/README.md](vm/README.md) — Isolated ARM64 QEMU boot harness (`ext4 --steamframe` and initramfs)
- [native/README.md](native/README.md) — Non-flashable native board bundle builder and verifier
- [board/README.md](board/README.md) — Sandboxed ARM64 kernel/DTB build, Kconfig, and Rust audits
- [steamframe/README.md](steamframe/README.md) — Steam Frame channel, package DB, ELF, and `systemd` audits
- [system/README.md](system/README.md) — Rootless `ext4` assembly; [base](system/base/README.md), [audio](system/audio/README.md), [network](system/network/README.md), [power](system/power/README.md)
- [target/README.md](target/README.md) — Curated FOSS PICO 4 overlay staging
- [xr/README.md](xr/README.md) — OpenXR probe, OpenVR bridge, headless Monado diagnostic, [xr/driver](xr/driver/README.md)
- [graphics/README.md](graphics/README.md) — Stereo Vulkan/DRM and ARM64 Turnip/Lavapipe loader checks

## Licensing & Notices

Original Frico code and docs are **MIT-licensed** ([LICENSE](LICENSE)); newly written kernel modules follow Linux-compatible Rust licensing ([docs/kernel-rust-policy.md](docs/kernel-rust-policy.md)), while existing upstream C drivers do not require Rust. Upstream config fixtures and verbatim license texts are listed in [xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md](xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md). Frico is unaffiliated with Valve, ByteDance/PICO, or Qualcomm and does not redistribute proprietary Steam Client, SteamVR, recovery images, PICO OS, or vendor firmware (see [docs/investigation.md](docs/investigation.md)).
