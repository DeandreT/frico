# Frico

Frico is an independent, MIT-licensed experimental project building an open-source subset of ARM64 SteamOS packages for the standard consumer **PICO 4** (`A8110` / `phoenix`). It does not include all of Valve's Steam Frame OS and bundles no proprietary SteamVR, Steam Client, or vendor firmware. Newly written Frico Linux kernel modules must be written in Rust.

**Physical PICO 4 result:** On a standard consumer headset with an **engineering bootloader**, the [permanent installation](docs/pico4-stock-restore.md#normal-start-from-installed-boot) replaced only the `boot` prefix and kept the existing guarded Linux `userdata`. The [wearer confirmed a normal start to Steam setup](https://github.com/DeandreT/frico/issues/1493). The required update [failed with error (2)](https://github.com/DeandreT/frico/issues/1504). A successful update, completed setup, stable operation and gameplay remain unverified.

The [stock retail bootloader](https://github.com/DeandreT/frico/issues/7) refused a RAM boot and a diagnostic write. The engineering bootloader also allowed [visible setup from RAM](docs/pico4-stock-restore.md#visible-steam-setup-from-ram) and [temporary launches that reused Linux state](https://github.com/DeandreT/frico/issues/688#issuecomment-8181679642).

**Data loss:** Replacing `userdata` or performing a factory reset erases Android apps, settings, saves and personal files. Writing `recovery` replaces the rescue software.

If stock `boot` is in place and `userdata` is staged for Linux, changed or uncertain, **do not select START, reboot or force a restart. Android may reformat Linux `userdata`.** Keep any Fastboot connection and [assess recovery for the installed boot](bringup/README.md#installation-and-recovery).

If the paired Frico `boot` is already installed, keep it in place until the original Android `userdata` is restored and verified. This recovery remains unproven on hardware. Restoring `boot` alone cannot recover data or guarantee Android startup or decryption.

What works on a Linux host today vs. what remains unverified:

- **Emulated ARM64 boot:** Boots the community PICO 4 Linux kernel in QEMU on a read-only virtual `ext4` disk with open ARM64 Steam Frame `systemd` userspace, a curated PICO 4 overlay, and OpenXR client checks.
- **Offline staging & device tree:** Reproduces the community kernel device tree offline, builds a clean SteamOS XR filesystem and optional Gamescope/Xwayland layer, and assembles non-flashable native board bundles.
- **Simulated XR checks:** Renders stereo projection frames on a simulated headset via Monado and Mesa Lavapipe (emulation only), and checks PICO 4 OpenXR controller bindings in isolated ARM64 Monado simulation (real PICO 4 bindings are accepted but remain inactive in simulation; opt-in Windows Mixed Reality control is simulated only).
- **[Frame and Steam compatibility](bringup/README.md#frame-and-steam):** Guest tests exercise Linux and Windows software outside the Steam client. Steam-managed gameplay remains unverified.
- **Tracking:** Tracking felt laggy during the earlier RAM setup but [not during a later internal-storage trial](https://github.com/DeandreT/frico/issues/688#issuecomment-8181679642). In a [temporary trial with the headset worn](https://github.com/DeandreT/frico/issues/688#issuecomment-8209722246), most optical reports marked both controllers tracked; the last marked one. Both were connected at the late check. The reports were about nine seconds old. Individual controller rendering, accuracy, stable tracking and hand tracking remain unverified.

During the worn trial, setup failed to download a required update after connecting. The cause is unknown. The volume indicator appeared without a level change. Neither a successful update nor audible sound was established. See [PICO Controls for pointing, the guided tour and Steam Update](bringup/controllers/controls/README.md#first-use).

## Quickstart

### 1. Offline Tests (No Network, No Headset)

Runs the default isolated offline Python test suites using test fixtures, with no owner inputs, downloads, or headset access:

```bash
make test
```

The root suite uses a trusted `FRICO_RS_BIN` if supplied; otherwise it builds
one temporary host `frico-rs` using installed nightly Rust and cached
dependencies. See [offline Rust pairing](docs/python-tooling.md#offline-rust-pairing-for-developer-suites).

Optional offline native suites (`make test-xr`, `make test-graphics`, `make test-rust`) are separate. See [PICO 4 bring-up](bringup/README.md#offline-checks) for the opt-in diagnostic tests.

### 2. Optional Online Staging (Opt-In)

Default commands stay offline, and pinned archives may be supplied manually. Pick **one** staging profile for a fresh private directory outside this repository (existing paths are never overwritten).

Preview with `--dry-run` inside `EXTRA_ARGS` for zero network I/O, then remove `--dry-run` to download:

```bash
FRICO_INPUTS=/tmp/frico-inputs

make fetch-inputs INPUTS="$FRICO_INPUTS" \
  EXTRA_ARGS="--steamframe --native --include pico4-runtime --dry-run"
```

To stage the optional Gamescope/Xwayland layer in that **same** single directory instead, replace `--include pico4-runtime` with `--include gamescope` (`--include gamescope` implies `pico4-runtime` and still excludes emulation-only Lavapipe and SteamVR).

Other single-directory opt-in profiles (use a separate fresh directory for each):

- Joint QEMU boot only: `EXTRA_ARGS="--steamframe"`
- Native board bundle only: `EXTRA_ARGS="--native"`
- Turnip Vulkan driver: `EXTRA_ARGS="--steamframe --include turnip"`
- Monado diagnostic + Turnip (Lavapipe is for emulation only): `EXTRA_ARGS="--steamframe --include xr-service --include turnip"`
- Delta-only directories (paired read-only with existing inputs via repeatable `--inputs-dir` without re-downloading): `EXTRA_ARGS="--network-delta"` or `EXTRA_ARGS="--pico4-runtime-delta"`

### 3. Offline Clean Base, Optional Gamescope, Native Bundle & QEMU Boot

Host QEMU emulation only—guest `systemd` services run only inside the isolated QEMU VM, never on the host or a physical headset, and no stock OS is replaced. The steps below work directly with **either** `--include pico4-runtime` or `--include gamescope` staged in `FRICO_INPUTS` (both include the PipeWire `1:1.6.8` and NetworkManager/`iwd` packages needed by `--include-audio` and `--include-wifi`).

**Paired host `frico-rs` & pinned ARM64 helpers (required on a clean checkout):**

Application commands do not auto-build Rust binaries or search `PATH`. Build host `frico-rs` once outside the checkout (required for Steps A–C, `vm-verify`, and `vm-boot`; see [rust/README.md](rust/README.md#userspace-workspace--builds) and [docs/pico4-recovery-evidence.md](docs/pico4-recovery-evidence.md)), or install it at `<Python sys.prefix>/bin/frico-rs`:

```bash
FRICO_RUST_TARGET="${PRIVATE_WORK_DIR:-$HOME}/frico-rust-target"
mkdir -m 700 -p "$FRICO_RUST_TARGET"
cargo build --manifest-path rust/Cargo.toml --bin frico-rs --offline --locked --release \
  --target-dir "$FRICO_RUST_TARGET"
export FRICO_RS_BIN="$FRICO_RUST_TARGET/release/frico-rs"
```

Before Step C's `make native-build`, also build and export the pinned static ARM64 helpers (read-only `native-verify` and `native-boot` do not need them):

- **`FRICO_DSP_RUNTIME_BIN`** (required for all `make native-build` runs and `make vm-boot EXTRA_ARGS="--steamframe"`): follow [target/docs/pico4-dsp-runtime.md](target/docs/pico4-dsp-runtime.md#offline-build-and-staging).
- **`FRICO_STANDALONE_SESSION_BIN` and `FRICO_XR_IDENTITY_BIN`** (required only with `--include-standalone-session`): follow [target/docs/pico4-standalone-rust.md](target/docs/pico4-standalone-rust.md#offline-asset).

**Step A — Build and verify a fresh clean base:**

```bash
FRICO_INPUTS=/tmp/frico-inputs
FRICO_BASE=/tmp/frico-clean-base/base

make clean-base-plan INPUTS="$FRICO_INPUTS" PROFILE=pico4-runtime
make clean-base-build INPUTS="$FRICO_INPUTS" OUTPUT=/tmp/frico-clean-base PROFILE=pico4-runtime
make clean-base-verify OUTPUT=/tmp/frico-clean-base
```

**Step B — Optional Gamescope/Xwayland compose (only when you staged `--include gamescope`; works under `umask 077`):**

```bash
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope build \
  --inputs-dir "$FRICO_INPUTS" --base-dir "$FRICO_BASE" --output /tmp/frico-gamescope-layer
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope compose-base \
  --base-out-dir /tmp/frico-clean-base --gamescope-out-dir /tmp/frico-gamescope-layer \
  --output /tmp/frico-composed-base
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope verify-composed-base \
  /tmp/frico-composed-base
FRICO_BASE=/tmp/frico-composed-base/base
```

**Step C — Build and verify a fresh native bundle, then run the read-only QEMU boot check:**

```bash
make native-build INPUTS="$FRICO_INPUTS" OUTPUT=/tmp/frico-native-bundle \
  EXTRA_ARGS="--base-dir $FRICO_BASE --include-manager-profile --include-standalone-session --include-wifi --include-audio --assemble-rootfs"
make native-verify OUTPUT=/tmp/frico-native-bundle
make native-boot BUNDLE=/tmp/frico-native-bundle INPUTS="$FRICO_INPUTS" EXTRA_ARGS="--verify-only"
make native-boot BUNDLE=/tmp/frico-native-bundle INPUTS="$FRICO_INPUTS"
```

- **Optional QEMU guest overlay:** Pass `EXTRA_ARGS="--ephemeral-overlay"` on a live `make native-boot` to give only the QEMU guest a temporary RAM layer over the read-only disk for guest system services and an unprivileged launcher preflight (distinct from host or headset activity; see [vm/README.md](vm/README.md)). Adding `--verify-only` runs only the offline pre-check without starting a guest or creating an overlay.
- **Optional simulated full-system stereo diagnostic:** See [vm/GUEST_XR.md](vm/GUEST_XR.md) for the opt-in `python3 -m frico_vm.guest_xr` check (`--bundle-dir`, `--inputs-dir`, `--work-dir`, optional `--expected-disk-sha256`), which boots a verified `pico4-runtime` bundle read-only in QEMU with CPU Lavapipe staged only in guest RAM (requires an inputs directory staged with `--include xr-service`, such as `--steamframe --include xr-service` or `--steamframe --native --include pico4-runtime --include xr-service`; simulated HMD only—no physical PICO 4, Adreno GPU, tracking, or deployable-image claims).
- **Optional authenticated read-only ARM64 Btrfs user-service & headless graphics path:** See [vm/CURATED_INPUTS.md](vm/CURATED_INPUTS.md) and [vm/CURATED_USER_GRAPHICS.md](vm/CURATED_USER_GRAPHICS.md) (uses paired installed `<Python sys.prefix>/bin/{frico-rs,system-volume}` without `FRICO_*_BIN` overrides; software-rendered QEMU proof only—no physical GPU, display, headset, or interactive login claims).
- **Lighter offline paths:** For the joint Steam Frame QEMU check only (`--steamframe`), run `make vm-verify INPUTS="$FRICO_INPUTS" EXTRA_ARGS="--steamframe"` and `make vm-boot INPUTS="$FRICO_INPUTS" EXTRA_ARGS="--steamframe"` (needs paired `frico-rs`; live `vm-boot --steamframe` also needs `FRICO_DSP_RUNTIME_BIN`). For a kernel + overlay-only native bundle (`--native`), omit `EXTRA_ARGS` on `make native-build` (needs paired `frico-rs` and `FRICO_DSP_RUNTIME_BIN`, not `FRICO_STANDALONE_SESSION_BIN`).
- **Combining separate read-only input folders:** Pass `EXTRA_ARGS="--inputs-dir /path/to/delta-dir"` on `clean-base-plan` / `clean-base-build` (or repeatable `--inputs-dir` on `frico_system_gamescope`) instead of copying archives.
- **Prerequisites:** Python 3.11+ (`zstd` or Python 3.14+ for `.zst` archives), GNU `make` for the `make` recipes above (or invoke `python3 tools/frico_dev.py` directly), Rust (`>= 1.88` for host `frico-rs`, plus the pinned nightly with `aarch64-unknown-linux-musl`, `rust-lld`, and cached lockfile crates for the ARM64 helpers and live `native-boot`/`vm-boot`; `--verify-only` needs neither Cargo nor QEMU), `e2fsprogs` for `ext4` assembly, `qemu-system-aarch64` for `native-boot` and `vm-boot`, and `zig` for `vm-verify` and `vm-boot` (see `make help` and each guide).

## Guides & Components

- [Python tooling](docs/python-tooling.md) — Opt-in pinned developer tools and scoped quality checks.
- [docs/pico4-backup.md](docs/pico4-backup.md) — Independent PICO 4 backup, restore, and stock OS limits guide
- [docs/pico4-recovery-evidence.md](docs/pico4-recovery-evidence.md) — Offline assessment of sanitized boot state and local recovery-file evidence
- [docs/first-device-procedure.md](docs/first-device-procedure.md) — Owner-authorized read-only USB probe and safety stops
- [bringup/README.md](bringup/README.md) — Private firmware staging boundary and RAM-only diagnostics
- [docs/investigation.md](docs/investigation.md) — Primary sources, community findings, and hardware blockers
- [docs/kernel-rust-policy.md](docs/kernel-rust-policy.md) — Rust requirement for newly written kernel modules
- [CONTRIBUTING.md](CONTRIBUTING.md) — Issue/PR workflow, checks, licensing, and privacy rules
- [vm/README.md](vm/README.md) — Isolated ARM64 QEMU boot harness (`ext4 --steamframe`, `native-boot`, and initramfs); [full-system guest XR diagnostic](vm/GUEST_XR.md)
- [native/README.md](native/README.md) — Non-flashable native board bundle builder and verifier
- [board/README.md](board/README.md) — Sandboxed ARM64 kernel/DTB build, Kconfig, and Rust audits
- [steamframe/README.md](steamframe/README.md) — Steam Frame channel, package DB, ELF, and `systemd` audits
- [system/README.md](system/README.md) — Rootless `ext4` assembly; [base](system/base/README.md), [gamescope](system/gamescope/README.md), [audio](system/audio/README.md), [network](system/network/README.md), [power](system/power/README.md)
- [target/README.md](target/README.md) — Curated FOSS PICO 4 overlay staging
- [xr/README.md](xr/README.md) — OpenXR probe, OpenVR bridge, and headless Monado diagnostic
- [xr/driver/README.md](xr/driver/README.md) — Isolated ARM64 Monado driver, Basalt linkage, and simulated stereo frame harness
- [xr/session/README.md](xr/session/README.md) — Offline SteamVR and Gamescope session prerequisite inspector and config seeder
- [xr/controllers/README.md](xr/controllers/README.md) — Offline ARM64 OpenXR PICO 4 controller action verifier (simulated Monado only; separate live sandbox)
- [graphics/README.md](graphics/README.md) — Stereo Vulkan/DRM and ARM64 Turnip/Lavapipe loader checks
- [rust/README.md](rust/README.md) — Offline native Rust CLI (`frico-rs`) for compatibility assessment, backup/snapshot verification, SHA-256 integrity, and read-only hardware inspection

## Licensing & Notices

Original Frico code and docs are **MIT-licensed** ([LICENSE](LICENSE)); newly written kernel modules follow Linux-compatible Rust licensing ([docs/kernel-rust-policy.md](docs/kernel-rust-policy.md)), while existing upstream C drivers do not require Rust. Upstream config fixtures and verbatim license texts are listed in [xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md](xr/tests/fixtures/overpressure-2026.12.6/NOTICE.md). Frico is unaffiliated with Valve, ByteDance/PICO, or Qualcomm and does not redistribute proprietary Steam Client, SteamVR, recovery images, PICO OS, or vendor firmware (see [docs/investigation.md](docs/investigation.md)).
