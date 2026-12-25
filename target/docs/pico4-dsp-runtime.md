# PICO 4 Manual DSP, SLPI Sensor & ADSP Audio Runtime Helper

The MIT-licensed Rust `dsp-runtime` binary is staged as `/usr/libexec/frico/pico4-dsp-runtime` (`0755`) in complete `default` PICO 4 overlays, including native bundles with or without `--include-standalone-session`. It is manual-only, with no system or user units and no startup hooks. `xr-core` and custom package selections omit it. The staged static AArch64 executable needs no Python.

## What It Does and Does Not Do

- **`check` (read-only; zero writes):** Evaluates three distinct categories inside `--root`:
  1. `required_static`: staged binaries/UCM2, owner-supplied firmware headers (`slpi.mdt`, `adsp.mdt`), SLPI sensor files/persist-linked registry, `audiopd` AVS/DSP tree, and valid `QCMSNDDB` (`GCDB` + `AVDB`) calibration databases.
  2. `conditional_inputs`: optional firmware segments/PD maps, `pico4-imu`, `sami_audio_config.json`, `/mnt/vendor/persist/picoconfig/audiotype`, exported `P4AC` v2 `audio-calibration.bin`, and optional `samivolume`/`micmute` user helpers.
   3. `operating_state`: read-only observation of device-tree board identity (required for active SLPI, ADSP, and top-level operating state), mainline `qcom_socinfo`/`soc0` attributes, `slpi`/`adsp` remoteproc state and crash recovery (preferring sysfs `/sys/class/remoteproc/*/recovery` with debugfs fallback only when unavailable), `/dev/fastrpc-{sdsp,adsp}` (metadata only), exact platform driver bindings (`3370000.codec` -> `va_macro` and `17300000.remoteproc:glink-edge:apr:service@8:calibration` -> `pico4-q6-calibration`), and `/proc/asound/PICO4` resolving to `/proc/asound/card<N>` with regular-file `id` matching `PICO4`.
- **`prepare-sensors-root` (explicit fresh path under `<root>/run/`):** Validates exact `pico,phoenix` + `qcom,sm8250` board identity, mainline `qcom_socinfo`/`soc0` values (refusing unknowns without synthesizing defaults), and confined persist-backed SLPI sensor paths, then creates a fresh `0700` runtime root containing:
  - `socinfo/{hw_platform,platform_subtype,platform_subtype_id,platform_version,machine,soc_id,revision}` (`0600`), and
  - `sensors/{config,sns_reg.conf,registry,sns_reg_version}` (symlinks only, zero vendor data copied; relative in-root links on synthetic roots so no host-only absolute paths are exposed).
- **`prepare-controller-tables` (manual, before starting tracking):** Publishes a private pair of gyro bias tables for the specified non-root session account. See below.
- **Confinement & honesty:** Rejects existing destinations, symlinked output parents, outputs outside `<root>/run/` or overlapping `/run/pico4/firmware` or input trees, and escaping symlinks. Reports emit fixed labels, booleans, and counts only — never raw owner values or host paths. Never boots DSPs, writes sysfs, enables/starts services, changes existing permissions, provisions firmware, or runs subprocesses.

## Controller gyro handoff

On the authorized headset, mount persist read-only and confirm the numeric UID
of the dedicated account that will run Monado or SteamVR. Before starting that
session, the operator runs as root:

```bash
/usr/libexec/frico/pico4-dsp-runtime prepare-controller-tables \
  --session-uid "$SESSION_UID" --format json
```

The pinned [tracker](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_ctrack.cpp#L280-L301)
first tries the calibration directory's `pvr/` and falls back to
`/run/pico4-controllers/` when it cannot read the factory table. The helper
requires exactly two candidate files under `/mnt/vendor/persist/pvr/`.
It uses the [station](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_station.h)
and [exporter](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-base/controller-tables)
convention: 17 ASCII letters or digits followed by `.txt`, case preserved.
Each regular, single-link input must contain exactly 100 finite XYZ triples
in the [reader's format](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_ctrack_calib.cpp#L187-L204)
(rad/s, temperature bins 0–99 °C), with at least one nonzero bin of norm
at most 0.15. Limits: 512 directory entries and 32 KiB per table.

The command publishes both copies together on `/run` tmpfs (directory
`0700`, files `0400`, owned by the specified UID). A missing, ambiguous or
malformed pair, an existing destination or stale staging directory stops the
handoff. Never change persist to make it pass. Keep this account exclusive
to the intended session: access is per UID and lasts until the operator
retires the runtime directory after session shutdown or tmpfs is cleared
on reboot. There is no automatic cleanup on logout. Successful publication
does not verify pairing, serial matches, tracking or drift correction.
An alternate `--root` is for isolated unprivileged fixtures only; it allows
only the caller's own UID and does not require separate mounts.

## Verified Upstream Contracts

- **Mainline `qcom_socinfo` -> SLPI `socinfo/`:** `hardware_platform` (`8` -> `MTP`), `hardware_platform_subtype` (`0` -> `Unknown`, plus raw `0` in `platform_subtype_id`), `platform_version` (decimal `u32`), `soc_id` (`356` -> `KONA`, plus raw `356`), `revision` (`%u.%u` two `u16` fields).
- **SLPI sensor root (`hexagonrpcd -d sdsp -s -R`):** `/usr/share/qcom/pico4/sensors/config` (flat non-empty dir), `sensors/sns_reg.conf` (file), `sensors/registry` resolving in-root to `/mnt/vendor/persist/sensors/registry/registry` (flat non-empty dir), and `sensors/sns_reg_version` resolving in-root to `/mnt/vendor/persist/sensors/registry/sns_reg_version` (file). Flat SEE sensor directories use a 4096 pre-sort entry cap (audio/DSP flat dirs use 512) and fail closed on overflow.
- **ADSP / Audio (`hexagonrpcd -d adsp -P audiopd -R /usr/share/qcom/pico4-audio`):** `/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb`, `/usr/share/qcom/pico4-audio/dsp/adsp/` (flat non-empty dir), `/usr/lib/pico4-audio/acdb/*.acdb` (`QCMSNDDB` with both `GCDB` and `AVDB`), `/mnt/vendor/persist/picoconfig/audiotype` (`S0`/`S1` default `10002`, `S2` `10003`), and exported `P4AC` v2 calibration framing at `/usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin` for speaker `(0xB000, 1)` and handset-mic `(0xB037, 2)`.
- Userspace `qrtr-ns`, `pd-mapper`, and `cdsp`/`cdsprpcd` are not required on `phoenix/7.2-15` for the FOSS Basalt 6DoF + audio path (QRTR NS and PD mapper are in-kernel).

## Practical Usage

```bash
# Read-only check (from repo or staged /usr/libexec/frico/pico4-dsp-runtime;
# exit 0 when required_static passes without contradicting board; exit 2 otherwise)
/usr/libexec/frico/pico4-dsp-runtime \
  check --root / --subsystem all --format json

# Prepare a fresh private SLPI sensors runtime root under <root>/run/
/usr/libexec/frico/pico4-dsp-runtime \
  prepare-sensors-root --root / --output /run/pico4/sensors-root --format json
```

## Offline build and staging

The runtime uses Linux directory descriptors and `/proc/self/fd` to keep
input traversal rooted. Output parents under the selected root must be
owned by the effective user or root and not group- or world-writable.

To reproduce the pinned ELF, use the already-installed `1.99.0-nightly`
compiler with commit `87e5904f5eb6398af6b22eac2802c78934260c48` (LLVM
22.1.8), its `aarch64-unknown-linux-musl` standard library and bundled
`rust-lld`, and dependencies in `rust/Cargo.lock` already in the local Cargo
cache. Use Bash from the physical repository root and a private out-of-tree
build directory (`DSP_BUILD`). The recipe remaps the checkout, Cargo registry,
and compiler sysroot (including `rust-src`, when installed) so the ELF
reproduces across checkout, cache, and toolchain locations without embedding
host paths. The build consumes no firmware or device inputs.

```bash
CHECKOUT=$(pwd -P)
CARGO_REGISTRY="${CARGO_HOME:-$HOME/.cargo}/registry/src"
SYSROOT=$(RUSTUP_AUTO_INSTALL=0 rustc +nightly --print sysroot)
flags=(-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static
  "--remap-path-prefix=$CHECKOUT=/frico"
  "--remap-path-prefix=$CARGO_REGISTRY=/cargo/registry/src"
  "--remap-path-prefix=$SYSROOT=/rust"
  "--remap-path-prefix=$SYSROOT/lib/rustlib/src/rust=/rustc/87e5904f5eb6398af6b22eac2802c78934260c48")
(
  IFS=$'\037'
  export CARGO_ENCODED_RUSTFLAGS="${flags[*]}" CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
  cargo +nightly build --manifest-path rust/Cargo.toml --package device-tools \
    --offline --locked --bin dsp-runtime --release --jobs 2 --target aarch64-unknown-linux-musl \
    --target-dir "$DSP_BUILD" --config 'profile.release.strip="symbols"' \
    --config 'profile.release.opt-level="z"' --config 'profile.release.lto="fat"' \
    --config profile.release.codegen-units=1 --config 'profile.release.panic="abort"'
)
export FRICO_DSP_RUNTIME_BIN="$DSP_BUILD/aarch64-unknown-linux-musl/release/dsp-runtime"
```

Set `FRICO_DSP_RUNTIME_BIN` for `frico_target stage --profile default`,
`frico_native build`, or the VM Steam Frame ext4 composer when it stages
the complete default target. The stager checks the exact compiled size,
independent SHA-256, and static ELF role before writing the overlay. The
environment selects a path only. Read-only verifiers need no local ELF;
they validate the staged helper against checked-in identities. Genuine old
stages with no helper, a previously pinned Rust helper, or the exact previously
staged Python helper can still be verified. New stages only accept the current
pinned Rust ELF.

Run the synthetic CLI fixtures against the exact staging artifact on an
ARM64 host, or set `DSP_RUNTIME_RUNNER` to an installed `qemu-aarch64` on
x86-64. For a native Linux check instead, point `DSP_RUNTIME_BIN` to the
host build and leave `DSP_RUNTIME_RUNNER` unset.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=target/src \
  DSP_RUNTIME_BIN="$FRICO_DSP_RUNTIME_BIN" DSP_RUNTIME_RUNNER=/usr/bin/qemu-aarch64 \
  python3 -m unittest discover -s target/tests -p test_dsp_runtime.py
```

Keep compiled binaries and fixture output outside Git. Updating the helper
requires a reviewed pin update; a new overlay also has a new tree digest.

## Manual Operator Ordering Prerequisites (Authorized Target)

Outside this helper, operator-owned bring-up on an authorized PICO 4 running `phoenix/7.2-15` has strict ordering constraints:

1. **Read-only persist & vendor layout:** Mount `/mnt/vendor/persist` read-only (`ro,noload,nodev,nosuid,noexec`) and ensure owner-supplied firmware and vendor trees/symlinks are in place.
2. **SLPI / IMU sequence:** Confirm `slpi` crash recovery is `enabled` before booting the `slpi` remoteproc and waiting for `/dev/fastrpc-sdsp`; prepare a fresh runtime root under `/run/` and run `/usr/bin/hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -s -R <sensors-root>` (restarting `hexagonrpcd` after any SLPI subsystem restart); wait for IMU readiness (`pico4-imu wait`) before starting Monado.
3. **ADSP / Audio ordering constraint:** Export `audio-calibration.bin` via `pico4-audiocal export` before ADSP/calibration binds, confirm `adsp` recovery is `enabled`, boot the `adsp` remoteproc, and start `/usr/bin/hexagonrpcd -f /dev/fastrpc-adsp -d adsp -P audiopd -R /usr/share/qcom/pico4-audio`. Built-in `va_macro` (`3370000.codec`) fails its early-boot probe when ADSP AFE rejects votes prior to `audiopd` (and has no `bind` sysfs file), and `pico4-q6-calibration` (`17300000.remoteproc:glink-edge:apr:service@8:calibration`, built from `q6calibration-pico4.c`) maps topologies only after `audiopd` and the `/proc/asound/PICO4` (`card<N>/id == PICO4`) card are up — so operator-managed LPASS VA macro and calibration driver binding must happen *after* `audiopd` is running.
