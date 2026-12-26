# Frico Target (`frico_target`) — PICO 4 Adaptation Layer

`target/` stages a curated, license-cleared FOSS PICO 4 (`A8110` / `phoenix`, `qcom,sm8250`) adaptation overlay from SHA-256-pinned upstream Arch packages into a fresh, private directory (`<OUT>/overlay/` + `<OUT>/manifest.json`) suitable for assembly onto an ARM64 Steam Frame / Holo Core base rootfs with [`system/`](../system/).

## Scope & Licensing

- **Offline overlay only:** Emits a plain rootfs overlay tree and manifest without building disk images, mounting filesystems, modifying base trees, or touching live hosts or devices.
- **FOSS only:** Excludes Valve's Steam Client (`deckard-steam-rel`), SteamVR (`deckard-steamvr-rel`), PICO OS bionic `libSlam` (`pico4-slamd`), and all vendor firmware or factory calibration files.
- **Fail-closed safety policy:** Never stages authentication, PAM, SSH, autologin, user accounts, network credentials, polkit rules, udev device-permission grants, remote updaters, ALPM hooks, debug coredump configs, or auto-enabled privileged systemd services. Reuses [`system/`](../system/) read-only to verify and filter `.pkg.tar.zst` archives without executing `.INSTALL` scripts or staged binaries.
- **Licenses:** Original Frico code, tests, and documentation in `target/` are **MIT-licensed**. Staged upstream packages keep their upstream licenses (`Unlicense`, `BSL-1.0`, `BSD-3-Clause`, `LGPL-2.1-or-later`, `GPL-3.0-or-later`), with corresponding upstream source tarballs pinned for copyleft components.

## Upstream Pin

Pinned to [`overpressure/phoenix` `userspace/packages.json`](https://raw.githubusercontent.com/overpressure/phoenix/main/userspace/packages.json):

- Repository: [`overpressure/packages`](https://github.com/overpressure/packages)
- Tag: `2026.12.6` (commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`)
- Release `SHA256SUMS` SHA-256: `f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8`

See [docs/pico4-adaptation-layer.md](docs/pico4-adaptation-layer.md) for the curated package/file inventory, firmware paths, dependencies, conflicts, deliberate omissions, and standalone session prerequisites.

## CLI Usage (Python 3.10+, Standard Library Only)

Run from the repository root with paired host `frico-rs` at `<Python sys.prefix>/bin/frico-rs` or `FRICO_RS_BIN` ([../rust/README.md](../rust/README.md#userspace-workspace--builds)):

```bash
# Inspect pinned packages and check a local directory of downloaded .pkg.tar.zst archives
PYTHONPATH=target/src python3 -m frico_target plan \
  --pkg-dir /path/to/packages \
  --sha256sums /path/to/packages/SHA256SUMS

# Stage the curated PICO 4 overlay (requires FRICO_DSP_RUNTIME_BIN for --profile default)
PYTHONPATH=target/src python3 -m frico_target stage \
  --pkg-dir /path/to/packages \
  --sha256sums /path/to/packages/SHA256SUMS \
  --output /path/to/pico4-stage

# Optional opt-in: also stage the unprivileged standalone Monado (Basalt) launcher and
# disabled-by-default systemd user unit. Set FRICO_STANDALONE_SESSION_BIN, FRICO_XR_IDENTITY_BIN
# and FRICO_DSP_RUNTIME_BIN for every standalone stage.
PYTHONPATH=target/src python3 -m frico_target stage \
  --pkg-dir /path/to/packages \
  --sha256sums /path/to/packages/SHA256SUMS \
  --include-standalone-session \
  --output /path/to/pico4-stage-standalone

# Read-only verification of manifest/provenance coherence, permissions, safety, and XR JSONs
PYTHONPATH=target/src python3 -m frico_target verify /path/to/pico4-stage

# Show owner-supplied firmware/persist paths, conflicts, and omitted upstream packages
PYTHONPATH=target/src python3 -m frico_target prerequisites
```

### Profiles & Opt-In Standalone Session

- `--profile default`: Curated 12-package adaptation layer across graphics, XR, session configs, audio, network (`ath11k`), power/thermal, and SM8250 support, plus the inert, manual-only MIT helper `/usr/libexec/frico/pico4-dsp-runtime` (`0755`, zero services or auto-startup; see [docs/pico4-dsp-runtime.md](docs/pico4-dsp-runtime.md)). Omits the standalone user session unless `--include-standalone-session` is passed.
- `--profile xr-core`: 6-package graphics and XR subset (`pico4-monado`, `pico4-basalt`, `pico4-swapchain-usage`, `pico4-graphics-tests`, `pico4-session`, `pico4-xr`). Lacks the DSP stack, so `/usr/libexec/frico/pico4-dsp-runtime` is omitted. When combined with `--include-standalone-session`, `pico4-power` is included automatically so `/usr/bin/pico4-fan` and `/usr/libexec/pico4/battery-guard` are staged.
- `--packages pkg1,pkg2,...`: Explicit subset of curated package names.
- `--include-standalone-session`: Adds the static AArch64 Rust helper `/usr/libexec/frico/pico4-monado-standalone` (`0755`, MIT; see [docs/pico4-standalone-rust.md](docs/pico4-standalone-rust.md)) and a disabled-by-default `/usr/lib/systemd/user/frico-pico4-monado.service` (`0644`, MIT, no `[Install]`). Requires `pico4-monado`, `pico4-basalt`, `pico4-session`, and `pico4-power` (with executable `pico4-fan` and `battery-guard`). Before `exec`, preflight validates read-only hardware, OpenXR, Turnip ICD, cooling (`pico4-fan.service`, `/run/pico4-fan/state.json`, 14 TSENS zones, `ttyHS1` presence without opening the serial node), and battery (`pico4-battery-guard.service`, PM8150B `capacity`/`status`/`temp`) prerequisites. Passing preflight verifies static/observed prerequisites only—not live Vulkan rendering, panel scanout, refresh rate, tracking convergence, physical thermal/battery safety, or absence of Monado `v25.1.0`'s compiled-in `simulated_prober` fallback.

Pinned ARM64 helpers required for new stages:

- **`--profile default`:** `FRICO_DSP_RUNTIME_BIN` ([docs/pico4-dsp-runtime.md](docs/pico4-dsp-runtime.md#offline-build-and-staging)).
- **`--include-standalone-session` (all profiles and custom selections):** Set `FRICO_STANDALONE_SESSION_BIN`, `FRICO_XR_IDENTITY_BIN` ([build instructions](docs/pico4-standalone-rust.md#offline-asset)) and `FRICO_DSP_RUNTIME_BIN`. Only `default` installs the DSP helper. The manual unit waits for the supervised Monado process to report `Monado: PICO 4` with both orientation and position tracking capabilities. These flags do not prove live poses or their provenance.
- **`plan`, read-only `verify`, and `--profile xr-core` without `--include-standalone-session`:** neither ARM64 helper is required (only paired host `frico-rs` for `plan` and `verify`).

### Verification Scope

`frico_target verify` checks manifest and embedded provenance coherence (via rooted no-follow directory traversal), profile completeness, `0755` overlay directory modes inside the private `0700` stage root, safety policy compliance, the independently pinned digest, size, mode and role of claimed DSP helpers, and OpenVR/SteamVR JSON contracts via [`xr/bridge/validate_steamvr_contract.py`](../xr/bridge/validate_steamvr_contract.py). It still verifies genuine legacy stages with no helper or the exact previously staged Python helper. Matching a self-supplied `manifest.json` does not prove upstream origin (`proves_release_authenticity: false`); origin integrity comes from staging verified `.pkg.tar.zst` archives + `SHA256SUMS` or matching an independently trusted `--expected-tree-sha256` / `--expected-manifest-sha256` pin.

Verification requires the paired `frico-rs` artifact engine (set `FRICO_RS_BIN` for an offline source checkout). One request binds the overlay check to the exact outer manifest Python parsed. Rust verifies the exact set of staged entries, their types, modes, sizes and digests, and virtual-root symlink targets. Target keeps the independent profile, content, helper identity and XR checks. Keep the private stage quiescent during verification. An unavailable engine is an error; a refused overlay is unverified, and XR checks are skipped when the overlay structure or XR link paths could not safely be checked.

A well-formed external manifest pin is checked against the same bytes Python parses. If the paired engine is unavailable, that check exits 1 without a pinned report, even when the parsed manifest also fails schema checks.

## System Assembly Integration

Pass `<OUT>/overlay/` directly to [`system/`](../system/):

```bash
PYTHONPATH=system/src python3 -m frico_system assemble \
  --base-dir /path/to/arm64-base-rootfs \
  --overlay-dir /path/to/pico4-stage/overlay \
  --output /path/to/pico4-rootfs.ext4
```

## Tests

Run via the maintained developer runner (provisions host `frico-rs` and pinned ARM64 fixtures offline in temporary scratch; see [../docs/python-tooling.md](../docs/python-tooling.md#offline-aarch64-fixtures)):

```bash
make test EXTRA_ARGS='--suite target'
```

Direct `unittest` discovery requires paired `frico-rs` (`FRICO_RS_BIN` or `<Python sys.prefix>/bin/frico-rs`), `FRICO_DSP_RUNTIME_BIN`, `FRICO_STANDALONE_SESSION_BIN`, `FRICO_XR_IDENTITY_BIN`, and `STANDALONE_SESSION_TEST_BIN` ([docs/pico4-standalone-rust.md](docs/pico4-standalone-rust.md#offline-tests)). On AArch64 omit `DSP_RUNTIME_RUNNER`:

```bash
PYTHONPATH=target/src DSP_RUNTIME_BIN="$FRICO_DSP_RUNTIME_BIN" \
  DSP_RUNTIME_RUNNER=/usr/bin/qemu-aarch64 python3 -m unittest discover -s target/tests -v
```
