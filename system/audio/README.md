# PICO 4 ARM64 Audio Stack ABI, Config & Isolated IPC Diagnostic (`system/audio/`)

Offline diagnostic and opt-in overlay helper verifying Overpressure's `overpressure-spa-alsa` (`1.6.8-1`, `LGPL-2.1-or-later`) against Steam Frame's `pipewire-audio` / `libpipewire` (`1:1.6.8-1.2`), PICO 4 PipeWire/WirePlumber/ALSA UCM2 configurations, non-destructive `SPA_PLUGIN_DIR` plugin selection (`verify-sandbox`, `inspect-integration`, `stage-optin`), and an opt-in unprivileged ARM64 PipeWire `1:1.6.8` daemon plus two-client stereo IPC transfer proof (`verify-ipc`) inside an isolated, network-free `bwrap --unshare-all` + `qemu-aarch64` sandbox.

## Scope and Boundaries

- Software ABI, plugin selection, config, and isolated native PipeWire IPC verification only: never opens `/dev/snd`, `/dev/video*`, `/dev/dri`, `/dev/kvm`, host user services, host sockets, or hardware firmware, and generates no audio media files or recordings.
- Non-destructive offline staging: never modifies supplied base roots or overlays, never overwrites stock `/usr/lib/spa-0.2/alsa/libspa-alsa.so`, never enables services, and never installs Pacman hooks.
- Pinned inputs: validates package and member SHA-256 digests against existing Frico catalogs (`target/`, `steamframe/`) plus audio delta pins in [audio_abi_pins.json](audio_abi_pins.json); `verify-ipc` additionally reuses `glib2` (`2.86.1-1`) and `pcre2` (`10.47-1`) read-only from `system/network/network_pins.json` so unmodified `pipewire.conf` loads its mandatory `libpipewire-module-access.so` without altering stock PipeWire configuration.
- `verify-ipc` scope (Stage 1): launches unmodified ARM64 `/usr/bin/pipewire` (`1:1.6.8-1.2`) and two separate unprivileged ARM64 client processes in a private mode-`0700` runtime directory containing the native PipeWire socket, with empty `XDG_CONFIG_HOME` and zero emulated sound sink devices, verifies a contiguous `48 kHz F32LE [FL, FR]` deterministic marker window (`4096..=65536` frames, default `4096`) with independent per-channel counts/SHA-256 digests and PICO 4 `default.clock.min-quantum = 1024` clamping, and runs isolated `missing-server`, `channel-swap`, and `missing-channel` negative controls. WirePlumber session management and physical headset hardware remain out of scope here.

## Staging vs. Opt-In Selection vs. Hardware Prerequisites

1. Staged only (`staged-only`): the default PICO 4 `target/` overlay places `overpressure-spa-alsa` at `/usr/lib/overpressure-spa-alsa/libspa-alsa.so` (omitting Overpressure's ALPM hook). Stock `/usr/lib/spa-0.2/alsa/libspa-alsa.so` remains untouched and active by default.
2. Selected via opt-in overlay (`selected`): PipeWire `1.6.8` resolves `context.spa-libs` first-match-wins and confines library names inside `SPA_PLUGIN_DIR`, so `.conf.d/` drop-ins cannot redirect `api.alsa.*` outside `/usr/lib/spa-0.2`. Instead, `stage-optin` / `stage_optin_spa_alsa_overlay()` validates a pristine matching `1:1.6.8` offline ARM64 base root and verified PICO 4 overlay read-only, then writes a separate `frico_system`-verifiable opt-in overlay (`manifest.json` + regular files, no symlinks) containing:
   - `usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so` (verified copy of the patched plugin), and
   - drop-ins `etc/systemd/user/{pipewire,wireplumber,wireplumber@}.service.d/52-pico4-overpressure-spa-alsa.conf` setting `Environment=SPA_PLUGIN_DIR=/usr/lib/overpressure-spa-0.2:/usr/lib/spa-0.2` on existing base user units only.
   PipeWire resolves `api.alsa.*` from `/usr/lib/overpressure-spa-0.2/` and falls through to stock `/usr/lib/spa-0.2/` for all other plugins. Incompatible bases (such as Holo Core `1:1.4.9-1`), incomplete bases, or already-modified bases are refused before writing output.
3. Live hardware verification (out of scope here): proving live headset audio requires SM8250 ADSP remoteproc boot, device-owned Qualcomm/PICO ACDB/SAMI calibration blobs (`/usr/share/qcom/pico4-audio`, `/usr/lib/pico4-audio`), `WSA8810` SoundWire speakers, `WCD9380` microphones, hardware suspend/resume timing, and a live PipeWire daemon.

## PICO 4 Audio and Camera Config Rationale

- `overpressure-spa-alsa` (`pipewire-audio=1:1.6.8` ABI-locked): fixes PipeWire's ALSA capture timer spin on resume from suspend that otherwise triggers an RT watchdog crash.
- `51-pico4-quantum.conf` and `51-pico4-sound-card.conf`: configure `default.clock.min-quantum = 1024`, `api.alsa.period-size = 1024`, `api.alsa.headroom = 2048`, and `api.alsa.disable-batch = true` for SM8250 ADSP 1024-frame periods.
- `50-pico4-no-cameras.conf`: disables `monitor.v4l2` and `monitor.libcamera` in WirePlumber's `main` profile so PipeWire does not probe the `OV7251` tracking cameras.

## Requirements

- Python 3.10+ (standard library only).
- `.pkg.tar.zst` archives require Python 3.14+ stdlib `compression.zstd` or a host `zstd` binary.
- `verify-sandbox` requires `/usr/bin/bwrap` and `/usr/bin/qemu-aarch64`. Its
  locked Rust probe builds offline with installed nightly Rust, its vendored
  `rust-src`, and Zig for the ARM64 GNU glibc 2.38 target. With
  `--skip-probe-compile`, only `spa-inspect` and `pw-config` run, so no
  compiler is needed. See the [offline Rust pairing](../../docs/python-tooling.md#offline-rust-pairing-for-developer-suites)
  for the host artifact engine used to verify the opt-in overlay.
- `verify-ipc` requires the same host `/usr/bin/bwrap`, `/usr/bin/qemu-aarch64`,
  paired host `frico-rs` engine, and offline nightly Rust + `rust-src` + Zig
  ARM64 probe toolchain, plus a shared pinned `--pkg-dir` containing the 8
  audio/base FOSS packages (`glibc`, `gcc-libs`, `systemd-libs`, `libcap`,
  `libpipewire`, `pipewire`, `pipewire-audio`, `pico4-audio`) and the 2
  already-pinned runtime packages (`glib2`, `pcre2`) reused read-only from
  `system/network/network_pins.json`. Optional `--target-frames` accepts
  `4096..=65536` (default `4096`).

## CLI and Python API

Run from the repository root (all commands support `--format json`):

```bash
# 1. Inspect resolved FOSS audio package pins
python3 system/audio/check_audio_stack.py pins

# 2. Static ABI/version-lock check (enforces pinned SHA-256 unless --allow-unpinned)
python3 system/audio/check_audio_stack.py check-compat \
  --overpressure-spa-alsa /path/to/overpressure-spa-alsa-1.6.8-1-aarch64.pkg.tar.zst \
  --pipewire-audio /path/to/pipewire-audio-1:1.6.8-1.2-aarch64.pkg.tar.zst \
  --libpipewire /path/to/libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst

# 3. Read-only base + PICO 4 overlay (+ optional opt-in overlay) integration check
python3 system/audio/check_audio_stack.py inspect-integration \
  --base-root /path/to/offline-arm64-base \
  --pico4-overlay /path/to/verified-pico4-overlay \
  [--optin-overlay /path/to/staged-optin-overlay]

# 4. Stage a separate verified opt-in SPA_PLUGIN_DIR overlay for a pristine 1:1.6.8 base
python3 system/audio/check_audio_stack.py stage-optin \
  --base-root /path/to/pristine-arm64-base-1.6.8 \
  --pico4-overlay /path/to/verified-pico4-overlay \
  --out-dir /path/to/fresh-optin-overlay

# 5. Offline bwrap --unshare-all + qemu-aarch64 runtime, config, and pw_context_load_spa_handle check
python3 system/audio/check_audio_stack.py verify-sandbox \
  --pkg-dir /path/to/staged-audio-pkgs \
  --work-dir /path/to/private-scratch

# 6. Opt-in isolated ARM64 PipeWire 1:1.6.8 daemon + two-client stereo IPC transfer proof
#    (--pkg-dir must hold the pinned audio/base packages plus glib2 and pcre2 from network_pins.json)
python3 system/audio/check_audio_stack.py verify-ipc \
  --pkg-dir /path/to/pinned-shared-pkgs \
  --work-dir /path/to/private-scratch \
  --target-frames 4096 \
  --format json

# 7. Run offline unit and regression tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s system/audio -p 'test_*.py' -v
```

Reusable Python helpers in `system/audio/check_audio_stack.py`:

- `inspect_audio_integration_state(base_root, pico4_overlay, *, optin_overlay=None, expected_pico4_manifest_sha256=None, expected_optin_manifest_sha256=None, require_pinned_plugin=True)` — returns `selection_status` (`staged-only`, `selected`, `incompatible`, or `unknown`), `can_use_patched_plugin`, `base_pristine`, and checks/errors.
- `stage_optin_spa_alsa_overlay(base_root, pico4_overlay, out_dir, *, expected_pico4_manifest_sha256=None, require_pinned_plugin=True)` — builds a `frico_system` `DirectoryLayerSpec(out_dir, verify_manifest=True)`-compatible opt-in overlay without modifying inputs.
- `verify_pipewire_ipc(pkg_dir, work_dir, *, target_frames=4096)` — runs the isolated ARM64 PipeWire `1:1.6.8` two-client stereo IPC transfer proof and negative controls using the pinned shared package directory and returns a path-free JSON-ready receipt.
