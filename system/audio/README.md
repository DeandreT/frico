# PICO 4 ARM64 Audio Stack ABI & Config Diagnostic (`system/audio/`)

Offline diagnostic and opt-in overlay helper verifying Overpressure's `overpressure-spa-alsa` (`1.6.8-1`, `LGPL-2.1-or-later`) against Steam Frame's `pipewire-audio` / `libpipewire` (`1:1.6.8-1.2`), PICO 4 PipeWire/WirePlumber/ALSA UCM2 configurations, and non-destructive `SPA_PLUGIN_DIR` plugin selection inside an isolated, network-free `bwrap --unshare-all` + `qemu-aarch64` sandbox.

## Scope and Boundaries

- Software ABI, plugin selection, and config verification only: never opens `/dev/snd`, `/dev/video*`, host user services, host sockets, or hardware firmware, and generates no audio assets.
- Non-destructive offline staging: never modifies supplied base roots or overlays, never overwrites stock `/usr/lib/spa-0.2/alsa/libspa-alsa.so`, never enables services, and never installs Pacman hooks.
- Pinned inputs: validates package and member SHA-256 digests against existing Frico catalogs (`target/`, `steamframe/`) plus audio delta pins in [audio_abi_pins.json](audio_abi_pins.json).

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

# 6. Run offline unit and regression tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s system/audio -p 'test_*.py' -v
```

Reusable Python helpers in `system/audio/check_audio_stack.py`:

- `inspect_audio_integration_state(base_root, pico4_overlay, *, optin_overlay=None, expected_pico4_manifest_sha256=None, expected_optin_manifest_sha256=None, require_pinned_plugin=True)` — returns `selection_status` (`staged-only`, `selected`, `incompatible`, or `unknown`), `can_use_patched_plugin`, `base_pristine`, and checks/errors.
- `stage_optin_spa_alsa_overlay(base_root, pico4_overlay, out_dir, *, expected_pico4_manifest_sha256=None, require_pinned_plugin=True)` — builds a `frico_system` `DirectoryLayerSpec(out_dir, verify_manifest=True)`-compatible opt-in overlay without modifying inputs.
