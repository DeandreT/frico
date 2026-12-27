# Frico Native Board Bundle Builder (`native/`)

Offline CLI (`python3 -m frico_native`) that pairs pinned PICO 4 (`A8110` / `phoenix`, `qcom,sm8250`) Linux 7.2 kernel/DTB artifacts with Frico's curated FOSS PICO 4 userspace overlay into a fresh, private (`0700`) non-flashable board bundle.

## Licensing & Proprietary Boundary

- Original Frico code, manifests, and documentation are **MIT-licensed**.
- Verified third-party kernel, DTB, and curated FOSS userspace payloads retain their upstream licenses (`GPL-2.0-only`, `BSD-3-Clause`, `BSL-1.0`, `LGPL-2.1-or-later`, `GPL-3.0-or-later`, `Unlicense`).
- **No proprietary files are supplied or downloaded:** Valve Steam Client, SteamVR, recovery images, PICO OS bionic `libSlam`, and device firmware blobs are excluded and must be obtained lawfully by the hardware owner where required.
- No new kernel modules are authored here (all required PICO 4 drivers in `phoenix/7.2-15` are built-in `=y`, and no host modules or firmware are copied). Any future newly written Frico kernel module must be Rust (`CONFIG_RUST=y`, `LLVM=1`, ARM64 LE).

## Prerequisites

- **Python 3.11+** (standard library only; requires stdlib `tomllib`).
- **`.pkg.tar.zst` decompression:** Python 3.14+ (`compression.zstd`) or system `zstd`.
- **Paired host `frico-rs` engine (required for `plan`, `build`, `verify`, and `compare-base`):** Install at `<Python sys.prefix>/bin/frico-rs` or set `FRICO_RS_BIN` to an offline out-of-tree build ([../rust/README.md](../rust/README.md#userspace-workspace--builds); exact basename `frico-rs`, no `PATH` lookup or implicit build).
- **Optional `--assemble-rootfs`, `export-board-layer`, and `verify-board-layer`:** system `mke2fs`, `e2fsck`, and `debugfs` (`e2fsprogs`).
- **Complete default target staging (all `build` runs):** Set `FRICO_DSP_RUNTIME_BIN` to the [offline-built pinned static ARM64 DSP helper](../target/docs/pico4-dsp-runtime.md#offline-build-and-staging). Read-only `verify` and `compare-base` do not need the local ELF.
- **Opt-in `--include-standalone-session` staging:** Set `FRICO_STANDALONE_SESSION_BIN` and `FRICO_XR_IDENTITY_BIN` to the [offline-built supervisor and identity client](../target/docs/pico4-standalone-rust.md#offline-asset). Read-only `verify` and `compare-base` need no local ELF and still recognize historical helpers with their matching unit.
- **Pinned local public FOSS inputs (user-supplied offline):**
  - `overpressure/linux` `phoenix/7.2-15` (`dc26a086d9744a3fbc6f0adedd0927ea4422a67f`): `Image.gz` (or `phoenix-7.2-15-Image.gz`), `sm8250-pico4-phoenix.dtb`, `config`, `version`.
  - `overpressure/packages` `2026.12.6` (`a78867170d00cbc4cfc6854eb6968813da10eaf3`): curated PICO 4 `.pkg.tar.zst` set plus `SHA256SUMS`.

## Commands

Run from the repository root (`--format json` is supported on all commands):

```bash
# Inspect pins and check local staged inputs without writing
PYTHONPATH=native/src python3 -m frico_native plan \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6

# Build a fresh private (0700) default non-flashable board bundle (all opt-ins disabled)
PYTHONPATH=native/src python3 -m frico_native build \
  --kernel-dir /path/to/phoenix-7.2-15 \
  --pkg-dir /path/to/overpressure-2026.12.6 \
  --output /path/to/private/pico4-native-bundle

# Optional: compare read-only against a clean user-supplied offline ARM64 base
PYTHONPATH=native/src python3 -m frico_native build \
  --inputs-dir /path/to/combined-inputs \
  --base-dir /path/to/offline-arm64-base \
  --output /path/to/private/pico4-native-bundle

# Optional, for a clean eligible subset: enable native integrations and assemble a private rootless ext4 image
PYTHONPATH=native/src python3 -m frico_native build \
  --inputs-dir /path/to/combined-inputs \
  --base-dir /path/to/offline-arm64-base \
  --include-manager-profile \
  --include-standalone-session \
  --include-wifi \
  --include-audio \
  --assemble-rootfs \
  --output /path/to/private/pico4-native-bundle-ext4

# Standalone read-only verification and verified bundle-vs-base comparison
PYTHONPATH=native/src python3 -m frico_native verify /path/to/private/pico4-native-bundle
PYTHONPATH=native/src python3 -m frico_native compare-base \
  --bundle /path/to/private/pico4-native-bundle \
  --base-dir /path/to/offline-arm64-base

# Export and verify a standalone read-only board-layer ext4 volume from a verified bundle
PYTHONPATH=native/src python3 -m frico_native export-board-layer \
  --bundle /path/to/private/pico4-native-bundle \
  --output /path/to/private/pico4-board-layer
PYTHONPATH=native/src python3 -m frico_native verify-board-layer \
  /path/to/private/pico4-board-layer \
  --bundle /path/to/private/pico4-native-bundle \
  --expected-manifest-sha256 <HEX64>
```

### PICO-only OpenVR driver in the combined ext4 and optional board layer

Use the [pinned production plugin](../xr/driver/OPENVR_LIFECYCLE.md) and
the `base/` from [Gamescope with GTK2 and IBus](../system/gamescope/README.md):

```bash
PYTHONPATH=native/src python3 -m frico_native build \
  --inputs-dir /work/inputs --base-dir /work/with-libraries/base \
  --assemble-rootfs --pico-only-driver /work/pico-only.so --output /work/native
PYTHONPATH=native/src python3 -m frico_native verify /work/native
PYTHONPATH=xr/session python3 -m frico_xr_session seed-user-config \
  --target-stage /work/native/target --base-root /work/with-libraries/base \
  --steam-client-env --output-dir /work/fresh-seed
```

`--pico-only-driver` also works with `tools/frico_dev.py native-build`. It
requires a clean assembly without `--allow-overlay-replace`. Frico checks the
exact stock and replacement ELF identities, then substitutes only
`/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` in the image.
`verify` checks the stock predecessor and final selection against the pins
and reads back all image files without needing the separate plugin input.
The target, default board-layer export and two-layer comparison still describe
the stock overlay. Older bundles carry no PICO-only verification claim.

To carry the same selection into the separate board layer, add `--pico-only`
to **both** `export-board-layer` and `verify-board-layer` above. This requires
a verified combined image built with `--pico-only-driver`. Export reads the
plugin from that image. The v1 index binds its exact path, mode, ownership,
size and digest under `/overlay`; the target overlay digest still identifies
the stock predecessor. The [read-only composition consumer](../vm/board-layer.md)
uses the independently supplied manifest pin to select the matching index
and verifies it against the bundle. No guest options or services change.

The separate private seed does not start services. These steps do not install
Steam, execute SteamVR, or establish physical tracking or game support.

The bundle manifest's statement about staging no privileged system units,
presets, PAM, SSH or autologin configuration applies to the **board overlay**
only. The base supplied through `--base-dir` can include
[stock PAM and systemd user-manager files](../system/gamescope/README.md#optional-stock-user-manager-files).
That optional extension creates no account and enables no login or service.

A build reports its suggested next command in the text output and in the JSON
`system_handoff_interface`. With no base or with a blocked, incomplete,
conflicting, or review-only base, keep the overlays separate and use
`compare-base`. Exit `0` means the comparison ran successfully; check
`merge_plan.separate_overlay_review_status`, the blockers and conflicts, and
`suitable_for_frico_system_clean_assembly` for the actual verdict.

With [`--firmware-stage DIR`](firmware-stage.md), `compare-base` checks the
separate private firmware staging output read-only. It neither merges firmware
nor verifies a live device.

With [`--check-steam-session`](steam-session.md), `compare-base` checks the
offline Steam Frame user target against the proposed overlay and emits a
redacted static launch report. It does not start the session.

For a clean eligible subset with no reported conflicts, the handoff shows
`frico_native build --assemble-rootfs` with the same inputs and opt-ins. Supply
a new private output directory outside the repository. The native builder
checks the base again and refuses file replacement without explicit approval.

## Opt-In Native Integrations (Disabled by Default)

Leaving all opt-in flags off preserves the default bundle layout and `target/overlay` tree digest unchanged. Every opt-in verifies real kernel/DTB, target, and base prerequisites rather than letting a manifest claim activation, and refuses unsafe combinations cleanly.

- **`--include-manager-profile`:** Stages the verified identity-only `steamos-manager` PICO 4 TOML profile in a separate `manager-profile/` overlay without running `steamos-manager` or enabling hardware tuning. Refuses unsorted DTB profile shadowing against `--base-dir`.
- **`--include-standalone-session`:** Stages `frico_target`'s guarded, **disabled-by-default** unprivileged Monado+Basalt user unit (`/usr/lib/systemd/user/frico-pico4-monado.service`, no `[Install]`, `Restart=no`, `NoNewPrivileges=yes`) and static AArch64 Rust preflight launcher (`/usr/libexec/frico/pico4-monado-standalone`, staged from `FRICO_STANDALONE_SESSION_BIN`; see [../target/docs/pico4-standalone-rust.md](../target/docs/pico4-standalone-rust.md)) after verifying kernel/DTB thermal, PM8150B JEITA, USB-C PD, GD32 fan UART, panel, and `pico4-power` helper prerequisites (`reports/power-prereqs.json`). Staged without `--base-dir`, it remains valid and clearly not launch-ready (`base_prerequisites_verified: false`). With `--base-dir`, requires verified AArch64 Mesa Turnip ICD, OpenXR loader, Basalt sonames, confined executable AArch64 `/usr/bin/systemctl` (used by the Rust launcher on the native board), and confined executable AArch64 `/usr/bin/python3` (following normal in-tree symlinks such as `python3 -> python3.13`) and `/usr/bin/env` (required by the staged `pico4-power` cooling/battery protection scripts `/usr/bin/pico4-fan` (`#!/usr/bin/env python3`) and `/usr/libexec/pico4/battery-guard` (`#!/usr/bin/python3`), even though the Rust launcher itself needs no Python), refuses pre-enabled unit links or unsafe `50-pico4-power-key.conf` overrides, and reports firmware, calibration, DRM panel probe, and live `pico4-fan`/`battery-guard` daemon prerequisites.
- **`--include-wifi`:** Stages the separate MIT NetworkManager backend drop-in (`etc/NetworkManager/conf.d/45-frico-pico4-wifi-backend.conf` setting `[device] wifi.backend=iwd`) under `wifi-overlay/` while preserving all stock files untouched and enabling zero auto-connect or services (`reports/wifi-check.json`). Verifies QCA6390 kernel/DTB enablement, staged `pico4-base` Wi-Fi/`systemd.link` configs, and (with `--base-dir`) real executable AArch64 `NetworkManager` and `iwd` daemons (never satisfied by CLI clients), effective NetworkManager precedence, `10-pico4-wlan.link` precedence, and BlueZ config compatibility. Live hardware still requires owner-supplied QCA6390 firmware, `/mnt/vendor/persist` MACs, and post-mount driver rebind (`ath11k_pci`/`hci_qca` are built-in `=y`).
- **`--include-audio` (requires `--base-dir`):** Stages a separate non-destructive `SPA_PLUGIN_DIR` overlay under `audio-overlay/` (`usr/lib/overpressure-spa-0.2/alsa/libspa-alsa.so` plus scoped user-service drop-ins for existing PipeWire/WirePlumber units only) via `system/audio`, leaving stock `/usr/lib/spa-0.2/alsa/libspa-alsa.so` untouched and installing zero services or Pacman hooks (`reports/audio-integration.json`). Refuses incompatible (non-`1:1.6.8`), incomplete, or non-pristine bases. Live headset audio still requires ADSP firmware (`adsp.mdt`), device-owned ACDB/SAMI calibration blobs, and `hexagonrpcd`/`pico4-audiocal` runtime provisioning.

## Standalone Read-Only Board Layer (`export-board-layer` / `verify-board-layer`)

`export-board-layer` verifies a native bundle against current production pins, rejects historical, legacy, or missing DSP/standalone helpers and cross-overlay collisions, and writes a fresh private (`0700`) directory containing three path-free `0600` files:

```text
<BOARD_LAYER_OUT>/                     (0700, fresh path outside repository)
├── board-layer.ext4                   (0600; journal-free deterministic ext4 with files under /overlay/)
├── board-layer.index                  (0600; canonical LF-terminated inventory under /overlay/)
└── board-layer.manifest.json          (0600; path-free deterministic metadata; not authentication)
```

`board-layer.ext4` contains only an empty `/lost+found` (`0700`, `0:0`) and `/overlay` (`0755`, `0:0`) holding the bundle's curated `target/overlay/` plus whichever verified opt-in overlays (`manager-profile`, `wifi-overlay`, `audio-overlay`) the bundle includes. It excludes the base OS, kernel, DTB, firmware, runtime mountpoints, usr-merge aliases, extended attributes, hardlinks, and service activation links.

`verify-board-layer` checks the export read-only against `--bundle` (and optional `--expected-manifest-sha256` / `--expected-image-sha256` pins): it verifies the bundle independently, recomputes `board-layer.index` and the VFS tree identity from the bundle's overlays, validates `board-layer.manifest.json`, and runs `e2fsck -fn` plus exhaustive `debugfs` byte, directory, ownership, link-count, and extended-attribute audits on `board-layer.ext4`.

## Output Layout

```text
<OUT>/                                 (0700, fresh path outside repository)
├── board/                             (0700; verified Image.gz, .dtb, config, version, 0600)
├── target/                            (0700; frico_target stage + overlay/)
├── manager-profile/                   (0700; opt-in --include-manager-profile, 0755/0644 overlay/)
├── wifi-overlay/                      (0700; opt-in --include-wifi, 0755/0644 overlay/)
├── audio-overlay/                     (0700; opt-in --include-audio, SPA_PLUGIN_DIR overlay + manifest)
├── reports/                           (0700; board/kernel/DTB/target and opt-in/base JSON reports)
├── rootfs/                            (0700; opt-in --assemble-rootfs verified ext4 + manifest)
└── manifest.json                      (0600; provenance, digests, prerequisites, omissions, boundaries)
```

## Safety Assumptions & Limits

- **Private output & no concurrent modifications:** `--output` must be a new path outside the repository without symlink ancestors and is created `0700`. Do not modify input, base, or bundle trees concurrently while `build`, `compare-base`, or `verify` runs.
- **Clean user-supplied base assumptions & separated review vs. subset ext4 eligibility:** `--base-dir` is read strictly read-only and root-confined (no binaries, daemons, or services are executed; host system paths, user homes, symlink ancestors, and live `/proc`/`/sys` trees are refused). `reports/merge-plan.json` separates **read-only PICO 4 overlay review** (`suitable_for_separate_overlay_review`, `base_compatibility_blockers`) from **rootless `frico_system` subset ext4 assembly eligibility** (`suitable_for_frico_system_*`, `rootless_ext4_assembly_blockers`, aggregated in `hard_blockers` for fail-closed assembly). Wrong architecture/Steam Deck OS, missing verified AArch64 ELF loader/`libc`/init, VM/QEMU mock/smoke/Lavapipe/synthetic-ID contamination, `/home` personal data, escaping symlinks, special nodes, usr-merge violations, structural type collisions, ambiguous `steamos-manager` shadowing, failed opt-in checks, and capped/incomplete tree scans (`MAX_BASE_ENTRIES`, reported as inconclusive with no unanswered paths approved as clean additions) disqualify overlay review and assembly alike. Assembly-only findings typical of full owner-supplied Steam Frame OS trees — setuid/setgid entries, mixed host UID/GID ownership, bounded sampled `x86`/`x86_64` binaries alongside verified native AArch64 ELFs, and exceeding `frico_system` default `ResourceLimits` (entries, estimated `lstat`-summed regular bytes, or largest file) — still refuse rootless subset ext4 assembly without disqualifying read-only separate overlay review. Read-only overlay review never implies permission to overwrite owner files and does not verify bootability or runtime execution.
- **Separate overlays & verified comparison:** Per-file conflicts and runtime checks (OpenXR precedence, Valve foveation layer, PipeWire `1:1.6.8` ABI, Basalt sonames, NetworkManager/`systemd.link`/BlueZ compatibility, `steamos-manager` unsorted profile shadowing) are recorded in `reports/merge-plan.json`. Prefer keeping separate overlays over replacing base files; `compare-base` verifies the bundle against production pins before reading overlay manifests or comparing against `--base-dir`.
- **Boot & rollback limits:** Bundles are non-flashable (`boot_ready: false`, `flashable_image: false`). The [streamed RAM trial](../docs/pico4-stock-restore.md#graphical-login-from-ram) reached graphical login on a physical PICO 4. Visible rendering, tracking, radio operation, audio playback and sustained thermal/battery behavior remain unverified. The [RAM-only diagnostic](../bringup/README.md) is separate. A recorded already-unlocked state does not establish a Linux handoff, and offline recovery evidence does not demonstrate stock OS rollback.

## Offline Tests

Run via the maintained developer runner (provisions host `frico-rs` and pinned ARM64 fixtures offline in temporary scratch; see [../docs/python-tooling.md](../docs/python-tooling.md#offline-aarch64-fixtures)):

```bash
make test EXTRA_ARGS='--suite native'
```

Direct `unittest` discovery requires paired `frico-rs` (`FRICO_RS_BIN` or `<Python sys.prefix>/bin/frico-rs`), `FRICO_DSP_RUNTIME_BIN`, `FRICO_XR_IDENTITY_BIN`, and `FRICO_STANDALONE_SESSION_BIN`:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=native/src:native/tests python3 -m unittest discover -s native/tests -v
```

Set `FRICO_PICO_DRIVER_FIXTURE` to a private directory containing `archives/`
(the flat native inputs), `client/base/` (the FOSS Gamescope + GTK2/IBus
composition), and `pico-only.so` to include the real combined-image test.
