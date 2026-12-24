# Valve Steam Frame OS Analysis (Standard PICO 4 Target)

Primary-source analysis of Valve's Steam Frame OS (`deckard`, ARM64) and Collabora/Valve's Holo Core `aarch64` preview for Frico's standard consumer PICO 4 (`A8110` / `phoenix`, `SXR2130P` / `SM8250`) target.

> Public HTTP availability of Valve package repositories does not grant redistribution rights. Several publicly readable indexes host proprietary or Steam Subscriber Agreement (SSA)-restricted binaries alongside FOSS packages. Frico links only official Valve documentation and EULA gate pages and never bundles or mirrors upstream binaries or firmware.

## 1. Upstream Channels and License Boundaries

| Channel | Official URL | Access | Arch | License Boundary | Contents |
|---|---|---|---|---|---|
| SteamOS Install & Repair FAQ | https://help.steampowered.com/en/faqs/view/65B4-2AA3-5F37-4227 | Public | `x86_64` + `aarch64` | Documentation | Separates Deck/PC (`?ver=steamdeck`) from Steam Frame (`?ver=steamframe`). |
| Steam Frame Recovery EULA Gate | https://store.steampowered.com/steamos/download/?ver=steamframe | Public + EULA checkbox | `aarch64` | Mixed: FOSS OS + proprietary Steam Client Back-Up Image EULA / SSA | Personal-use recovery `.img.bz2` after accepting Valve's EULA; redistribution, modification, and bundling are prohibited. |
| Holo Packages Root | https://holo-packages.steamos.cloud/ | Auth-gated (`401`) | Mixed | Internal | Top-level mirror is internal; do not probe or bypass. |
| Holo Core `aarch64` Preview | https://holo-packages.steamos.cloud/holo-core-aarch64-preview/ | Public | `aarch64` | Per-package FOSS Arch snapshot | Collabora/Valve preview (`mash-20251118`..`mash-20251118.3`; `ID=holo-core`, `VARIANT_ID=aarch64-preview`): Arch `state` `97c0a0b47d15`, `core` + `extra`, `systemd 258.2`, `linux 6.17.8`, `mesa 25.2.7`, `gamescope 3.16.17`. No Steam Client or SteamVR. |
| Holo Core Preview Sources | https://gitlab.steamos.cloud/holo/holo-core-aarch64-preview | Public | `aarch64` | FOSS sources | CI bootstrap, `spec.yaml`, `missing.lst`, and Collabora overview (https://www.collabora.com/news-and-blog/news-and-events/building-an-arch-linux-aarch64-port-for-holo-core.html). |
| Steam Frame Arch Base (`archlinux-deckard`) | https://holo-packages.steamos.cloud/archlinux-deckard/archlinux/main/ | Public | `aarch64` | Mixed per-package (public HTTP != redistribution) | Referenced in `frame-public/frame-developer-tools` (`pacman/deckard-pacman-src`); dated `mash-*` and `main` ARM64 Arch base snapshots. |
| Steam Frame Hotfix Channels (`archlinux-deckard-hotfixes`) | https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/ | Public | `aarch64` | Mixed FOSS + legacy `custom`/unspecified + Proprietary/SSA | Steam Frame `0.x` channels: `release/0.3.x`, `0.4.x`, `0.5.x` (`systemd 257.7`, `linux-618-deckard` / `linux-72-deckard`), `0.6.x` (`systemd 262.1`, `linux-72-deckard`). Mixes open packages with proprietary/SSA packages (`deckard-steam-rel`, `deckard-steamvr-rel`, `steam`, `deckard-vulkan-layers-*`, `deckard-hw-support`, `deckard-fpga`, `deckard-boot-firmware`, `softapmanager`, `screenyhttp`) and legacy-tagged packages (`deckard-mesa-*` `custom` -> Mesa MIT in `LICENSE`, `linux-firmware-deckard` `custom`, `foxnet` missing license). |
| Steam Deck Mirror | https://steamdeck-packages.steamos.cloud/archlinux-mirror/ | Public | `x86_64` only | Mixed FOSS + Proprietary | SteamOS 3 `x86_64` branches (`core-*`, `holo-*`, `jupiter-*`) expose only `os/x86_64/`. Not usable on ARM64. |
| Steam Linux Runtime 4.0 (ARM64) | https://repo.steampowered.com/steamrt4/images/ | Public | `aarch64` + `x86_64` | Debian 13 `trixie` manifests | AppID `4185400` (`SteamLinuxRuntime_4-arm64.tar.xz`), container runtime for native ARM64 Steam titles and Proton 11+. |
| Valve Public GitLab (`holo`, `frame-public`) | https://gitlab.steamos.cloud/explore/projects | Public | `aarch64` + `x86_64` | Per-repo (MIT / GPL-3.0 / Apache-2.0 / Non-commercial CAD) | Includes `holo/steamos-manager` (MIT Rust), `frame-public/lepton` (MIT compat tool + GPL-3.0 AOSP image), `frame-public/frame-developer-tools`, `frame-public/android_hardware_waydroid`, `SteamHardware/SteamFrame`. Internal PKGBUILD repos (`deckard/deckardos/holo`, `potato/mash/*`) are private. |
| Steamworks Steam Frame Docs | https://partner.steamgames.com/doc/steamhardware/steamframe | Public | `aarch64` | Documentation | Standalone compatibility layers (Proton, FEX, Lepton), OpenXR/foveation/reprojection extensions, and `steamos@frame` debugging. |
| Steam Frame Release Notes | https://store.steampowered.com/news/app/4165890 | Public | `aarch64` | Documentation | Tracks Steam Frame's `0.x` release channel (`0.3.0`, `0.4.x`, `0.5`, `0.5.8`–`0.5.12` Beta). |

## 2. Release Channels, OS Branding, and Community References

Keep OS marketing/branding, upstream repository channels, preview snapshots, and community ports distinct:

1. Steam Deck OS (`x86_64`): marketed as SteamOS 3, served from `steamdeck-packages.steamos.cloud/archlinux-mirror/` (`os/x86_64/` only), AMD Van Gogh, `gamescope` directly on KMS/DRM.
2. Holo Core `aarch64` Preview (`ID=holo-core`, `VARIANT_ID=aarch64-preview`): `holo-core-aarch64-preview/mash-20251118.3` (`systemd 258.2`, `linux 6.17.8`, `mesa 25.2.7`). Base Arch `aarch64` technology preview without Steam Client, SteamVR, or Deckard session packages.
3. Steam Frame OS (`deckard`, `aarch64`) — `0.x` channels vs. SteamOS 3 branding:
   - `deckard-arch-hotfixes-release-0.3/filesystem` provides `ID=steamos`, `VERSION_CODENAME=holo`, and `/etc/steamos-release`, so Steam Frame images carry marketed SteamOS 3 / `holo` branding in release files while tracking Valve's `archlinux-deckard-hotfixes/release/0.x` channels.
   - `0.3.x`: OOBE recovery baseline and `deckard-arch-hotfixes-release-0.3` (`systemd 257.7`, `gamescope 3.16.x`, SteamVR).
   - `0.5.x`: `release/0.5.x` (`systemd 257.7-2.5`, `linux-618-deckard` and `linux-72-deckard`).
   - `0.6.x`: `release/0.6.x` staging (`systemd 262.1`, `linux-72-deckard`, `linux-api-headers 7.2.0`).
   - Neither `holo-core-aarch64-preview` nor `archlinux-deckard-hotfixes` publishes Pacman PGP signatures; under `SigLevel = Required DatabaseRequired`, unsigned packages cannot be installed without independent SHA-256 pinning and trust controls.
4. PICO 4 kernel and community port references (see [board/docs/enablement-report.md](../../board/docs/enablement-report.md)):
   - ByteDance GPL release (`bytedance/phoenix-kernel`): Linux `4.19.81` Android 10 Qualcomm `kona` tree with generic reference overlays and downstream KGSL; lacks production PICO 4 board DTS.
   - Mainline Linux (`torvalds/linux`): provides `sm8250.dtsi` SoC support, but no PICO 4 board DTS.
   - Overpressure community port (`overpressure/phoenix`, `overpressure/linux` `phoenix/7.2`, `overpressure/packages` commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`; docs at https://docs.overpressure.org/phoenix/docs/internals/userspace/, `session/`, `kernel/`): documents PICO 4 (`compatible = "pico,phoenix", "qcom,sm8250"`) bring-up on `linux-valve` 7.2, 4320×2160/90 Hz dual panels on Mesa Turnip (`drm/msm` direct mode + `pico4-swapchain-usage`), `systemd 257.7`, and SteamVR integration (`gamescope-session.target` + `overpressure-gamescope --backend openvr` + `deckard-steamvr-rel` + `pico4-session`) using `driver_monado`, `pico4-monado`, `pico4-basalt`/`pico4-slamd`, `pico4-vrlink`, and Lepton, resolving base packages from `holo-core-aarch64-preview/mash-20251118.3` and Steam Frame packages from `deckard-arch-hotfixes-release-0.3` with SHA-256 lockfiles (`packages.lock`). Frico has not independently verified that full stack on physical PICO 4 hardware and does not redistribute Valve or third-party binaries.

## 3. Common Misconceptions

| Misconception | Verified Fact | Primary Source |
|---|---|---|
| Steam Frame uses the `steamdeck-packages.steamos.cloud/archlinux-mirror/` SteamOS 3 mirror. | That mirror exposes only `os/x86_64/`. Steam Frame ARM64 packages live on `holo-core-aarch64-preview`, `archlinux-deckard`, and `archlinux-deckard-hotfixes/release/0.{3..6}.x`. | `steamdeck-packages.steamos.cloud/archlinux-mirror/` vs. `archlinux-deckard-hotfixes/release/` and Steam News App `4165890` |
| Steam Frame runs `gamescope-session` directly on KMS like Steam Deck. | On Steam Frame, `sddm` launches `deckard-steamvr-session`: SteamVR (`vrcompositor`) owns direct stereo HMD rendering and reprojection, while `gamescope --backend openvr` runs nested on top of SteamVR for Steam UI and 2D overlays. | `deckard-steamvr-session` metadata and `frame-public/frame-developer-tools/gamescope_helpers/run_gamescope_app_advanced.sh` |
| Valve's Steam Frame recovery image can be flashed onto a PICO 4. | Unbootable and unsafe: Steam Frame recovery uses UEFI/U-Boot GPT A/B (`deckard-uboot`, `steamos-efi`/`grub`, `rauc`) with SM8650 kernels (`linux-618/72-deckard`), `deckard-fpga`, and `linux-firmware-deckard`. Standard PICO 4 uses Qualcomm ABL Android boot flow and SM8250 hardware. | `archlinux-deckard-hotfixes`, [board/docs/enablement-report.md](../../board/docs/enablement-report.md) |
| Steam Frame userspace can run on a 4.19.81 downstream Android kernel. | `4.19.81` fails multiple kernel floors: `systemd v258` requires >= 5.4, `systemd v262.1` requires >= 5.10, `systemd v257` recommends >= 5.4, Lepton `binderctl` requires `binderfs` (5.0+), Mesa Turnip + SteamVR DRM lease require mainline `DRM_MSM` (not `kgsl`), and `CONFIG_RUST` requires >= 6.1. | Versioned `systemd` READMEs, `frame-public/lepton/compat_tool/liblepton/binderctl/src/main.rs` |
| PC VR streaming from PICO OS is equivalent to Steam Frame OS. | Streaming is only one Steam Frame feature; native Steam Frame OS requires ARM64 Linux, Turnip/Vulkan, on-headset SteamVR/OpenXR, and native/translated runtimes on a modern SM8250 kernel. | `partner.steamgames.com/doc/steamhardware/steamframe/compatibility` |

## 4. Technical Constraints and Upstream Schemas

### Version-Specific `systemd` Kernel Baselines

- `systemd v257` (Steam Frame `release/0.3.x` / `0.5.x`, `257.7`): minimum Linux 3.15, recommended Linux 5.4 ([`systemd/v257/README`](https://github.com/systemd/systemd/blob/v257/README)).
- `systemd v258` (Holo Core `aarch64` preview, `258.2`): minimum Linux 5.4, recommended Linux 5.7 ([`systemd/v258/README`](https://github.com/systemd/systemd/blob/v258/README)).
- `systemd v262.1` (Steam Frame `release/0.6.x`, `262.1`): minimum Linux 5.10, recommended Linux 5.14 ([`systemd/v262.1/README`](https://github.com/systemd/systemd/blob/v262.1/README)).

### `holo/steamos-manager` Device Schema (`hardware.rs`)

From [`holo/steamos-manager/steamos-manager/src/hardware.rs`](https://gitlab.steamos.cloud/holo/steamos-manager/-/blob/main/steamos-manager/src/hardware.rs):

- `DeviceConfig` uses `#[serde(default)]`: only `[[device]]` (`device: Vec<DeviceMatch>`) is required. All hardware tuning tables (`gpu_performance`, `performance_profile`, `tdp_limit`, `fan_speed`, `battery_charge_limit`, etc.) are `Option<...>` and must be omitted until verified on physical PICO 4 hardware.
- `DeviceMatch` fields: `dt: Option<DeviceTreeMatch>` (`compatible`, optional `present` / `matches`), `dmi: Option<DmiMatch>`, `device` (free-form snake_case identifier; upstream special-cases only `steam_deck`), `variant`, optional `friendly_name`, optional `oui`.
- `DeviceConfig::load()` scans only `/usr/share/steamos-manager/devices/*.toml` and matches `dt.compatible` against NUL-delimited entries in `/proc/device-tree/compatible`. Matching exact `"pico,phoenix"` avoids falsely matching arbitrary `"qcom,sm8250"` boards.

### CPU/ABI, Graphics, Compositor, and Runtime Constraints

- CPU/ABI: standard PICO 4 (`SXR2130P`/`SM8250`) and Steam Frame (`SM8650`) are both `aarch64` little-endian with 4 KiB pages (`CONFIG_ARM64_4K_PAGES=y`). Hint-space `.note.gnu.property` `BTI`/`PAC`/`GCS` instructions execute as NOPs on ARMv8.2-A without hardware enforcement. `FEX-Emu/FEX` documents ARMv8.0-A + `FEAT_FP` + `FEAT_CRC32` minimums (`HostFeatures.cpp` probes optional ARMv9.2-A features); actual FEX/Proton or VR workload performance and memory headroom on 8 GB PICO 4 hardware are unverified.
- Graphics and compositor: upstream Mesa Turnip supports Adreno 650 on mainline `DRM_MSM` (not downstream Android `kgsl`). SteamVR `vrcompositor` relies on DRM direct mode/lease, GPU preemption, and OpenXR (`XR_EXT_frame_synthesis`, `XR_FB_foveation*`). Standard PICO 4 lacks eye-tracking hardware (`XR_META_foveation_eye_tracked` and `XR_EXT_eye_gaze_interaction` unavailable).
- Lepton and SteamRT4: `frame-public/lepton` requires `CONFIG_USER_NS=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_ANDROID_BINDER_IPC=y`, and `CONFIG_ANDROID_BINDERFS=y` (`binderctl` calls `BINDER_CTL_ADD` on `/dev/binderfs/binder-control`), host Android Mesa libraries, and SteamVR's Android OpenXR runtime.
- Per-unit verification: `frico probe --usb` reads only allowlisted Android properties, selected `/proc` data, and Devicetree identifiers (such as model/OS/build metadata, ABI, memory total, and basic boot properties); it does not read a complete partition map, panel revision, or exact DRAM revision. Confirming exact DRAM revision, panel revision, full UFS partition layout, or storage details requires separate, explicitly authorized model-specific verification.

## 5. Capabilities and Remaining Blockers

### Available Offline in `steamframe/`

- Read-only auditors (`frico_steamframe`): `audit-repo` (Pacman sync/local DBs, conservative license classification, versioned `systemd` floors; `.db.tar.zst` requires Python 3.14+ `compression.zstd`), `audit-image` (bounded <= 4 MiB GPT CRC32 and layout audit), `audit-kernel` (Linux `.config` audit), `audit-elf` (ARMv8.2-A 4 KiB ABI and numeric `GLIBC_*` analyzer), and `audit-rootfs` (root-confined extracted rootfs audit; requires Python 3.11+ `tomllib` for TOML schema validation).
- Non-active staging (`stage-overlay` and `stage-steamos-manager-profile`): writes only into a fresh non-existent private directory using `O_NOFOLLOW`/`O_EXCL`, with `SigLevel = Required DatabaseRequired` and no inferred hardware tuning. A staged template skeleton is not a bootable OS.
- Isolated FOSS `systemd` PID 1 QEMU check (`run-systemd-vm`) and `steamos-manager` DTB/sandbox verification (`verify-steamos-manager-dtb`).

### Remaining Blockers Before Native Boot

1. Boot state, diagnostic startup, and stock restore: A coherent sanitized probe can show that a standard PICO 4 is already unlocked; no further unlock is needed. The OEM eligibility flag is separate and establishes neither boot state nor authorization. [RAM-only diagnostics](../../bringup/README.md#ram-only-diagnostic) still require an independently verified, owner-authorized Linux startup path that does not write to stock storage. Installation separately requires verified evidence that the stock OS can actually be restored. A USB probe, matching [recovery files](../../docs/pico4-recovery-evidence.md#interpret-the-outcome), a successful QEMU run, or a `boot.img` using synthetic addresses cannot prove either physical loader behavior or stock restore.
2. Per-unit hardware verification: confirm basic headset identity, OS/build metadata, and DT identifiers via read-only `frico probe --usb`; confirm exact DRAM revision, panel revision, and full UFS partition layout separately through authorized model-specific inspection.
3. Hardware validation of the full stack: Frico has not independently built or verified the full Overpressure community stack (Linux 7.2 board drivers, Turnip 4320×2160/90 Hz direct-mode scanout, and SteamVR/Monado/Basalt session) on physical PICO 4 hardware. Any newly authored Frico kernel module must be Rust under GPL-2.0.
4. Device-owned firmware: non-redistributable SoC, DSP, Wi-Fi/BT, camera, and audio calibration files must be sourced lawfully from the owner's headset.
5. Proprietary Valve software: Steam Client and SteamVR remain governed by Valve's EULA / Steam Subscriber Agreement and are not redistributed by Frico.
