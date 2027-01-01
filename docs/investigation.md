# Frico Technical Investigation: Standard PICO 4 -> Steam Frame OS

This document distinguishes offline checks, physical observations and community reports for native **Steam Frame OS** on a **standard PICO 4** (`A8110` / `phoenix`).

On a standard PICO 4 with an engineering bootloader, the wearer confirmed that a [normal start from installed `boot`](pico4-stock-restore.md#normal-start-from-installed-boot) reached Steam setup. The [required update failed with error (2)](https://github.com/DeandreT/frico/issues/1504). [Exact stock rollback](https://github.com/DeandreT/frico/issues/7) remains unverified.

On an [earlier RAM boot](pico4-stock-restore.md#graphical-login-from-ram), Frico reached graphical login but both lens checks showed a dark display. On the [follow-up RAM boot](https://github.com/DeandreT/frico/issues/688#issuecomment-8129493024), the DSI display was disabled at every check despite panel detection, and Gamescope and Steam crashed repeatedly. An active graphical session and panel detection alone cannot confirm scanout or gameplay. [#688](https://github.com/DeandreT/frico/issues/688) tracks whether the crashes and dark display are related.

## 1. Primary & Community Technical Sources

| Source | Verifiable URL | Established Scope |
|---|---|---|
| Valve Steam Frame Store Page | https://store.steampowered.com/hardware/steamframe | Steam Frame hardware specs (Snapdragon 8 Gen 3, ARM64, 16 GB RAM, dual 2160×2160 LCD per eye, dual stereo speakers per side) and Valve's **SteamOS 3** (Arch-based) branding. |
| Valve SteamOS Download & EULA (Steam Frame) | https://store.steampowered.com/steamos/download/?ver=steamframe | Valve's EULA gate for the Steam Frame Steam Client Back-Up Image; references `https://gitlab.steamos.cloud/` and `https://steamdeck-packages.steamos.cloud/archlinux-mirror/`. |
| Valve Steam Support — SteamOS Installation & Repair | https://help.steampowered.com/en/faqs/view/65B4-2AA3-5F37-4227 | Official SteamOS installation, repair, and recovery documentation. |
| Valve Steam Subscriber Agreement | https://store.steampowered.com/subscriber_agreement/ | Legal terms governing Valve's proprietary Steam Client software. |
| PICO 4 Official Specifications | https://www.picoxr.com/global/products/pico4/specs | Standard PICO 4: Snapdragon XR2 Gen 1 (8-core ARM64, 2.84 GHz, 7 nm), 8 GB RAM, 128/256 GB storage, dual 2.56" 2160×2160 LCD (72/90 Hz), pancake lenses (105° FOV, 62–72 mm IPD), 6DoF tracking, dual stereo speakers + dual mics, Wi-Fi 6, BT 5.1, 5300 mAh battery, PICO OS 5.0 baseline. |
| PICO FCC Filings (`2A5NV`) | https://fccid.io/2A5NV | Standard PICO 4 FCC model `A8110` (`2A5NV-A8110`, 2022) vs. PICO 4 Ultra model `A9210` (`2A5NV-A9210`, 2024). |
| Stock PICO 4 `getprop` Reports | [ALVR #1816](https://github.com/alvr-org/ALVR/issues/1816), [Wolvic #673](https://github.com/Igalia/wolvic/issues/673) | Stock units report `ro.product.manufacturer=Pico`, `ro.product.model=A8110`, `ro.product.device=PICOA8110`, `ro.product.name=Phoenix_ovs` / `Phoenix_cn` / `Phoenix`, `ro.board.platform=kona`. Wolvic #673 shows PICO 4 Pro shares `A8110`/`PICOA8110`/`Phoenix`, so `A8110` alone cannot disambiguate Pro/Enterprise units. |
| PICO Developer Platform & Enterprise Portal | [developer.picoxr.com](https://developer.picoxr.com/), [business.picoxr.com](https://business.picoxr.com/), [picoxr/support](https://github.com/picoxr/support) | Public developer docs/tools cover XR app development and debugging on stock PICO OS; Enterprise management and B2B SDKs target Enterprise headsets (e.g., PICO 4 Enterprise), not standard retail consumer PICO 4. |
| PICO Consumer Support, OS Upgrades & Warranty | [support](https://www.picoxr.com/global/support), [system-upgrade](https://www.picoxr.com/global/support/faq/system-upgrade), [factory-reset](https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings), [pico-os](https://www.picoxr.com/global/software/pico-os), [warranty-policy](https://www.picoxr.com/global/support/warranty-policy) | Recovery reset wipes user data; online/offline upgrades check for a newer version within stock UI (`download` folder) and do not document an independent stock reinstall. Warranty §4.3 excludes damage caused by unauthorized dismantling/modification/repair, §4.5 warns repair can lose programs and data, and §4.6 limits warranty service to the region of purchase. |
| ByteDance `phoenix-kernel` | https://github.com/bytedance/phoenix-kernel | Published GPL-2.0 source baseline for `phoenix` on `SXR2130P` (Android 10, Linux `4.19.81`). Compliance source release only—provides no consumer unlock or custom-kernel boot guide and is not proof of any unit's live kernel. |
| Overpressure Kernel Pin (`kernel.json`) | https://raw.githubusercontent.com/overpressure/phoenix/main/kernel.json | Pins `overpressure/linux` `phoenix/7.2` (`phoenix/7.2-15`) to commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f` and publishes `sm8250-pico4-phoenix.dtb` SHA-256 (`d084fcac...66e69`). |
| Overpressure PICO 4 Internals Docs | [kernel/](https://docs.overpressure.org/phoenix/docs/internals/kernel/), [userspace/](https://docs.overpressure.org/phoenix/docs/internals/userspace/), [session/](https://docs.overpressure.org/phoenix/docs/internals/session/), [audio/](https://docs.overpressure.org/phoenix/docs/internals/audio/), [network/](https://docs.overpressure.org/phoenix/docs/internals/network/) | Community-reported PICO 4 results on `overpressure/linux` `phoenix/7.2` (display, Adreno 650 Turnip, cameras/SLPI IMU, Monado tracking with owner-supplied components, `ath11k` Wi-Fi, SoundWire/ADSP audio, userspace zram, SteamVR). **Unverified by Frico on physical hardware.** |
| Mesa Freedreno & Turnip Docs | https://docs.mesa3d.org/drivers/freedreno.html | Upstream open-source Freedreno (GL/GLES for Adreno 2xx–6xx) and Turnip (Vulkan 1.3 for Adreno 6xx). |
| Linux Kernel Docs — ARM64, Rust & Licensing | [booting](https://docs.kernel.org/arch/arm64/booting.html), [rust/quick-start](https://docs.kernel.org/rust/quick-start.html), [rust/arch-support](https://docs.kernel.org/rust/arch-support.html), [license-rules](https://docs.kernel.org/process/license-rules.html) | ARM64 `Image` effective memory `image_size` semantics, Maintained `arm64` LE Rust support (`CONFIG_RUST`, Linux ≥ 6.1), and GPL-2.0 kernel licensing rules. |
| Android Boot Image Header Spec | https://source.android.com/docs/core/architecture/bootloader/boot-image-header | Official `boot.img` v0–v4 layouts (v3/v4 `ramdisk_size` at byte 12; fixed 4096-byte pages). |

## 2. Valve Versioning Separation

Frico treats three Valve versioning layers separately rather than conflating them:

1. **Product branding:** Valve markets Steam Frame as **SteamOS 3** (Arch-based, ARM64).
2. **Userspace channels & recovery images:** Public Arch ARM64 repositories (`archlinux-deckard`, `archlinux-deckard-hotfixes`) and Collabora/Valve Holo Core `aarch64` preview use separate `0.x` / dated release streams (audited offline in [`steamframe/`](../steamframe/README.md)).
3. **Kernel snapshots:** Valve's ARM64 kernel trees (e.g., `linux-valve` 7.2 / `linux-72-deckard`) and community ports (`overpressure/linux` `phoenix/7.2` commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f`) are versioned independently of both SteamOS 3 branding and Deckard `0.x` userspace channels.

## 3. Technical Findings, Emulation Boundaries & Blockers

### 3.1 Device Identity (`A8110` / `phoenix`)
- Standard PICO 4 uses Qualcomm Snapdragon XR2 Gen 1 (`SXR2130P` / `SM8250`-class), FCC ID `2A5NV-A8110` (distinct from PICO 4 Ultra `A9210`).
- `frico probe --usb` reports properties from one device. PICO 4 Pro and Enterprise models share `A8110`/`Phoenix` identifiers, so those strings alone cannot identify the edition.

### 3.2 CPU Architecture & Userspace ISA
- Both PICO 4 (XR2 Gen 1, ARMv8.2-A) and Steam Frame (Snapdragon 8 Gen 3, ARMv9.2-A) are AArch64, but **AArch64 alone does not prove ISA or page-size compatibility**. Specific upstream binaries require offline ELF and rootfs audits ([`steamframe/`](../steamframe/README.md)).

### 3.3 Boot and recovery evidence
On PICO OS 5.13.8 the stock menu's START option returned to Android. Fastboot USB enumeration varied between visits. The [observations in #7](https://github.com/DeandreT/frico/issues/7) leave retail RAM boot and recovery after a hang open. The [assessor](pico4-recovery-evidence.md) reports Android lock signals and file coverage separately.

The following mechanisms address different tasks:
- **PICO developer app testing vs. OS boot:** [PICO Developer Platform](https://developer.picoxr.com/) tools and SDKs cover XR app debugging on stock PICO OS, not custom OS booting.
- **Enterprise tools:** [PICO Business](https://business.picoxr.com/) and [picoxr/support](https://github.com/picoxr/support) describe Enterprise products. Their procedures may differ from the retail consumer unit.
- **Factory reset and stock upgrades:** [Recovery factory reset](https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings) wipes user data on the installed OS, and [system upgrade](https://www.picoxr.com/global/support/faq/system-upgrade) checks for a newer version within working stock UI. Neither establishes an independent stock OS reinstall or downgrade.
- **Valve Steam Frame recovery & shared-file exports:** Valve's [Steam Frame recovery](https://store.steampowered.com/steamos/download/?ver=steamframe) applies only to Valve's `SM8650` headset, and Frico's partial [owner backup guide](pico4-backup.md) covers allowlisted shared media/documents only—not private app saves or full stock OS recovery.

See the [first-device procedure](first-device-procedure.md) for observation and the [boot and recovery guide](pico4-stock-restore.md) for protocol tests, temporary startup and persistent changes.

### 3.4 Kernel, Virtual Boot & Rust Licensing
- **Offline Kbuild & DTB (`board/`):** Sandboxed (`bwrap`) offline `LLVM=1` ARM64 Kbuild against a user-supplied `overpressure/linux` `phoenix/7.2` checkout (`dc26a086d9744a3fbc6f0adedd0927ea4422a67f`) compiles `Image`/`Image.gz`, all five existing community PICO 4 drivers (`CONFIG_DRM_PANEL_PICO4_LS026B3SA`, `CONFIG_VIDEO_PICO4_OV7251`, `CONFIG_VIDEO_PICO4_IMX471`, `CONFIG_BATTERY_PICO4_PM8150B`, and `q6calibration-pico4` under `CONFIG_SND_SOC_QDSP6_ROUTING`), and a `sm8250-pico4-phoenix.dtb` matching `kernel.json` byte-for-byte.
- **Isolated QEMU virtual boot (`vm/`):** Network-free QEMU `-machine virt` (synthetic DT) boots the published `phoenix/7.2-15` release in initramfs, standalone `ext4`, or joint `--root-mode ext4 --steamframe` mode (NVMe `ext4` + FOSS Steam Frame `systemd 257.7-2.2` PID 1 + curated `target/` overlay + mock OpenXR simulation, missing-runtime check, and real `libopenxr_monado.so` client-ABI negotiation). This proves host emulation only—not physical `SM8250` hardware boot or a VR-capable installation.
- **Clean SteamOS XR base + `target/` `ext4` (`system/base/`, `target/`, `system/`):** A clean, test-free ARM64 SteamOS XR base (`xr-extended`, omitting VM/test scripts and Lavapipe) assembled with the curated `target/` PICO 4 overlay into a verified offline `ext4` filesystem. Still **not** bootable or flashable on physical hardware.
- **Userspace graphics & headless Monado diagnostics (`graphics/`, `xr/`):** Offline guest checks verify the Steam Frame Mesa Turnip ICD (`deckard-mesa-linux-aarch64`) + Khronos loader ABI with 0 GPUs (no Adreno 650 rendering or scanout). Separately, in an isolated `bwrap` + `qemu-aarch64` sandbox, the genuine ARM64 `monado-service` completed a headless simulated OpenXR session with poses via the null compositor and CPU Lavapipe (`vulkan-swrast`). This is **not** a physical VR session or a rendered frame loop, and Lavapipe is emulation-only and must never remain dormant in a native target root.
- **Baselines vs. live state:** `bytedance/phoenix-kernel` (`4.19.81`) is a published source baseline only; live kernel version and `CONFIG_RUST` state remain unknown on unprobed hardware.
- **Rust boundary:** Existing upstream mainline and community GPL-2.0 C drivers do not require Rust. Rust (`CONFIG_RUST=y`, ARM64 LE, Linux ≥ 6.1) applies only to **newly written Frico kernel modules** ([docs/kernel-rust-policy.md](kernel-rust-policy.md)).

### 3.5 Community-Reported PICO 4 Subsystem Results
- **Display & GPU ([kernel/](https://docs.overpressure.org/phoenix/docs/internals/kernel/)):** Community reports dual 2160×2160 display scanout and Adreno 650 (`drm/msm` + Turnip) on `overpressure/linux` `phoenix/7.2` with ABL DTBO sink isolation.
- **Cameras, IMU, Tracking & SteamVR ([kernel/](https://docs.overpressure.org/phoenix/docs/internals/kernel/), [session/](https://docs.overpressure.org/phoenix/docs/internals/session/)):** Community reports SLPI IMU, CAMSS tracking cameras, Monado 6DoF tracking with owner-supplied components, and SteamVR/gamescope sessions.
- **Audio & Networking ([audio/](https://docs.overpressure.org/phoenix/docs/internals/audio/), [network/](https://docs.overpressure.org/phoenix/docs/internals/network/)):** Community reports SM8250 SoundWire/ADSP audio (with owner-supplied calibration and PipeWire suspend-capture workarounds), QCA6390 Wi-Fi (`ath11k` using owner-supplied firmware/board data), and USB networking.
- **Userspace & Memory ([userspace/](https://docs.overpressure.org/phoenix/docs/internals/userspace/)):** Community reports ARM64 SteamOS-compatible userspace with `zstd` zram tuning on PICO 4's 8 GB (~7.6 GiB usable) RAM compared to Steam Frame's 16 GB RAM.
- **Frico observations:** The physical RAM trial detected an MSM render node, a connected 4320×2160 display with 72 and 90 Hz modes, Adreno 650 Turnip Vulkan direct-display extensions and VKD3D prerequisites. Audio endpoints and service readiness do not establish playback, radio operation or tracking. Frico has not demonstrated visible scanout, SteamVR or gameplay.

## 4. Subproject tooling and open questions

| Area | Local offline tooling | Further investigation |
|---|---|---|
| Read-only USB probe | [first-device-procedure.md](first-device-procedure.md) (`frico probe --usb`) | Owner-authorized probe on a confirmed standard PICO 4 |
| Backup, bootloader & rollback | [Shared-file backup](pico4-backup.md), `frico backup`, `frico assess` | Loader behavior, data at risk and options for returning to stock |
| Kernel, DTB, Kconfig & Rust | [board/README.md](../board/README.md) (`frico_board`) | Repeatable startup on PICO 4 and firmware compatibility |
| Steam Frame channels, ELF & rootfs | [steamframe/README.md](../steamframe/README.md) (`frico_steamframe`) | Lawfully obtained user-supplied upstream OS artifacts |
| Rootless ARM64 `ext4`, clean base & subsystem audits | [system/README.md](../system/README.md), [system/base/README.md](../system/base/README.md), [system/audio/README.md](../system/audio/README.md), [system/network/README.md](../system/network/README.md), [system/power/README.md](../system/power/README.md) | Physical headset boot, vendor firmware, ADSP/SoundWire/ACDB calibration, QCA6390 radio/persist MACs, and physical fan/battery safety |
| Curated PICO 4 overlay & native bundle | [target/README.md](../target/README.md), [native/README.md](../native/README.md) | Firmware compatibility, per-unit calibration and physical startup |
| Isolated ARM64 QEMU boot (`ext4 --steamframe`) | [vm/README.md](../vm/README.md) (`make vm-boot` / `frico_vm`) | Physical `SM8250` hardware vs. QEMU `virt`; full Steam Frame OS & rendered XR stack |
| OpenXR, OpenVR, `driver_monado.so` & headless Monado diag | [xr/README.md](../xr/README.md), [xr/driver/README.md](../xr/driver/README.md) | Physical VR rendered frame loop, real 6DoF tracking/cameras/IMU, and hardware testing |
| Stereo Vulkan, DRM & Turnip ICD loader checks | [graphics/README.md](../graphics/README.md) (`frico-gfx-check`, `test-arm64-guest`) | Real Adreno 650 Mesa Turnip rendering & `drm/msm` dual-DSI scanout on PICO 4 |
