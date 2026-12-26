# PICO 4 (`A8110` / `phoenix`) Linux Board Enablement Reference

This reference documents primary-source hardware findings, Devicetree and Kconfig constraints, recovery and rollback limits, and Linux 7.2 `CONFIG_RUST` gates for porting native Steam Frame OS (`linux-valve` 7.2, ARM64) to standard consumer PICO 4 hardware.

Frico does not claim a completed boot on physical PICO 4 hardware. Published specifications and community hardware observations are separated below from per-unit unknowns and offline build/audit checks.

## 1. Sources and Provenance

| Source | License | Reference | Key Facts |
|---|---|---|---|
| PICO 4 Official Specs | Proprietary hardware | https://www.picoxr.com/global/products/pico4/specs | Standard consumer PICO 4 (distinct from Pro / Enterprise / Ultra): Snapdragon XR2 Gen 1 class SoC, 8 GB RAM, 128/256 GB storage, dual 2.56" 2160×2160 LCD panels (72/90 Hz), 4 monochrome SLAM cameras + color passthrough, Wi-Fi 6, BT 5.1, 5300 mAh battery. |
| Community Board DTS (`overpressure/linux` `phoenix/7.2`, tag `phoenix/7.2-15`) | Kernel `GPL-2.0-only`; `sm8250-pico4-phoenix.dts` `BSD-3-Clause`; `*-dtbo-sink.dtsi` and `*-panel.dtsi` `GPL-2.0-only`; docs `Unlicense` | https://github.com/overpressure/linux/commit/dc26a086d9744a3fbc6f0adedd0927ea4422a67f and https://docs.overpressure.org/phoenix/docs/internals/kernel/ | Documents an `A8110` (`phoenix`, `LPDDR4X`) unit: `SXR2130P` / `SM8250` v2.1 (`qcom,msm-id = <356 0x20001>`, ABL `kona MTP` overlay `board-id = 0x10008`), `PM8150`/`PM8150B`/`PM8150L` (no `PM8009`), 2× Sharp `LS026B3SA` DSI panels, 4× `OV7251` + 1× `IMX471`, `ICM-42688` IMU on SLPI, `nRF52832` (`SPI19`), `GD32` MCU (`UART1`), `QCA6390` Wi-Fi/BT, 2× `WSA8810` + `WCD9380` SoundWire audio. Stock observations (`4.19.81-perf+`, `CONFIG_MODULE_SIG_FORCE=y`, 7 DTBs) apply to inspected PICO OS 5.13.7/5.13.8 images only. |
| ByteDance GPL Release (`bytedance/phoenix-kernel`) | `GPL-2.0` | https://github.com/bytedance/phoenix-kernel | Incomplete for production PICO 4: Linux `4.19.81` Android 10 Qualcomm `kona` tree with generic `kona-mtp*`/`kona-xr*` overlays and `IMX476`/`ws2` flags, lacking the production `A8110` board DTS and `LS026B3SA` / `OV7251` / `IMX471` drivers. |
| Mainline Linux (`torvalds/linux`) | `GPL-2.0` | https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/qcom/Makefile | Full SM8250 SoC support (`sm8250.dtsi`, `pm8150*.dtsi`, `drm/msm` Adreno 650, `qcom_q6v5_pas`, `fastrpc`, `qrtr-smd`, `ath11k_pci`, `hci_qca`, `snd-soc-sm8250`, `wsa881x`, `wcd938x-sdw`, `qcom-camss`, `qcom-venus`, `dwc3-qcom`, `fsa4480`, `pm8150b_typec`, `ramoops`, `spidev`, `geni-uart`). No PICO 4 board DTS exists upstream. |
| Valve `linux-valve` 7.2 (`valve/7.2`) | `GPL-2.0` | https://github.com/overpressure/linux/commit/e5fd177675905f750853ad88149ed44b5a0aca87 and https://github.com/overpressure/linux/commit/206339c3d05fb29250fbb7eb2c430d8e8e5e2cbb | Valve's Steam Frame kernel package is `linux-72-deckard` `7.2.0` (`sm8650-7.2`, shipped on `archlinux-deckard-hotfixes/release/0.3.x`, carrying SteamOS 3 branding). `phoenix/7.2-15` merges onto Valve merge-base `e5fd177675905f750853ad88149ed44b5a0aca87` (while `valve/7.2` also has later commit `206339c3d05fb29250fbb7eb2c430d8e8e5e2cbb`). Valve's `gabe_defconfig` targets SM8650 (Adreno 750, `ath12k`, `iris` video, planar CAC) with GCC (`CONFIG_RUST` unset), leaving SM8250 options, `ath11k`, `venus`, and `snd-soc-sm8250` disabled. |

## 2. Documented Boot, Recovery, and Rollback Limits

From official public PICO documentation:

- Stock Android Recovery / Factory Reset: power off, hold Volume Up + Power until the Android icon appears, then hold Power and tap Volume Up for `Wipe Data/Factory Reset` or `Reboot System Now` (https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings).
- Online and offline system upgrade (`dload`): placing an official signed PICO OS `.zip` in `/dload` and choosing Settings -> System Update -> Offline Update checks versions and installs only a newer official release (https://www.picoxr.com/global/support/faq/system-upgrade and https://developer-cn.picoxr.com/en/document/unity/offline-upgrade-device-system-version/).
- No documented consumer rollback or bootloader unlock: official downloads (https://www.picoxr.com/global/software/pico-os) publish only the latest release. The cited developer documentation (https://developer.picoxr.com/document/unity/set-up-the-development-environment/) covers ADB and OpenXR app development; it does not establish an unlock or rollback procedure.

On a locked retail PICO 4, starting a custom kernel or DTB still requires an owner-authorized boot path. Frico provides no unlock, bypass, or flashing procedure.

For a coherent [sanitized probe](../../docs/pico4-recovery-evidence.md), the assessor can report that a standard PICO 4 is already unlocked; no further unlock is needed. The OEM eligibility flag does not establish that state. [RAM-only diagnostics](../../bringup/README.md#ram-only-diagnostic) require independent verification of an owner-authorized Linux startup path that does not write to stock storage. Installation also requires separate verified evidence that the stock OS can be restored; the documented factory reset, official updates, and matching files do not establish that capability.

## 3. Offline DTB Compilation, Sandboxed Kbuild, and Evidence Boundaries

### Build Architecture

- Standalone DTB build (`frico_board build-dtb`): compiles `sm8250-pico4-phoenix.dts` from an explicitly supplied local kernel tree with `cpp` and `dtc` using Linux 7.2 `scripts/Makefile.dtbs` flags and without `-@` so `sm8250-pico4-phoenix-dtbo-sink.dtsi`'s explicit `/__symbols__` table is preserved.
- Sandboxed ARM64 Kbuild (`frico_board build-kernel`): runs `make ARCH=arm64 LLVM=1` inside an unprivileged, networkless `bwrap --unshare-all --clearenv` sandbox binding only `/usr` (read-only), `/etc/ssl/openssl.cnf` (read-only), the local kernel tree (`/src`, read-only), fixed read-only config inputs (`/frico-inputs/*.config`), and a fresh private empty `O=/build` directory (`0700`, outside source/input paths, no symlinks), with no `/home` mount.
- Configuration and output verification: starts from `arch/arm64/configs/gabe_defconfig`, requires `arch/arm64/configs/pico4.config` (or explicit `--fragment` paths), runs Kbuild `olddefconfig`, fails if any requested fragment symbol is dropped or overridden, preserves upstream security defaults (`CONFIG_SECURITY_APPARMOR`, `CONFIG_SECURITY_YAMA`, `CONFIG_SECURITY_LOCKDOWN_LSM`, `CONFIG_SECURITY_LANDLOCK`, `CONFIG_MODULE_SIG`, `CONFIG_MODULE_SIG_ALL`), sets `JOBS=1` for deterministic `pahole` BTF encoding, and verifies ARM64 LE 4K `Image`/`Image.gz` headers (`magic = 0x644d5241`), ELF64 `EM_AARCH64` `.ko` modules in `modules.order`, and compiled `.dtb` alignment.
- Ephemeral signing keys: Kbuild's default `CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"` generates a temporary key inside `--build-dir`. Keep `--build-dir` private, untracked, and dispose of it after use.
- Sandbox `rustavailable` visibility: inside the no-`/home` sandbox, `make LLVM=1 ARCH=arm64 rustavailable` inspects only `/usr/bin` and cannot see `~/.rustup` or `~/.cargo/bin`. Missing system `bindgen` or `rustc` is a host tooling condition, not a kernel or hardware blocker.

### Evidence Boundaries

- Raw `.dts` vs. compiled `.dtb`: auditing a raw `.dts` checks source text only (`#include` files are not expanded). Auditing a compiled `.dtb` validates the flattened tree, symbols, reserved-memory map, aliases, and panel payloads, but still does not prove physical boot.
- Fragments vs. resolved `.config`: `board/configs/*.fragment` files are configuration requests. Only a Kbuild-resolved `.config` resolves `depends on`/`select` dependencies and toolchain probes.

## 4. Platform Bring-Up Hazards and Subsystem Matrix

### Critical Bring-Up Hazards

1. ABL `dtbo` / `recovery_dtbo` overlay collision: Qualcomm's ABL applies PICO 4's `kona MTP` overlay (`board-id = 0x10008`, 635 fragments targeting 222 downstream labels). Colliding labels (`spmi_bus`, `tlmm`, `soc`, `pdc`, `intc`) must resolve under `/pico4-dtbo-sink`. `safely_sunk_hits` records only fixups whose symbol paths equal that node or descend from it.

   [Phoenix Linux](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/of/fdt.c#L1287-L1330) replaces each present root `compatible` and `model` independently from its `pico4,` counterpart. The board audit checks the ordered compatible list and model against the base even without an overlay. Contradictory backups block alignment. `has_backup_root_identity` requires both matching nonempty pairs; `identity_verified` describes the primary base identifiers only.

   `root_properties_overwritten` lists direct property names in literal `target-path = "/"` fragment payloads or source `&{/}` blocks. The overlay container's own properties are metadata. `root_identity_writes_with_matching_backup` identifies covered keys. Unprotected identity writes and writes to saved keys block alignment. Other root writes, including Qualcomm selection IDs, raise a warning. The audit does not apply overlays, resolve phandle targets, expand source includes, or establish the safety of other paths. Use compiled inputs to check effective properties.
2. Reserved-memory carve-outs: PICO 4's `adsp.mdt` requires 40 MiB at `0x8a100000` (`0x2800000`, vs. mainline `sm8250.dtsi`'s 29 MiB), shifting `spss_region` (`0x8c900000`, 1 MiB) and `cdsp_secure_region` (`0x8ca00000`, 70 MiB). Audio FastRPC also requires an `adsp-rpc-heap` node (`compatible = "shared-dma-pool"`, `reusable`, `>= 12 MiB`); unrelated `shared-dma-pool` nodes do not satisfy this requirement.
3. PMIC and audio codec differences from `sm8250-mtp.dts`: `sm8250-pico4-phoenix.dts` omits `PM8009` and declares two `WSA8810` amplifiers (`sdw10217201000`) plus `WCD9380` (`sdw20217010d00`).
4. Valve `linux-valve` 7.2 deltas: pass `msm.dpu_use_planar_cac=0` on the kernel command line (otherwise Steam Frame planar CAC reserves 6 of 8 SSPPs) and disable `CONFIG_VIDEO_QCOM_IRIS` so mainline `VIDEO_QCOM_VENUS` binds SM8250 video codecs.

### Subsystem Driver, Firmware, and Userspace Matrix

| Subsystem | Hardware (`sm8250-pico4-phoenix.dts`) | Linux 7.2 Driver Path | Device-Owned Firmware (Not Redistributed) | New Frico Kernel Module? |
|---|---|---|---|---|
| Core SoC / UFS / PMICs / Reset | `SXR2130P` (`SM8250` v2.1), `PM8150`/`B`/`L` | Mainline `sm8250` pinctrl, interconnects, UFS, QFPROM, `qcom-pon`, `qcom,pshold` | None | No |
| GPU & Rendering | Adreno 650 | Mainline `drm/msm` + Mesa Turnip (Vulkan) & Zink (OpenGL) | `a650_gmu.bin`, `a650_sqe.fw`, `a650_zap.mdt/.b00-.b02` | No (upstream + SM8250 preemption/DPU 6.0 refresh patches) |
| Dual VR Panels | 2× Sharp `LS026B3SA` 2160×2160 MIPI-DSI (DSC 4×540×16, 72/90 Hz) | Existing community GPL-2.0 driver (`pico,phoenix-ls026b3sa`) | Panel `on`/`off` sequence + DSC PPS from device DTBO | Only if replacing community driver (blocked in Rust 7.2) |
| Head IMU / Mag / Proximity | TDK `ICM-42688`, `AK0991x` on SLPI DSP | Mainline `qcom_q6v5_pas` + `fastrpc` + `qrtr-smd`; userspace `hexagonrpcd` + QMI SNS (`0x190`) | `slpi.mdt` + device sensor registry/config | No (userspace) |
| SLAM Tracking Cameras | 4× OmniVision `OV7251` (640×481 RAW10 mono) | Mainline `qcom-camss` (+ HW SOF patch) + existing community driver (`pico,phoenix-ov7251`) | None | Only if replacing community driver (blocked in Rust 7.2) |
| RGB Passthrough Camera | Sony `IMX471` on `CCI0 I2C0` | Mainline `qcom-camss` + existing community driver (`pico,phoenix-imx471`) | Register table from device `vendor` camera module | Only if replacing community driver (blocked in Rust 7.2) |
| 6DoF Controllers & Sync Station | `nRF52832` on `SPI19` + SLPI `ble_mcu` | Mainline `linux,spidev` (`/dev/spidev0.0`) + `regulator-output` + SLPI QRTR | Optical models/calibration from device | No (userspace) |
| IPD Motor, Fan & Backlight | `GD32` MCU on `UART1` (`115200 8N1`) | Mainline `qcom,geni-uart` (`/dev/ttyHS1`) | None | No (userspace) |
| Wi-Fi 6 & Bluetooth 5.1 | Qualcomm `QCA6390` (PCIe0 Wi-Fi, UART6 BT; 2.4/5 GHz ceiling) | Mainline `ath11k` / `ath11k_pci` + `pci-pwrctrl-pwrseq` + `hci_qca` | `amss20.bin`, `m3.bin`, `bdwlanq.elf`, `htbtfw20.tlv`, `htnv20.bin` | No |
| Audio | ADSP APR + SoundWire 2× `WSA8810` + `WCD9380` | Mainline `snd-soc-sm8250`, `wsa881x`, `wcd938x-sdw`, `pinctrl-sm8250-lpass-lpi` + community `q6calibration-pico4` | `adsp.mdt` + device audio calibration DB (`audio-calibration.bin`) | No for base card; community GPL glue exists for SAMI |
| Battery & Charging | `PM8150B` fuel gauge / JEITA charger + USB PD (5V/9V) | Mainline `pm8150b_typec` + existing community driver (`pico,phoenix-pm8150b-battery`) | None | Only if replacing community driver (blocked in Rust 7.2) |
| USB-C / DisplayPort / Video Codec | `DWC3`, `PM8150B Type-C`, `FSA4480` (`i2c15@42`), `mdss_dp`, `Venus` | Mainline `dwc3-qcom`, `typec-mux-fsa4480`, `gpio-sbu-mux`, `video-qcom-venus` | `venus.mdt` | No |

## 5. Rust Kernel Module Policy, Linux 7.2 Gaps, and Licensing

### Policy Scope

Existing upstream Linux and community GPL-2.0 drivers may be used directly in a kernel build under their upstream licenses. Frico's Rust requirement applies strictly to newly authored Frico kernel modules; see [docs/kernel-rust-policy.md](../../docs/kernel-rust-policy.md).

### Linux 7.2 ARM64 `CONFIG_RUST` Gates and Missing Abstractions

Linux 7.2 `arm64` Little Endian is Maintained for Rust (https://docs.kernel.org/7.2/rust/arch-support.html); `CONFIG_CPU_BIG_ENDIAN=y` is unsupported. Loadable Rust modules require `CONFIG_MODULES=y`, `CONFIG_HAVE_RUST=y`, `CONFIG_RUST=y`, a verified `rustc`/`rust-src`/`bindgen` toolchain (`make LLVM=1 ARCH=arm64 rustavailable`, https://docs.kernel.org/7.2/rust/quick-start.html), and all Linux 7.2 `init/Kconfig` `config RUST` gates:

- `!MODVERSIONS || GENDWARFKSYMS`
- `!DEBUG_INFO_BTF || (PAHOLE_HAS_LANG_EXCLUDE && !LTO)`
- `!GCC_PLUGIN_RANDSTRUCT && !RANDSTRUCT`
- `!CFI || HAVE_CFI_ICALL_NORMALIZE_INTEGERS_RUSTC`
- `!KASAN || CC_IS_CLANG`

When `CONFIG_MODULE_SIG_FORCE=y` is enabled, any loadable module must be signed with a key trusted by the kernel keyring; do not weaken module signature enforcement.

In `valve/7.2` `rust/kernel/lib.rs` and `rust/kernel/drm/`, core bindings (`platform`, `i2c`, `pci`, `usb`, `clk`, `regulator`, `pwm`, `dma`, `iommu`, `firmware`, `miscdevice`, `workqueue`, core `drm`) are present, while all five PICO 4 board drivers require subsystem abstractions absent in Linux 7.2:

1. `pico,phoenix-ls026b3sa`: missing `drm::panel`, `drm::mipi_dsi`, `drm::dsc`, `gpiod`, `backlight`.
2. `pico,phoenix-ov7251` and `pico,phoenix-imx471`: missing `media`/`v4l2_subdev`, `gpiod`.
3. `pico,phoenix-pm8150b-battery`: missing `power_supply`, `regmap`/`spmi`, `iio` (closest candidate for a future Rust driver once upstream adds `power_supply` and `regmap`).
4. `pico,phoenix-q6-calibration`: missing `sound`/`asoc`/`qdsp6` (`q6core`, `q6adm`).

### MIT vs. GPL-2.0 Boundary

Per Linux 7.2 licensing rules (https://docs.kernel.org/7.2/process/license-rules.html) and `COPYING`, the Linux kernel is `GPL-2.0-only` (with `Linux-syscall-note` for UAPI). Any newly authored Rust kernel module linking `EXPORT_SYMBOL_GPL` `kernel` crate bindings must live in a segregated GPL-2.0-compatible subtree (`SPDX-License-Identifier: GPL-2.0` or `GPL-2.0 OR MIT`, `module! { license: "GPL" | "Dual MIT/GPL" }`). Standalone host tooling, Kconfig fragments, board catalogs, test fixtures, and userspace services across the syscall boundary remain MIT-licensed.
