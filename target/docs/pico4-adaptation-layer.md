# PICO 4 Target Adaptation Layer Reference

This document records the concrete upstream interfaces, curated FOSS package/file selections, licensing boundaries, runtime firmware paths, dependencies, conflicts, native session conditions, deliberate omissions, and required owner inputs for staging the PICO 4 (`A8110` / `phoenix`, `qcom,sm8250`) adaptation layer onto an ARM64 Steam Frame / Holo Core rootfs.

Primary references:
- Pin manifest: `https://raw.githubusercontent.com/overpressure/phoenix/main/userspace/packages.json` (`overpressure/packages` commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`, release `2026.12.6`, `SHA256SUMS` SHA-256 `f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8`)
- Internals documentation: `https://docs.overpressure.org/phoenix/docs/internals/{userspace,audio,network,session,cooling,distribution}/` and `https://docs.overpressure.org/packages/THIRD-PARTY/`
- Firmware symlink inventory: `https://raw.githubusercontent.com/overpressure/phoenix/main/userspace/stock-links.txt`
- Hardware/DTB catalog: [board/data/pico4_board_catalog.json](../../board/data/pico4_board_catalog.json)

---

## 1. Curated FOSS Packages & Licenses

Every staged file comes from a locally supplied `.pkg.tar.zst` archive independently verified against its release SHA-256 digest, filtered through a strict per-package allowlist and `frico_target.safety`'s fail-closed policy gate. Original Frico code in `target/` is MIT-licensed; staged upstream payloads retain their upstream licenses below.

| Package (Release `2026.12.6`) | Layer | Arch | License | Curated Paths Staged |
|---|---|---|---|---|
| `pico4-monado-25.1.0-41` | `overpressure-phoenix` | `aarch64` | `BSL-1.0` (profiles: `Unlicense`) | `/etc/openxr/1/active_runtime.json`, `/usr/share/openxr/1/openxr_monado.json`, `/usr/lib/libopenxr_monado.so`, `/usr/lib/libmonado.so*`, `/usr/bin/monado-{service,cli,ctl}`, `/usr/bin/pico4-{openxr-pose,openxr-display,cam,roomview}`, `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so`, `driver.vrdrivermanifest`, `/usr/share/steamvr-monado/resources/**`, `/usr/share/licenses/pico4-monado/BSL-1.0.txt` |
| `pico4-basalt-2.0.1-3` | `overpressure-phoenix` | `aarch64` | `BSD-3-Clause` | `/usr/lib/libbasalt.so*`, `/usr/share/pico4-basalt/pico4-vio.json`, `/usr/share/licenses/pico4-basalt/LICENSE` |
| `pico4-swapchain-usage-2026.12.6-1` | `overpressure-phoenix` | `aarch64` | `Unlicense` | `/usr/lib/libVkLayer_PICO4_swapchain_usage.so`, `/usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json` |
| `pico4-graphics-tests-2026.11.22-1` | `overpressure-phoenix` | `aarch64` | `Unlicense` | `/usr/bin/pico4-vulkan-test`, `/usr/share/pico4/graphics/{fullscreen.vert,quadrants.frag}.spv` |
| `pico4-session-2026.12.7-1` | `overpressure-phoenix` | `any` | `Unlicense` | `/usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings,frame-controller-remapping.json}`, `/usr/libexec/pico4/monado-service`, `/usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf`, `/usr/bin/displays_turn_off_drm_master` |
| `pico4-xr-2026.11.25-2` | `overpressure-phoenix` | `any` | `Unlicense` | `/etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf`, `/etc/udev/rules.d/60-persistent-v4l.rules` (empty override), `/usr/bin/pico4-{imu,lens,station}` |
| `pico4-audio-2026.12.10-1` | `overpressure-phoenix` | `any` | `Unlicense` | `/etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf`, `/etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf`, `/usr/share/alsa/ucm2/conf.d/sm8250/PICO4{,-HiFi}.conf`, `/usr/bin/pico4-audiocal`, `/usr/libexec/pico4/{samivolume,micmute}` |
| `overpressure-spa-alsa-1.6.8-1` | `overpressure-common` | `aarch64` | `LGPL-2.1-or-later` | `/usr/lib/overpressure-spa-alsa/libspa-alsa.so` (non-destructive; no ALPM hook) |
| `pico4-base-2026.12.4-1` | `overpressure-phoenix` | `any` | `Unlicense` | `/usr/lib/systemd/network/10-pico4-wlan.link`, `/etc/iwd/main.conf`, `/etc/NetworkManager/conf.d/50-pico4-wifi-{address,autoconnect}.conf`, `/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf`, `/usr/libexec/pico4/{wlan-address,bt-firmware,bt-address}`, `/usr/local/bin/vrdevice_path` |
| `pico4-power-2026.12.4-1` | `overpressure-phoenix` | `any` | `Unlicense` | `/usr/bin/pico4-fan`, `/usr/libexec/pico4/{battery-guard,powerkey,status-led}` |
| `sm8250-hexagonrpc-0.1-1` | `overpressure-sm8250` | `aarch64` | `GPL-3.0-or-later` | `/usr/bin/hexagonrpcd`, `/usr/lib/libhexagonrpc.so*`, `/usr/libexec/hexagonrpc/chrecd`, `/usr/share/licenses/sm8250-hexagonrpc/hexagonrpc.COPYING` |
| `sm8250-base-2026.11.25-1` | `overpressure-sm8250` | `any` | `Unlicense` | `/usr/libexec/sm8250/persist` |

### Copyleft Corresponding Source Pins (`2026.12.6` Release)

- `overpressure-spa-alsa` (`LGPL-2.1-or-later`): `overpressure-spa-alsa-1.6.8-1.src.tar.gz` — SHA-256 `c9c7e793da8340f4a58bad70dfc632d96559bdf80c33b3cff22c8a63fc5c3c30`
- `sm8250-hexagonrpc` (`GPL-3.0-or-later`): `sm8250-hexagonrpc-0.1-1.src.tar.gz` — SHA-256 `d476db464c6901a2b7f2236fadf136f131fee8ea7dfd99bc193c6d3f223fd491`

---

## 2. Deliberately Omitted Packages & Files

The following upstream items are intentionally excluded by both per-package allowlists and `frico_target.safety`:

1. **Authentication, accounts, autologin, and SSH:**
   - `/etc/pam.d/pico4-session`, `/etc/pico4/session.pam-env`, `/usr/lib/sysusers.d/pico4-steamos.conf`, `/usr/lib/systemd/system/pico4-session.service` (`pico4-session`)
   - `/etc/ssh/sshd_config.d/50-overpressure.conf` (`overpressure-base`)
2. **Startup of privileged services and privilege/permission grants:**
   - All `/usr/lib/systemd/system-preset/*.preset` and `/usr/lib/systemd/system/*.{service,target,socket}` units across every package (including `pico4-monado.service`, world-writable `pico4-monado.socket` `SocketMode=0666`, `rtkit-limits.conf`, `pico4-kthread-priorities.service`, `pico4-vr-performance.service`, and `pico4-fan.sleep`)
   - `/usr/share/polkit-1/rules.d/50-pico4-timezone.rules`, `/usr/bin/steamos-polkit-helpers/*`, and `/usr/share/polkit-1/rules.d/50-overpressure-update.rules`
   - `/usr/lib/udev/rules.d/70-pico4-xr.rules` (grants `GROUP="video"`, `MODE="0660"`, and `chmod g+w` on `/dev/spidev0.0`, `/dev/ttyHS1`, backlight, DRM, V4L2, and `dma_heap`)
   - `/usr/share/libalpm/hooks/overpressure-spa-alsa.hook` (privileged pacman post-transaction overwrite hook)
   - `/usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf` (disables logind power-key handling, which would leave the power key unresponsive while `pico4-powerkey.service` is not auto-started)
3. **Project-specific remote updaters, onboarding, preinit, and USB DHCP servers:**
   - Entire `overpressure-base` package (`preinit`, `overpressure-update@*`, `overpressure-usb-link`/`50-overpressure-usb.network` DHCP server, `emergency`/`rescue` `fail-to-fastboot`, `00-overpressure-devnodes.rules`)
   - Entire `pico4-checks` package (`pico4-support-bundle`, `pico4-userspace-netdiag.service`)
   - `/usr/bin/overpressure-settings`, `/usr/bin/pico4-onboarding`, `/usr/share/pico4/{onboarding.strings,headset.svg}`, `/usr/bin/pico4-steamvr-switch` (`pico4-monado`)
   - `/usr/bin/atomupd-manager`, `overpressure-settings.service`, `pico4-onboarding.service` (`pico4-session`)
   - Scripts sourcing unshipped `/usr/libexec/overpressure/lib.sh` (`remoteproc-boot`, `wlan-probe`, `venus-probe`, `audiopd`, `lpass-macros`, `sensorspd`)
4. **Unsafe debug defaults & aggressive sysctl overrides:**
   - `/etc/systemd/coredump.conf.d/50-pico4-limit.conf` (1 GiB coredump retention), `/etc/sysctl.d/50-pico4-memory.conf` (`vm.overcommit_memory=1`), `/etc/sysctl.d/50-pico4-console.conf`, `/usr/bin/pico4-ctrack-replay`
5. **Proprietary vendor assets, bionic stock SLAM, and Steam Client / SteamVR:**
   - Entire `pico4-slamd` package and `/usr/libexec/pico4/stock-slam` (requires proprietary PICO OS bionic `libSlam` + `cdsprpcd` blobs; Frico stages FOSS `pico4-basalt` instead)
   - `overpressure-gtk2`, `overpressure-mangohud`, `pico4-vrlink`, `steam.service.d/*`, `steamvr.service.d/*`, and all proprietary Valve packages (`deckard-steam-rel`, `deckard-steamvr-rel`)

---

## 3. Actual Linux Firmware & `/mnt/vendor/persist` Paths (Owner-Supplied)

Frico distributes **zero** Qualcomm, PICO, or Valve firmware blobs or calibration files. On an owner-authorized PICO 4 running Linux (`overpressure/linux` `phoenix/7.2` or compatible SM8250 kernel), the drivers look for the following paths:

| Subsystem | Kernel / Userspace Consumer | Linux Paths Expected | Owner Hardware Origin |
|---|---|---|---|
| Adreno 650 GPU | `drm/msm`, Mesa Turnip | `/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt` (DT `firmware-name`; no flat fallback; sibling `a650_zap.b00..b02` in the same directory only when split — `qcom_mdt_load()` also supports unsplit `.mdt`), plus co-located `/usr/lib/firmware/qcom/{a650_sqe.fw,a650_gmu.bin}` (preferred) or legacy flat `/usr/lib/firmware/{a650_sqe.fw,a650_gmu.bin}` (`adreno_request_fw()` latches `fwloc` on `a650_sqe.fw`, so mixed `qcom/` + flat layouts fail) | Device `vendor /firmware` (`a650_zap` is device-signed; GMU/SQE also in upstream `linux-firmware`; presence checks do not validate image contents or PAS signatures) |
| QCA6390 Wi-Fi 6 | `ath11k_pci` (PCI `17cb:1101`) | `/usr/lib/firmware/ath11k/QCA6390/hw2.0/{amss.bin,m3.bin,board.bin}` | Device `modem /image/qca6390/{amss20.bin,m3.bin,bdwlanq.elf}` (`bdwlanq.elf` loaded as `board.bin`) |
| QCA6390 Bluetooth 5.1 | `hci_qca` (UART6) | `/usr/lib/firmware/qca/{htbtfw20.tlv,htnv20.bin}` | Device `bluetooth /image/` |
| SLPI Sensor DSP (IMU) | `qcom_q6v5_pas`, `hexagonrpcd` (`-d sdsp -s -R <sensors-root>`) | Required: `/usr/lib/firmware/slpi.mdt`, `/usr/share/qcom/pico4/sensors/config/` (flat dir), `/usr/share/qcom/pico4/sensors/sns_reg.conf` (file), and in-root persist links `/usr/share/qcom/pico4/sensors/registry` (flat dir) + `sns_reg_version` (file). Conditional: split `slpi.b00..b20`, `slpir.jsn`, `slpius.jsn`, `/usr/bin/pico4-imu` | Device `modem /image/`, `vendor /etc/sensors/`, and read-only `/mnt/vendor/persist/sensors/registry/` |
| ADSP Audio DSP | `qcom_q6v5_pas`, `snd_soc_sm8250`, `q6calibration-pico4`, `hexagonrpcd` (`-d adsp -P audiopd -R /usr/share/qcom/pico4-audio`), `pico4-audiocal` | Required: `/usr/lib/firmware/adsp.mdt`, `/usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb` (file), `/usr/share/qcom/pico4-audio/dsp/adsp/` (flat dir), `/usr/lib/pico4-audio/acdb/*.acdb` (flat dir with `QCMSNDDB` `GCDB` + `AVDB`). Conditional: split `adsp.b00..b18`, `adspr.jsn`, `adspua.jsn`, `sami_audio_config.json`, `/mnt/vendor/persist/picoconfig/audiotype` (`S0`/`S1` `10002`, `S2` `10003`), runtime `P4AC` v2 `/usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin` (speaker `0xB000/1` + mic `0xB037/2`), `samivolume`, `micmute` | Device `modem /image/` & `vendor` ADSP rfsa libraries / ACDB calibration databases |
| Venus Video Codec (optional) | `qcom-venus` (`CONFIG_VIDEO_QCOM_VENUS=y`, no IRIS; `aa00000.video-codec`) | `/usr/lib/firmware/venus.{mdt,b00..b10,b19}` | Device `modem /image/` (optional hardware decode; may require operator post-mount `qcom-venus` reprobe of `aa00000.video-codec` if early probe failed before firmware was available) |
| IMX471 RGB Camera | `pico4-imx471` (optional) | `/usr/lib/firmware/qcom/sm8250/pico4/imx471-mode.bin` | Owner device camera module register table |
| Lens & Controller Data | `pico4-monado` | `/usr/share/qcom/pico4/{SDK_Lens_ConfigFile.txt,SDK_Lens_Distortion_MatchConfigFile.txt}`, optional `/usr/share/steamvr-monado/resources/rendermodels/*` | Device `system /system/etc/pxrconfig` & controller meshes |

Per-unit factory data read strictly **read-only** from `/mnt/vendor/persist` (manually mounted `ro,noload,nodev,nosuid,noexec`; Frico stages no automatic `/dev/block/by-name/persist` alias or mount service — the operator must independently identify the correct unique internal persist partition and mount it read-only, see [`system/base/README.md`](../../system/base/README.md)):
- `/mnt/vendor/persist/pvr/` — camera, IMU, lens polynomials, and controller gyro bias tables (`pico4-monado` / Basalt)
- `/mnt/vendor/persist/sensors/registry/{registry/,sns_reg_version}` — required SLPI sensor registry flat directory and version file linked at `/usr/share/qcom/pico4/sensors/{registry,sns_reg_version}` (`hexagonrpcd` drops DSP write-backs)
- `/mnt/vendor/persist/picoconfig/audiotype` — optional SAMI audio profile (`S0`/`S1` -> `10002`, `S2` -> `10003`; defaults to `10002` when absent)
- `/mnt/vendor/persist/wlan_mac.bin` — Wi-Fi `Intf0MacAddress` (`/usr/libexec/pico4/wlan-address`)
- `/mnt/vendor/persist/pico_bt_mac` — Bluetooth public address (`/usr/libexec/pico4/bt-address`)
- `/mnt/vendor/persist/falcon/sn` — production batch for `pico4-fan`'s `auto` fan table

---

## 4. Dependencies, Conflicts & Native Session Conditions

### Base ARM64 Rootfs Dependencies
The staged overlay expects an existing ARM64 Holo Core / Steam Frame OS rootfs providing:
- Core userspace: `glibc`, `gcc-libs`, `systemd`, `dbus`, `bash`, `python`, `util-linux`, `xz`, `libcap`, `libusb`, `libbsd`, `v4l-utils` (`v4l2-ctl`), `grep`, `sed`, and `iproute2` (`ip`) (used by `/usr/local/bin/vrdevice_path` and `/usr/libexec/pico4/wlan-address`; now staged in `system/base` `pico4-runtime`, still needed from alternative bases)
- Graphics & display: `mesa` (Turnip Vulkan ICD `/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json` + Zink), `vulkan-icd-loader`, `libdrm`, `wayland`, `gamescope`, `xorg-xwayland`
- OpenXR & 6DoF tracking libs: `openxr`, `opencv`, `qt6-base` (required by Arch OpenCV's `highgui` module), `onetbb`, `fmt`, `lz4`, `cairo`, `pango`, `fontconfig`, `librsvg`, `glib2`
- Audio & networking: `pipewire`, `pipewire-pulse`, `wireplumber`, `alsa-lib`, `alsa-utils`, `networkmanager`, `iwd`, `bluez`, `bluez-utils`

### Known Conflicts Against Steam Frame / Holo Core Bases
- **`/etc/iwd/main.conf`:** Sets `[DriverQuirks] DefaultInterface=ath11k_pci`. Merge manually if the base rootfs sets additional `[General]` options in `/etc/iwd/main.conf`.
- **`/etc/openxr/1/active_runtime.json`:** Symlinks to `/usr/share/openxr/1/openxr_monado.json`; conflicts if another runtime owns this path.
- **`/usr/lib/overpressure-spa-alsa/libspa-alsa.so`:** ABI-locked to `pipewire-audio=1:1.6.8` (Steam Frame `0.3.x` stream). Staged non-destructively so incompatible Holo Core PipeWire builds are not broken; copy over `/usr/lib/spa-0.2/alsa/libspa-alsa.so` only when PipeWire `1:1.6.8` is confirmed.
- **`/etc/udev/rules.d/60-persistent-v4l.rules`:** Intentionally empty override masking systemd's rule to prevent `v4l_id` from opening OV7251 tracking cameras.
- **`/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf`:** Overrides `holo-zram-swap` half-RAM `lzo-rle` with full-RAM `zstd` for PICO 4's 8 GB RAM.
- **`/usr/local/bin/vrdevice_path`:** Replaces the Steam Frame `deckard-hw-support` helper for SM8250 Venus lookup.
- **`/usr/bin/displays_turn_off_drm_master`:** The selected `pico4-session` overlay shadows Frame's `modetest` script with an executable no-op. It exits zero without changing display state or releasing DRM master.
- **`sm8250-hexagonrpc`:** Replaces upstream Arch `hexagonrpc` (adds `audiopd` and read-only sensor registry write handling).
- **Steam Frame drivers & kernel conflicts:** Disable Frame-only drivers (`driver_cv`, `driver_frame_hmd`, `driver_frame_controller` — already disabled in `/usr/share/pico4/steamvr.vrsettings`), omit `XrApiLayer_VALVE_fdm_injection.json` (no eye tracking on standard PICO 4), enable `CONFIG_VIDEO_QCOM_VENUS=y` with `CONFIG_VIDEO_QCOM_IRIS` disabled for optional Venus hardware decode, and pass `msm.dpu_use_planar_cac=0` on the kernel command line.

### Conditions for Bringing Up a Native Session
1. **Verified hardware boot & rollback path:** Frico does not unlock bootloaders, flash partitions, or bypass Verified Boot. Physical bring-up requires an owner-authorized boot and rollback mechanism and a compatible SM8250 + PICO 4 kernel + `sm8250-pico4-phoenix.dtb`.
2. **DRM panel probe:** Write `detect` to `/sys/class/drm/card*-DSI-*/status` before launching an XR compositor so mainline `drm/msm` exposes the bonded dual-2160×2160 panel mode.
3. **Explicit operator device-node access, persist & runtime duties:** Because Frico stages no udev permission grants, automatic `/dev/block/by-name/*` aliases, or auto-started privileged services, the operator remains responsible for independently identifying the correct unique internal `/dev/block/by-name/persist` partition for manual read-only `/mnt/vendor/persist` mounting, configuring non-root access to `/dev/dri/card*`, `/dev/dma_heap/*`, `/dev/video*`, `/dev/media*`, `/dev/spidev0.0`, `/dev/ttyHS1`, and backlight sysfs, and managing remoteproc (`slpi`, `adsp`), `hexagonrpcd`, `pico4-fan`, possible `ath11k_pci` / `hci_qca` post-mount rebinds, and (for optional Venus hardware decode) possible post-mount `qcom-venus` reprobe of `aa00000.video-codec` if early probe failed before owner-supplied `venus.mdt` and segments were available.
4. **Exclusive XR runtime ownership:** Run either standalone FOSS OpenXR (`/usr/libexec/pico4/monado-service` + `pico4-basalt`) **or** an owner-supplied SteamVR session using `driver_monado` — never both simultaneously.
5. **Optional owner-supplied SteamVR user configuration (manual, unprivileged):** Required only with ARM64 Valve SteamVR under `/opt/steamvr`. See [`xr/session/README.md`](../../xr/session/README.md#steamvr-user-environment) for the copyable drop-in block, `pico4_slam.c` defaults, and CLI usage.
   - **Seed and audit offline:** Run `frico_xr_session seed-user-config` into a brand-new private directory, then `frico_xr_session inspect --user-config-dir <seed-dir>`.
   - **OpenVR and Steam paths:** Populate `~/.config/openvr/openvrpaths.vrpath`, the Steam `logs` directory, and relative `~/.steam/{steam,root} -> ../.local/share/Steam` links.
   - **SteamVR settings:** In `steamvr.vrsettings` at `openvrpaths.vrpath` `config[0]`, set `forcedDriver="monado"`, `enableLinuxVulkanAsync=true`, `activateMultipleDrivers=false`, enable `driver_monado`, and disable Frame-only drivers.
   - **Controller remapping:** Merge `/usr/share/pico4/frame-controller-remapping.json` (`frame_controller`) into the `layouts` array of `/opt/steamvr/resources/input/default_pico_controller_remapping.json`.
   - **User environment:** Provide the inert `Environment=`-only `~/.config/systemd/user/steamvr.service.d/60-pico4-env.conf` with the four Basalt 6DoF and five pacing variables documented in `xr/session/README.md`.
   - **Limits:** Frico does not bundle SteamVR, edit live `$HOME`, create template symlinks, or activate user services. Offline inspection checks staged files and static ELF linkage only.

---

## 5. Opt-In Unprivileged Standalone Open Monado (Basalt) Session

Passing `--include-standalone-session` to `frico_target stage` (or `include_standalone_session=True` to `stage_pico4_target`) adds three MIT-licensed files while leaving the default stage unchanged. It requires `pico4-monado`, `pico4-basalt`, `pico4-session`, and `pico4-power` (with executable `/usr/bin/pico4-fan` and `/usr/libexec/pico4/battery-guard`); when combined with `--profile xr-core`, `pico4-power` is included automatically. See the [offline assets](pico4-standalone-rust.md#offline-asset).

| Staged Path | Mode | Role |
|---|---|---|
| `/usr/libexec/frico/pico4-monado-standalone` | `0755` | Unprivileged preflight and launcher. Direct launches use `exec`; the user unit supervises the foreground wrapper. |
| `/usr/libexec/frico/pico4-xr-identity` | `0755` | Checks PICO 4 identity and reported orientation and position tracking capabilities on the foreground service's OpenXR connection before readiness. |
| `/usr/lib/systemd/user/frico-pico4-monado.service` | `0644` | Disabled-by-default unprivileged systemd user unit (`NoNewPrivileges=yes`, `Restart=no`, `ConditionArchitecture=arm64`, `Conflicts=steamvr.service gamescope-session.service`, no `[Install]`). |

### Standalone Preflight Gates & Boundaries
- **Basalt 6DoF & pinned graphics/OpenXR stack:** Upstream `pico4_slam.c` defaults `PICO4_SLAM_BACKEND` to `"stock"` (`pico4-slamd`). The helper rejects non-`basalt` / disabled-SLAM / arbitrary Vulkan ICD / simulated caller overrides, pins `PICO4_SLAM=1`, `PICO4_SLAM_BACKEND=basalt`, `PICO4_SLAM_VIO_CONFIG=/usr/share/pico4-basalt/pico4-vio.json`, `VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so`, `VK_DRIVER_FILES=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json`, and `XR_RUNTIME_JSON=/usr/share/openxr/1/openxr_monado.json`, validates the Turnip ICD JSON and AArch64 `ET_DYN` `libvulkan_freedreno.so*`, resolves `/etc/openxr/1/active_runtime.json` strictly in-root to `/usr/share/openxr/1/openxr_monado.json` + AArch64 `libopenxr_monado.so*`, and verifies AArch64 `libbasalt.so*` and `pico4-vio.json`.
- **Cooling fan protection (`pico4-fan.service`):** Requires executable `/usr/bin/pico4-fan`, all 14 mainline CPU/GPU TSENS zones under `/sys/class/thermal` readable in `1..110000` m°C below `95100` m°C (95.1 °C), `/sys/class/tty/ttyHS1` and `/dev/ttyHS1` existence (observed without opening the serial device), an active system-managed `pico4-fan.service` main process running `/usr/bin/pico4-fan run` without `--dry-run`, `--no-state`, or redirected `--device`/`--thermal`, and a fresh non-symlink `/run/pico4-fan/state.json` matching that PID (`time` within ±5 s, `error: null`, `sleep: false`, integer `duty` 0–100, positive `rpm` at `duty >= 30`, non-`failsafe`/`sleep` state).
- **Battery protection (`pico4-battery-guard.service`):** Requires executable `/usr/libexec/pico4/battery-guard`, an active system-managed `pico4-battery-guard.service` main process running `/usr/libexec/pico4/battery-guard` without `--dry-run`, and independently readable `/sys/class/power_supply/battery/{capacity,status,temp}` with decimal integer `capacity` 1–100%, valid `status` (`Charging`, `Discharging`, `Not charging`, or `Full`), and decimal integer `temp` −500 through 590 (−50.0 to 59.0 °C). The lower bound rejects implausible readings; charging does not exempt the upstream empty or overtemperature limits. Also blocks `capacity <= 4%` when not charging and `/sys/class/backlight/pico4-panel/bl_power` reports the panel off. A missing backlight reading warns and is treated as panel on.
- **Confined launch:** The helper requires a non-root user, a canonical non-symlink mode-`0700` `XDG_RUNTIME_DIR` (never `/run/pico4-monado`) and no competing Monado/SteamVR sockets or processes. It uses bounded read-only `/usr/bin/systemctl show` queries and never enables or starts protection services. It launches only `/usr/libexec/pico4/monado-service`, preserving upstream's `XRT_COMPOSITOR_FORCE_VK_DISPLAY=0`, `XRT_COMPOSITOR_PREFERRED_IMAGE_COUNT=3` and `XRT_COMPOSITOR_COMPUTE=0`. It leaves `$HOME`, sysfs, clocks, sensors and permissions untouched.
- **Ongoing checks:** Manually start the disabled `frico-pico4-monado.service` user unit for [foreground supervision](pico4-standalone-rust.md). In that cgroup, an empty battery or temperature above 59 °C stops the wrapper and the launcher exits 2. Direct launches outside the unit perform preflight only. The diskless ARM64 fixture exercises both paths with synthetic readings and a harmless wrapper.
- **Honest limits (`proves_runtime_rendering_or_tracking: false`, `proves_physical_thermal_or_battery_safety: false`):** Preflight observes static files, sysfs telemetry, and daemon state only. It does **not** prove Vulkan rendering, DSI/DSC scanout, refresh rate (sysfs `modes` lists `4320x2160` resolution only), live QRTR IMU streaming, Basalt 6DoF convergence, or physical airflow/thermal/battery safety on hardware. In released Monado `v25.1.0` (built with `-DXRT_BUILD_DRIVER_SIMULATED=ON`), `SIMULATED_ENABLE=false` disables automatic discovery of `t_builder_simulated`, but `simulated_create_auto_prober` remains registered as a runtime fallback if hardware probing returns zero devices.

### External Operator Prerequisites Outside This Offline Overlay
1. **Owner-supplied firmware & factory calibration:** `/usr/lib/firmware/slpi.mdt` (+ segments), Adreno 650 firmware at `/usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt` (unsplit `.mdt` or split `.mdt` + sibling `.bNN` segments; no flat fallback) and co-located `a650_sqe.fw` + `a650_gmu.bin` under `/usr/lib/firmware/qcom/` (preferred) or flat `/usr/lib/firmware/` (legacy fallback; confined in-root symlinks accepted; presence checks do not validate contents or signatures), and read-only `/mnt/vendor/persist/pvr` linked at `/usr/share/qcom/pico4/calibration/pvr` (`mav0/cam0..cam3/sensor.yaml`).
2. **Base ARM64 Mesa Turnip ICD:** `/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json` and AArch64 `/usr/lib/libvulkan_freedreno.so`.
3. **Privileged system services:** Active `slpi` remoteproc + `hexagonrpcd` (sensorspd), active system-managed `pico4-fan.service` (plus `/usr/lib/systemd/system-sleep/pico4-fan` for suspend safety), and active system-managed `pico4-battery-guard.service` (see [`system/power/README.md`](../../system/power/README.md)).
4. **DRM panel probe & user device access:** Probed `/sys/class/drm/card*-DSI-*` (`status=connected`, `modes` listing `4320x2160`) and operator-configured ordinary-user read/write access to `/dev/dri/card*`, `/dev/dri/renderD*`, `/dev/spidev0.0`, `/dev/ttyHS1`, `/dev/video*` (4× OV7251), and `/dev/media*`.

---

## 6. Manual DSP, SLPI Sensor & ADSP Audio Helper

Newly staged complete `default` overlays (including `native/` default bundles, with or without `--include-standalone-session`) stage `/usr/libexec/frico/pico4-dsp-runtime` (`0755`, MIT, inert, zero systemd units). `xr-core` omits it because it does not stage `sm8250-hexagonrpc` or `pico4-audio`. See [pico4-dsp-runtime.md](pico4-dsp-runtime.md) for usage and upstream contracts.

### Operator Duties
- **Check prerequisites:** Run `/usr/libexec/frico/pico4-dsp-runtime check --root / --subsystem all --format json` (read-only; separates required static files, conditional inputs, and kernel operating state).
- **SLPI / IMU bring-up:** Mount `/mnt/vendor/persist` read-only (`ro,noload,nodev,nosuid,noexec`), verify `slpi` recovery is `enabled` before booting `slpi`, run `prepare-sensors-root --root / --output /run/pico4/sensors-root` to populate translated `socinfo/` and confined sensor symlinks, and start `hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -s -R /run/pico4/sensors-root`.
- **ADSP / Audio bring-up:** Export `P4AC` v2 `audio-calibration.bin` via `pico4-audiocal export`, verify `adsp` recovery is `enabled`, boot `adsp`, start `hexagonrpcd -f /dev/fastrpc-adsp -d adsp -P audiopd -R /usr/share/qcom/pico4-audio`, and bind LPASS VA macro (`3370000.codec` -> `va_macro`) and `pico4-q6-calibration` (`17300000.remoteproc:glink-edge:apr:service@8:calibration`, built from `q6calibration-pico4.c`) only after `audiopd` is running.
