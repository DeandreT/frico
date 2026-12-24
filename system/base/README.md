# Clean ARM64 SteamOS Userspace Base (`system/base/`)

MIT-licensed offline builder, read-only verifier, and ELF/interpreter viability checker that materializes a clean, test-free ARM64 Steam Frame OS / Holo Core userspace tree outside the repository for use as a `--base-dir` input to [`frico_native`](../../native/README.md) and [`frico_system`](../README.md).

## Profiles & Pinned Upstream Sources

No upstream archives or third-party binaries are stored in this repository. All inputs are staged locally by the caller (for example via `tools/frico_dev.py fetch-inputs`) and verified by exact byte size and SHA-256 against pinned FOSS manifests before extraction:

- **`minimal` (default, 21 pinned FOSS packages):**
  - Core 19-package ARM64 Steam Frame / Holo Core `systemd` 257.7-2.2 closure from [`steamframe/manifests/steamframe_systemd_257_foss.json`](../../steamframe/manifests/steamframe_systemd_257_foss.json) (matched to [`overpressure/packages`](https://github.com/overpressure/packages) `packages.lock`), reusing `frico_steamframe.systemd_vm.verified_systemd_guest_entries(..., include_smoke_units=False, include_test_machine_id=False)` and expanding clean upstream files from the same verified archives via `frico_vm.initramfs.extract_allowlisted_entries`:
    - Frame `filesystem` 2021.12.07-1.26 (`ID=steamos`, `VERSION_CODENAME=holo`, genuine `/etc/nsswitch.conf`, `/etc/hosts`, `/etc/fstab`, `/etc/ld.so.conf`, `/etc/profile`, `/etc/shells`, packaged usr-merge symlinks).
    - Frame `bash` 5.3.3-3 (`/usr/bin/bash`, `/usr/bin/sh -> bash`, `/etc/bash.bashrc`, `/etc/skel`).
    - `coreutils` 9.9-1: 99 upstream GNU utilities whose `DT_NEEDED` libraries are satisfied by the 19-package manifest (plus `libstdbuf.so`), omitting `basenc`, `expr`, and `factor` (`libgmp.so.10`).
    - `glibc` 2.42 runtime libraries and utilities, `gcc-libs`, `openssl`, `systemd-libs` 257.7-2.2, and unmodified upstream `systemd` 257.7-2.2 core binaries and `usr/lib/systemd/system/` target/service/socket units (zero custom `/etc/systemd/system/` activation policy).
  - Real Holo Core OpenXR loader (`openxr` 1.1.53-1 `libopenxr_loader.so.1.1.53`, `jsoncpp` 1.9.6-3) from [`vm/manifests/holo_core_aarch64_preview.json`](../../vm/manifests/holo_core_aarch64_preview.json).
- **`xr-extended` (54 pinned FOSS packages):**
  - Everything in `minimal`, plus base-only verified ARM64 runtime libraries from [`xr/driver/manifests/pico4_driver_monado_closure.json`](../../xr/driver/manifests/pico4_driver_monado_closure.json) and [`xr/driver/manifests/pico4_monado_basalt_delta.json`](../../xr/driver/manifests/pico4_monado_basalt_delta.json) via `frico_xr_driver.smoke.verified_driver_guest_entries` (`vulkan-icd-loader`, Frame `libdrm` 2.4.134-1, Frame `wayland` 1.26.0-1, `opencv` 4.12.0-13, `onetbb`, `fmt`, `libusb`, `libglvnd`, `libx11`, `libxcb`, `libbsd`, `libffi`, `libmd`, and image/math/compression closures).
  - Excludes PICO 4 overlay packages (`pico4-monado`, `pico4-basalt`) and verifies zero path overlap with [`frico_target`](../../target/README.md) so the curated overlay remains independent.
- **`pico4-runtime` (110 pinned FOSS packages):**
  - Preserves everything in `minimal` and `xr-extended`, and reuses existing sibling manifests read-only plus [`manifests/pico4_runtime_delta.json`](manifests/pico4_runtime_delta.json) (25 additional `packages.lock`-matched FOSS delta packages) without duplicating pins:
    - **Native Mesa Turnip Vulkan ICD** from [`graphics/manifests/steamframe_arm64_turnip.json`](../../graphics/manifests/steamframe_arm64_turnip.json): `deckard-mesa-linux-aarch64` (`/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json`, `/usr/lib/libvulkan_freedreno.so`) and its exact `DT_NEEDED` libraries (`expat`, `libxshmfence`, `overpressure-libdisplay-info`, `spirv-tools`, `libxcb` extensions, `dbus`). Lavapipe/CPU software rasterizers are strictly forbidden.
    - **Stock Audio Stack** from [`system/audio/audio_abi_pins.json`](../audio/audio_abi_pins.json) + delta (`libwireplumber`, `lua`, `alsa-card-profiles`, `alsa-utils` `amixer`): PipeWire `1:1.6.8-1.2`, stock unmodified `/usr/lib/spa-0.2/alsa/libspa-alsa.so` (matching `overpressure-spa-alsa` ABI while leaving `system/audio` opt-in selection pristine), WirePlumber `0.5.14-1.3`, ALSA `1.2.14-2`, `alsa-ucm-conf`, and `/usr/bin/amixer` for curated `samivolume`.
    - **Network & Bluetooth Stack** from [`system/network/network_pins.json`](../network/network_pins.json) + delta (`libnm`, `ell`, `bluez-libs`, `bluez-utils`, `iproute2` `ip` + `libbpf`/`libelf`/`libmnl`): NetworkManager `1.52.1-1.1` (with WiFi plugin & `nmcli`), clean Steam Frame NM `conf.d` defaults from `steamos-customizations-deckard` (leaving `system/network`'s `45-frico-pico4-wifi-backend.conf` opt-in), `iwd` `3.10-1`, BlueZ `5.79-1.3`, `/usr/bin/ip`, and transitive libraries (`glib2`, `curl`, `nss`, `nspr`, `krb5`, `pcre2`, `sqlite`, etc.).
    - **Systemd-native D-Bus, Mount/Disk Tools, Read-Only Udev Classification & RO Mountpoint:** `dbus` (`libdbus-1.so.3` and CLI tools, strictly omitting SUID `dbus-daemon-launch-helper`), `dbus-broker` + `dbus-broker-units`, and stock `usr/share/dbus-1/system.d/org.freedesktop.{systemd1,login1}.conf` policies from pinned `systemd` `257.7-2.2`. Also includes 7 audited read-only `systemd` udev naming/classification rules (`80-net-setup-link.rules` + `75-net-description.rules` enabling staged `10-pico4-wlan.link`, `60-drm.rules`, `60-input-id.rules`, `60-persistent-input.rules`, `60-persistent-alsa.rules`, and `60-persistent-storage.rules` + read-only `ata_id`/`scsi_id`), `util-linux` `2.41.2-1` (`mount`/`umount` with SUID bit stripped to `0755`, plus `blockdev`, `findmnt`, `mountpoint`, `blkid`, `fsck`, `swapon`, `swapoff`, and upstream license notices), `e2fsprogs` `1.47.3-1.1` (`e2fsck`, `fsck.ext4`, and `MIT-LICENSE`, with no `systemd-fsck*` services or generator changes), an empty zero-byte `/etc/machine-id` (`0444`), and `libopencv_calib3d.so.412` (completing `target/` `monado-cli` linkage).
    - **ARM64 Python 3.13, Helper Script CLI Commands & Coreutils Completion:** `python` `3.13.7-1` core runtime + stdlib (`mpdecimal`, `bzip2`, `gdbm`, `sqlite`, `util-linux-libs` `libuuid`, `ncurses` `libpanelw`; omitting `__pycache__`, `*.pyc`, `tkinter`/`_tkinter`, `idlelib`, and `test/`), `grep` `3.12-2.2`, `sed` `4.9-3`, `v4l-utils` `1.33.0-1` (`v4l2-ctl` [`GPL-2.0-or-later`] + `libv4l2`/`libv4lconvert` [`LGPL-2.1-or-later`]), `gmp` completing `coreutils` (`basenc`, `expr`, `factor`), and core UTC `tzdata`.

## Cleanliness & Safety Guarantees

- **Zero VM/test, Lavapipe, or proprietary artifacts:** Strips/refuses QEMU smoke units, `frico-steamframe-*`/`frico-vm-*` scripts, populated/synthetic `etc/machine-id` (only a 0-byte `0444` mountpoint is emitted in `pico4-runtime`; `minimal` and `xr-extended` forbid `etc/machine-id` completely), `etc/hostname`, BusyBox/initramfs `init`, mock OpenXR runtime, `frico-xr-probe`, Lavapipe packages/ICDs (`vulkan-swrast`, `llvm-libs`, `libvulkan_lvp`, `lvp_icd`), SUID/SGID modes, and populated `/home`.
- **Target overlay independence:** Refuses any PICO 4 `target/` package or path inside `base/` so the curated overlay merges cleanly with zero path overrides.
- **Fail-closed pin & path confinement:** Refuses conflicting or tampered pins, silent overwrites on overlapping paths, symlink ancestors or root-escaping symlinks, existing output directories, and repository/live-host/user-home targets. Creates a fresh private (`0700`) output root containing `base/` and `manifest.json` (`0600`).
- **Verification scope vs. origin authentication:** `verify` checks `base/` file bytes, modes, symlinks, cleanliness/confinement rules, `manifest.json` schema/counts/readiness metadata, and (when `is_shipped_default_manifests` is `true`) cross-checks declared package provenance against the shipped repo manifests. That metadata/byte consistency check does **not** cryptographically authenticate upstream package origins or replace signature verification.
- **Strictly offline at runtime:** Never downloads over the network, never executes `.INSTALL` scripts or target binaries during build/verify, and never touches physical hardware.

## CLI & Python API

Run from the repository root with `PYTHONPATH=system/base/src`. Both `plan` and `build` accept `--inputs-dir` one or more times so callers can combine a shared staged input directory with an external delta directory read-only without copying archives:

`plan --inputs-dir` and `build` validate local archives with a matching,
trusted prebuilt Linux `frico-rs` (`FRICO_RS_BIN` or the Python environment's
`bin/frico-rs`). For manifest-only planning without a paired executable,
use `profile-inputs`.

```bash
# 0. Emit offline machine-readable delegated manifest refs & delta pins (for root workflows)
PYTHONPATH=system/base/src python3 -m frico_system_base profile-inputs \
  --profile pico4-runtime --format json

# 1. Verify local staged FOSS archives offline without writing output
PYTHONPATH=system/base/src python3 -m frico_system_base plan \
  --inputs-dir /path/to/shared-inputs \
  --inputs-dir /path/to/runtime-delta-inputs \
  --profile pico4-runtime

# 2. Build a fresh private (0700) clean base tree outside the repository
PYTHONPATH=system/base/src python3 -m frico_system_base build \
  --inputs-dir /path/to/shared-inputs \
  --inputs-dir /path/to/runtime-delta-inputs \
  --profile pico4-runtime \
  --output /path/to/private/clean-base-out

# 3. Verify materialized base/ and manifest.json strictly read-only
PYTHONPATH=system/base/src python3 -m frico_system_base verify \
  /path/to/private/clean-base-out

# 4. Audit ELF DT_NEEDED, PT_INTERP, and script #! viability against a staged target/ overlay
PYTHONPATH=system/base/src python3 -m frico_system_base check-viability \
  --base-dir /path/to/private/clean-base-out/base \
  --target-overlay-dir /path/to/staged-target/overlay

# 5. Assemble & verify an offline rootless ext4 image via frico_system with verified frico_target
PYTHONPATH=system/base/src python3 -m frico_system_base assemble-ext4 \
  --base-dir /path/to/private/clean-base-out/base \
  --target-stage-dir /path/to/staged-target \
  --output /path/to/private/clean-base-plus-target.ext4 \
  --work-dir /path/to/private/scratch

# 6. Optional: check real ARM64 binary versions & ld.so --list inside closed bwrap + qemu-aarch64
PYTHONPATH=system/base/src python3 -m frico_system_base verify-sandbox \
  --base-dir /path/to/private/clean-base-out/base \
  --target-overlay-dir /path/to/staged-target/overlay
```

Importable Python API (`frico_system_base`): `describe_profile_inputs`, `plan_clean_base`, `build_clean_base`, `verify_clean_base`, `check_merged_viability`, `assemble_with_target_ext4`, `verify_sandbox_binaries`, `PROFILE_MINIMAL`, `PROFILE_XR_EXTENDED`, `PROFILE_PICO4_RUNTIME`.

Pass `<OUT>/base` directly to `frico_native build --base-dir <OUT>/base` or `frico_system assemble --base-dir <OUT>/base`.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=system/base/src python3 -m unittest discover -s system/base/tests -v
```

## Scope & Known Absent Components

Every generated manifest records `boot_ready: false` and `flashable_image: false`. None of the profiles produces a complete bootable OS or flashable image on its own:

- **`minimal` / `xr-extended`:** Omit `coreutils` `libgmp` tools, Python 3, Mesa Turnip, `gamescope`, PipeWire/WirePlumber/ALSA, D-Bus, NetworkManager/`iwd`/BlueZ, and (`minimal`) extended Monado/Basalt XR libraries (`xr-extended` omits `libdbus-1` and `libopencv_calib3d` used by `monado-cli`).
- **`pico4-runtime` remaining intentional omissions:**
  - `gamescope` compositor and Xwayland/seatd compositor closure (owned separately).
  - Optional PipeWire Bluetooth audio codec plugins (SBC/AAC/LDAC/aptX/LC3/Opus), WebRTC AEC, `pw-cat`/`libsndfile`, and filter-graph DSP plugins (`fftw`/`lilv`/`ebur128`/`mysofa`).
  - Optional NetworkManager plugins (`nmtui`/`newt`, `ovs`/`team`/`jansson`, `wwan`/`ModemManager`) and opt-in drop-in overlays (`system/network/overlay` `45-frico-pico4-wifi-backend.conf` and `system/audio` `stage-optin` SPA-ALSA override remain external and opt-in).
  - Upstream `systemd` `/usr/lib/udev/rules.d/` device-permission, seat/uaccess, camera-probing, power-switch, sysfs-mutating, and service-triggering rules (`50-udev-default.rules`, `60-block.rules`, `60-persistent-v4l.rules`, `70-power-switch.rules`, `70-uaccess.rules`, `71-seat.rules`, `73-seat-late.rules`, `78-sound-card.rules`, `80-drivers.rules`, `99-systemd.rules`) and `99-default.link` — deliberately omitted so clean base staging never grants hardware device access or auto-activates privileged services; unprivileged seat/device permissions remain explicit operator prerequisites.
  - Android `/dev/block/by-name/persist` udev alias — `60-persistent-storage.rules` creates standard GPT `/dev/disk/by-partlabel/persist`; supplying a confined UFS-scoped `/dev/block/by-name/persist` symlink for curated `/usr/libexec/sm8250/persist` remains an explicit owner-provisioned prerequisite (no broad Android alias is staged).
  - Optional Qualcomm Venus decoder availability — staging `v4l-utils` (`/usr/bin/v4l2-ctl`) satisfies the userland command dependency of curated `/usr/local/bin/vrdevice_path`, but Venus hardware decode depends on owner-supplied Venus firmware and an operator post-mount `qcom-venus` driver reprobe when firmware is not yet available at early boot.
  - `systemd-fsck`, `systemd-fsck-root.service`, and `systemd-fsck@.service` (`e2fsck`/`fsck.ext4` are staged for manual/offline use only, with no fsck services or generator changes).
  - `systemd-zram-generator` (`/usr/lib/systemd/system-generators/zram-generator`); staging `target/`'s `/usr/lib/systemd/zram-generator.conf.d/50-pico4.conf` onto `pico4-runtime` provides static configuration only and does not provide or activate zram swap.
  - Python `tkinter`/`_tkinter`, `idlelib`, `test`, `turtledemo`, `ensurepip`, and `pydoc_data`.
- **All profiles:** Exclude proprietary Valve Steam Client, SteamVR (`/opt/steamvr`), Qualcomm/PICO device firmware (`/usr/lib/firmware/*`), `/mnt/vendor/persist` calibration data, loadable `.ko` kernel modules, and offline ALPM/`ldconfig`/`sysusers`/`tmpfiles` hook execution.

## Licensing

Original code, tests, and documentation under `system/base/` are **MIT-licensed** ([`LICENSE`](../../LICENSE)). Staged upstream packages retain their respective upstream FOSS licenses (recorded per package in `manifest.json`, with bundled upstream `/usr/share/licenses/` notices preserved where shipped), sourced from Valve/Collabora's public `holo-core-aarch64-preview`, `archlinux-deckard-hotfixes`, and `overpressure/packages` repositories as pinned in the sibling manifests and [`manifests/pico4_runtime_delta.json`](manifests/pico4_runtime_delta.json).
