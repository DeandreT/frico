# Clean Minimal ARM64 SteamOS Userspace Base (`system/base/`)

MIT-licensed offline builder, read-only verifier, and ELF/interpreter viability checker that materializes a clean, test-free ARM64 Steam Frame OS / Holo Core userspace tree outside the repository for use as a `--base-dir` input to [`frico_native`](../../native/README.md) and [`frico_system`](../README.md).

## Profiles & Pinned Upstream Sources

No upstream archives or third-party binaries are stored in this repository. All inputs are staged locally by the caller (for example via `tools/frico_dev.py fetch-inputs`) and verified by exact byte size and SHA-256 against existing pinned FOSS manifests before extraction:

- **`minimal` (default, 21 pinned FOSS packages):**
  - Core 19-package ARM64 Steam Frame / Holo Core `systemd` 257.7-2.2 closure from [`steamframe/manifests/steamframe_systemd_257_foss.json`](../../steamframe/manifests/steamframe_systemd_257_foss.json) (matched to [`overpressure/packages`](https://github.com/overpressure/packages) `packages.lock`), reusing `frico_steamframe.systemd_vm.verified_systemd_guest_entries(..., include_smoke_units=False, include_test_machine_id=False)` and expanding clean upstream files from the same verified archives via `frico_vm.initramfs.extract_allowlisted_entries`:
    - Frame `filesystem` 2021.12.07-1.26 (`ID=steamos`, `VERSION_CODENAME=holo`, genuine `/etc/nsswitch.conf`, `/etc/hosts`, `/etc/fstab`, `/etc/ld.so.conf`, `/etc/profile`, `/etc/shells`, packaged usr-merge symlinks).
    - Frame `bash` 5.3.3-3 (`/usr/bin/bash`, `/usr/bin/sh -> bash`, `/etc/bash.bashrc`, `/etc/skel`).
    - `coreutils` 9.9-1: 99 upstream GNU utilities whose `DT_NEEDED` libraries are fully satisfied by the 19-package manifest (plus `libstdbuf.so`), omitting only `basenc`, `expr`, and `factor` (`libgmp.so.10`).
    - `glibc` 2.42 runtime libraries and utilities (`getconf`, `getent`, `iconv`, `ldconfig`, `locale`, `localedef`), `gcc-libs` (`libgcc_s.so.1`, `libstdc++.so.6`, `libatomic.so.1`), `openssl` (`libcrypto.so.3`, `libssl.so.3`), `systemd-libs` 257.7-2.2 (`libsystemd.so.0`, `libudev.so.1`, `libnss_{systemd,myhostname,mymachines,resolve}.so.2`).
    - `systemd` 257.7-2.2 core binaries/tools and unmodified upstream `usr/lib/systemd/system/` targets, sockets, mounts, and services for `sysinit.target`, `local-fs.target`, `basic.target`, `multi-user.target`, `graphical.target`, and shutdown targets (zero custom `/etc/systemd/system/` enablement or policy).
  - Real Holo Core OpenXR loader (`openxr` 1.1.53-1 `libopenxr_loader.so.1.1.53`, `jsoncpp` 1.9.6-3) from [`vm/manifests/holo_core_aarch64_preview.json`](../../vm/manifests/holo_core_aarch64_preview.json).
- **`xr-extended` (54 pinned FOSS packages):**
  - Everything in `minimal`, plus base-only verified ARM64 runtime libraries from [`xr/driver/manifests/pico4_driver_monado_closure.json`](../../xr/driver/manifests/pico4_driver_monado_closure.json) and [`xr/driver/manifests/pico4_monado_basalt_delta.json`](../../xr/driver/manifests/pico4_monado_basalt_delta.json) via `frico_xr_driver.smoke.verified_driver_guest_entries` (`vulkan-icd-loader` 1.4.328.1-1, Frame `libdrm` 2.4.134-1, Frame `wayland` 1.26.0-1, `opencv` 4.12.0-13, `onetbb`, `fmt`, `libusb`, `libglvnd`, `libx11`, `libxcb`, `libbsd`, `libffi`, `libmd`, image/math/compression closures).
  - Excludes PICO 4 overlay packages (`pico4-monado`, `pico4-basalt`) and verifies zero path overlap with [`frico_target`](../../target/README.md) so the curated overlay remains independent.

## Cleanliness & Safety Guarantees

- **Zero VM/test or simulated artifacts:** Strips/refuses QEMU smoke units, `frico-steamframe-*`/`frico-vm-*` scripts, `etc/machine-id`, `etc/hostname` (`frico-steamframe-vm`), BusyBox/initramfs `init`, mock OpenXR runtime, `frico-xr-probe`, Lavapipe (`libvulkan_lvp`, `lvp_icd`), SUID/SGID modes, and populated `/home`.
- **Fail-closed pin & path confinement:** Refuses conflicting or tampered pins, silent overwrites on overlapping paths, symlink ancestors or root-escaping symlinks, existing output directories, and repository/live-host/user-home targets. Creates a fresh private (`0700`) output root containing `base/` and `manifest.json` (`0600`).
- **Verification scope vs. origin authentication:** `verify` checks `base/` file bytes, modes, symlinks, cleanliness/confinement rules, `manifest.json` schema/counts/readiness metadata, and (when `is_shipped_default_manifests` is `true`) cross-checks declared package provenance against the shipped repo manifests. That metadata/byte consistency check does **not** cryptographically authenticate upstream package origins or replace signature verification.
- **Strictly offline at runtime:** Never downloads over the network, never executes `.INSTALL` scripts or target binaries during build/verify, and never touches physical hardware.

## CLI & Python API

Run from the repository root with `PYTHONPATH=system/base/src`:

```bash
# 1. Verify local staged FOSS archives offline without writing output
PYTHONPATH=system/base/src python3 -m frico_system_base plan \
  --inputs-dir /path/to/staged-inputs --profile xr-extended

# 2. Build a fresh private (0700) clean base tree outside the repository
PYTHONPATH=system/base/src python3 -m frico_system_base build \
  --inputs-dir /path/to/staged-inputs --profile xr-extended \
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

Importable Python API (`frico_system_base`): `plan_clean_base`, `build_clean_base`, `verify_clean_base`, `check_merged_viability`, `assemble_with_target_ext4`, `verify_sandbox_binaries`.

Pass `<OUT>/base` directly to `frico_native build --base-dir <OUT>/base` or `frico_system assemble --base-dir <OUT>/base`.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=system/base/src python3 -m unittest discover -s system/base/tests -v
```

## Scope & Known Absent Components

Every generated manifest records `boot_ready: false` and `flashable_image: false`. This minimal base is **not** a complete bootable OS or flashable image; it intentionally omits:

- `coreutils` utilities requiring `libgmp.so.10` (`basenc`, `expr`, `factor`).
- ARM64 Python 3 runtime (required by 11 curated `target/` helper scripts).
- Mesa Turnip/Zink Vulkan ICD (`freedreno_icd.aarch64.json`) and `gamescope`.
- PipeWire `1:1.6.8`, WirePlumber, and ALSA (`libasound.so.2`, needed by `overpressure-spa-alsa`).
- D-Bus (`libdbus-1.so.3`, needed by `systemd-logind` and `monado-cli`), `libopencv_calib3d.so.412` (`monado-cli`), NetworkManager, `iwd`, and BlueZ.
- Proprietary Valve Steam Client, SteamVR (`/opt/steamvr`), Qualcomm/PICO device firmware (`/usr/lib/firmware/*`), `/mnt/vendor/persist` calibration data, loadable `.ko` kernel modules, and offline ALPM/`ldconfig`/`sysusers`/`tmpfiles` hook execution.

## Licensing

Original code, tests, and documentation under `system/base/` are **MIT-licensed** ([`LICENSE`](../../LICENSE)). Staged upstream packages retain their respective upstream FOSS licenses (recorded per package in `manifest.json`), sourced from Valve/Collabora's public `holo-core-aarch64-preview` and `archlinux-deckard-hotfixes` repositories as pinned in `steamframe/`, `vm/`, and `xr/driver/`.
