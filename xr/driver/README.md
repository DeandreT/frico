# Isolated ARM64 `driver_monado.so` & Monado/Basalt Linkage Harness (`xr/driver/`)

MIT-licensed offline verification harness and pinned FOSS ARM64 dependency closures for testing published `overpressure/packages` `2026.12.6` (commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`) PICO 4 XR binaries against matching Steam Frame / Holo Core ARM64 libraries inside an isolated `bwrap --unshare-all --clearenv` + `qemu-aarch64` user-mode sandbox:

1. Standalone 31-package `driver_monado.so` closure: verifies `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` loads eagerly via `dlopen(RTLD_NOW | RTLD_LOCAL)` (including OpenCV 4.12 `*.so.412` and transitive libraries) and serves the open `ValveSoftware/openvr` `HmdDriverFactory` ABI without calling `Init()`.
2. Minimal 8-package `monado-service` + `pico4-basalt` linkage delta: verifies dynamic linkage (`LD_WARN=yes LD_BIND_NOW=yes ld-linux-aarch64.so.1 --list`, without launching the daemon) for `/usr/bin/monado-service` and `/usr/lib/libbasalt.so.2.0.1`, plus `dlopen(RTLD_NOW | RTLD_LOCAL)` and `vit_api_get_version()` export checks on `libbasalt.so.2.0.1` without calling tracking or camera APIs.

## Scope and Boundaries

- User-mode load and ABI verification only: never calls `IServerTrackedDeviceProvider::Init()`, `IVRWatchdogProvider::Init()`, `monado-service`, or any Basalt tracking/camera/IMU API; never activates services or accesses DRM/SLPI/ADSP/SPI19/UART1 hardware or live SteamVR IPC.
- No proprietary or redistributed binaries: excludes Valve SteamVR, Steam Client, EULA payloads, and firmware; performs zero network access during execution.
- Strict staging safety: `stage_verified_sysroot()` requires a fresh empty non-symlink output directory, validates entries and parent-directory collisions in memory before writing, rejects symlink traversal on parent components, and writes regular files with `O_CREAT | O_EXCL | O_NOFOLLOW`.

## Components

- [src/frico_driver_smoke.cpp](src/frico_driver_smoke.cpp) — Minimal C++17 ARM64/native smoke probe (`zig c++ -target aarch64-linux-gnu.2.34`, linking only `libc.so.6`):
  - Default mode (`frico-driver-smoke <driver_so>`): `dlopen(RTLD_NOW | RTLD_LOCAL)`, `dlsym("HmdDriverFactory")`, queries `IServerTrackedDeviceProvider_004` and `IVRWatchdogProvider_001`, verifies unsupported interface rejection (`IVRDriver_FricoUnsupported_999` -> `NULL`, `VRInitError_Init_InterfaceNotFound` = `105`), reads `IServerTrackedDeviceProvider::GetInterfaceVersions()`, collects `dl_iterate_phdr()` objects and isolation facts, and calls `dlclose()`.
  - `--vit` mode (`frico-driver-smoke --vit <libbasalt_so>`): `dlopen(RTLD_NOW | RTLD_LOCAL)`, calls only `vit_api_get_version(&major, &minor, &patch)`, checks core VIT symbol exports via `dlsym()` (`tracking_api_called: false`), collects linkmap and isolation facts, and calls `dlclose()`.
- [manifests/pico4_driver_monado_closure.json](manifests/pico4_driver_monado_closure.json) — Pinned 31-package / 51-ELF-member FOSS ARM64 closure for `driver_monado.so` (115.23 MB compressed; all 30 Steam Frame / Holo Core packages match `overpressure/packages` commit `a78867170d00cbc4cfc6854eb6968813da10eaf3` `packages.lock`).
- [manifests/pico4_monado_basalt_delta.json](manifests/pico4_monado_basalt_delta.json) — Pinned 8-package / 13-ELF-member delta (2.06 MB compressed; 117.29 MB combined) for `/usr/bin/monado-service` and `/usr/lib/libbasalt.so.2.0.1`, adding `pico4-basalt`, `vulkan-icd-loader`, and 6 `packages.lock`-matched FOSS libraries (`fmt`, `libbsd`, `libdrm`, `libffi`, `libmd`, `wayland`) plus extra members from base `pico4-monado`, `opencv`, `libxcb`, and `libx11`.
- [frico_xr_driver/](frico_xr_driver/) — Python 3.10+ stdlib-only package (`python3 -m frico_xr_driver`).
- [tests/test_driver_smoke.py](tests/test_driver_smoke.py) — Offline `unittest` suite (zero downloads or third-party binaries).

## Requirements

- Python 3.10+ (standard library only; `.pkg.tar.zst` requires Python 3.14+ `compression.zstd` or a host `zstd` binary).
- Sandbox execution (`run`, `check-service-basalt`): `bwrap`, `qemu-aarch64`, `zig` (for ARM64 probe compilation), Valve's open BSD-3-Clause `openvr_driver.h` (default `/usr/include/openvr`), and locally staged verified `.pkg.tar.zst` archives.

## CLI Usage

Run from the repository root with `PYTHONPATH=xr/driver` (all commands support `--format json`):

```bash
# Inspect the 31-package driver_monado.so delta
PYTHONPATH=xr/driver python3 -m frico_xr_driver integration-delta --format json

# Inspect the 8-package monado-service + pico4-basalt delta
PYTHONPATH=xr/driver python3 -m frico_xr_driver service-basalt-delta --format json

# Verify local 31-package archives offline against pinned SHA-256 digests
PYTHONPATH=xr/driver python3 -m frico_xr_driver verify-inputs --pkg-dir /path/to/pkgs

# Run isolated ARM64 driver_monado.so dlopen(RTLD_NOW) + HmdDriverFactory check
PYTHONPATH=xr/driver python3 -m frico_xr_driver run \
  --pkg-dir /path/to/pkgs \
  --work-dir /path/to/private/empty-workdir \
  --timeout 30

# Run isolated ARM64 ld.so --list linkage checks for monado-service + libbasalt and Basalt --vit check
PYTHONPATH=xr/driver python3 -m frico_xr_driver check-service-basalt \
  --pkg-dir /path/to/pkgs \
  --work-dir /path/to/private/empty-workdir-sb \
  --timeout 30
```

## Python Integration API

- `verified_driver_guest_entries(manifest, pkg_dir) -> list[CpioEntry]` — validates archive sizes/SHA-256s, extracts allowlisted driver libraries and `driver_monado.so`, verifies member SHA-256, size, ELF64 AArch64 header, and GNU Build ID in memory, and returns `CpioEntry` objects for initramfs/VM composition.
- `compile_smoke_probe(output_bin, ..., arch="aarch64")` — cross-compiles `frico_driver_smoke.cpp` for ARM64 (`DT_NEEDED: libc.so.6` only).
- `validate_smoke_output(manifest, probe_json, *, allow_empty_mnt=False) -> list[str]` — validates probe output; default requires `/mnt` absent, while `allow_empty_mnt=True` permits an empty FHS `/mnt` inside a QEMU guest (`mnt_entry_count == 0`) while still rejecting non-empty `/mnt`, non-empty `/home`, `/dev/dri`, `/dev/bus/usb`, `init_called != False`, or non-sysroot objects.
- `load_service_basalt_delta()` and `compose_service_basalt_manifest(base_manifest, delta)` — composes the 31-package driver manifest with the 8-package service/Basalt delta into a `DriverClosureManifest`.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/driver python3 -m unittest discover -s xr/driver/tests -v
```
