# Isolated ARM64 Monado Driver, Linkage & Stereo Frame Harness (`xr/driver/`)

MIT-licensed offline verification harness and pinned FOSS ARM64 dependency closures for testing published `overpressure/packages` `2026.12.6` (commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`) PICO 4 XR binaries against Steam Frame / Holo Core ARM64 libraries inside closed `bwrap --unshare-all --clearenv` + `qemu-aarch64` user-mode sandboxes:

1. **Standalone 31-package `driver_monado.so` closure (`run`):** verifies `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` loads eagerly via `dlopen(RTLD_NOW | RTLD_LOCAL)` (including OpenCV 4.12 `*.so.412`) and serves the Valve OpenVR `HmdDriverFactory` ABI without calling `Init()`.
2. **8-package `monado-service` + `pico4-basalt` linkage delta (`check-service-basalt`):** verifies eager dynamic linkage (`ld-linux-aarch64.so.1 --list`) for `/usr/bin/monado-service` and `/usr/lib/libbasalt.so.2.0.1`, plus `vit_api_get_version()` export checks on `libbasalt.so.2.0.1` without invoking tracking or camera APIs.
3. **End-to-end ARM64 `XR_KHR_vulkan_enable2` stereo frame diagnostic (`check-stereo-frame`):** runs genuine ARM64 `/usr/bin/monado-service` (`SIMULATED_ENABLE=1`, `XRT_COMPOSITOR_NULL=1`), Holo Core `libopenxr_loader.so.1.1.53`, `libopenxr_monado.so`, and Mesa Lavapipe (`vulkan-swrast`) to verify full OpenXR session lifecycle transitions, stereo swapchain creation/acquisition, distinct per-eye Vulkan rendering with synchronized GPU→CPU pixel readback, swapchain release, non-empty projection-layer frame submission, negative error controls, and the preserved `XR_MND_headless` path.
4. **[Direct Basalt VIT diagnostic](BASALT_VIT.md) (`vit-diagnostic`):** opt-in Rust stereo/IMU motion and control checks against the pinned ARM64 estimator in isolated user-mode QEMU.

## Scope and Emulation Boundaries

- **Emulation vs. physical hardware:** `check-stereo-frame` uses Monado's simulated HMD, null compositor, and CPU Mesa Lavapipe inside isolated user-mode emulation. It never proves physical PICO 4 Adreno 650 GPU rendering, optical tracking, controller hardware, or physical LCD panel scanout.
- **Explicit software-GPU gate:** `frico-xr-stereo-frame` rejects `VK_PHYSICAL_DEVICE_TYPE_CPU` renderers by default unless `--allow-software-gpu` is explicitly passed; omitting it is verified as a negative control.
- **No proprietary payloads or host mutation:** excludes Valve SteamVR, Steam Client, firmware, and calibration blobs; performs zero network access during verification; requires a fresh empty non-symlink `--work-dir` outside inputs and rejects symlink traversal (`O_CREAT | O_EXCL | O_NOFOLLOW`).

## Components

- [driver-smoke/](driver-smoke/) — Rust ARM64 GNU/native Linux probe for `driver_monado.so` `HmdDriverFactory` and `libbasalt.so.2.0.1` `--vit` checks. The [C++ boundary](src/frico_driver_smoke.cpp) reads the OpenVR interface identifiers from Valve's header and makes the single `GetInterfaceVersions()` virtual call.
- [stereo-frame/](stereo-frame/) — Rust OpenXR `XR_KHR_vulkan_enable2` and Vulkan client, installed by the build helper as `frico-xr-stereo-frame`. It checks every pixel of both eyes before projection submission and supports `--mode render`, `--mode negative-missing-graphics-req`, and `--mode negative-lifecycle-order`.
- [manifests/pico4_driver_monado_closure.json](manifests/pico4_driver_monado_closure.json) — Pinned 31-package / 51-ELF-member FOSS ARM64 closure for `driver_monado.so`.
- [manifests/pico4_monado_basalt_delta.json](manifests/pico4_monado_basalt_delta.json) — Pinned 8-package / 13-ELF-member delta for `monado-service` and `pico4-basalt`.
- [frico_xr_driver/smoke.py](frico_xr_driver/smoke.py) & [frico_xr_driver/stereo_frame.py](frico_xr_driver/stereo_frame.py) — Python 3.10+ stdlib-only CLI and integration API (`python3 -m frico_xr_driver`).
- [tests/test_driver_smoke.py](tests/test_driver_smoke.py) & [tests/test_stereo_frame.py](tests/test_stereo_frame.py) — Offline `unittest` suites (zero downloads or third-party binaries).

## Requirements

- Python 3.10+ (standard library only; `.pkg.tar.zst` requires Python 3.14+ `compression.zstd` or `zstd`).
- Package verification (`verify-inputs`, package-backed smoke commands, and the VM driver-probe closure) requires the matching trusted `frico-rs` (in the Python installation's `bin` directory, or an absolute `FRICO_RS_BIN`). Archive consumers decode private copies of Rust-verified bytes. Help and manifest-only inspection do not require the engine.
- Sandbox execution (`run`, `check-service-basalt`, `check-stereo-frame`): `bwrap`, `qemu-aarch64`, `zig` (ARM64 compilation), host C/C++ compiler, Khronos OpenXR & Vulkan headers (`/usr/include/openxr`, `/usr/include/vulkan`), Valve BSD-3-Clause `openvr_driver.h` (`/usr/include/openvr`), and locally staged verified `.pkg.tar.zst` archives.

## CLI Usage

Run from the repository root with `PYTHONPATH=xr/driver` (all commands support `--format json`):

```bash
# Inspect pinned deltas and stereo frame contract
PYTHONPATH=xr/driver python3 -m frico_xr_driver integration-delta --format json
PYTHONPATH=xr/driver python3 -m frico_xr_driver service-basalt-delta --format json
PYTHONPATH=xr/driver python3 -m frico_xr_driver stereo-frame-contract --format json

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

# Run isolated ARM64 XR_KHR_vulkan_enable2 stereo frame render, readback, submission & negative controls
PYTHONPATH=xr/driver python3 -m frico_xr_driver check-stereo-frame \
  --pkg-dir /path/to/51-service-pkgs \
  --work-dir /path/to/private/empty-workdir-sf \
  --frames 2 \
  --timeout 60 \
  --format json
```

## Stereo Frame Verification Cases (`check-stereo-frame`)

- **`stereo_vulkan_render` (positive):** genuine `monado-service` + Lavapipe + `XR_KHR_vulkan_enable2`; verifies lifecycle transitions (`IDLE → READY → SYNCHRONIZED → VISIBLE → FOCUSED → ... → STOPPING`), `VK_FORMAT_R8G8B8A8_UNORM` stereo swapchains (`320×240`), distinct per-eye Vulkan renders (left: red background + blue center quadrant; right: green background + yellow center quadrant), synchronized `vkCmdCopyImageToBuffer` + fence CPU readback of 100% of pixels (`76,800` pixels/eye, `0` mismatches, distinct FNV-1a checksums), swapchain release, monotonic `predictedDisplayTime`, and non-empty 2-view `XrCompositionLayerProjection` submission across multiple frames.
- **Negative controls:**
  - `stereo_negative_no_icd`: genuine service without Vulkan ICD fails cleanly with Vulkan error evidence and `0` frames submitted.
  - `stereo_negative_software_gpu_rejected`: Lavapipe CPU renderer is rejected without `--allow-software-gpu` before `xrCreateSession`.
  - `stereo_negative_missing_graphics_req`: omitting `xrGetVulkanGraphicsRequirements2KHR` returns `XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING`.
  - `stereo_negative_lifecycle_order`: out-of-order `xrWaitFrame`/`xrEndSession` before `xrBeginSession` return `XR_ERROR_SESSION_NOT_RUNNING`, and `xrReleaseSwapchainImage` without acquire plus `xrEndFrame` without begin return `XR_ERROR_CALL_ORDER_INVALID`.
  - `stereo_negative_no_service`: genuine loader + `libopenxr_monado.so` without running `monado-service` returns `XR_ERROR_RUNTIME_FAILURE`.
- **`preserved_headless_session_control`:** confirms the existing `XR_MND_headless` path remains intact and distinct from Vulkan swapchain rendering.

## Opt-in OpenVR Driver Lifecycle (`frico_xr_driver.openvr_lifecycle`)

See [`OPENVR_LIFECYCLE.md`](OPENVR_LIFECYCLE.md) for the separate opt-in ARM64
OpenVR lifecycle diagnostic, stock `-41` registration-only verification,
full-mode refusal for stock `-41`, and the deterministic offline cross-build
recipe for the pinned repaired simulation driver. It never runs as part of
`run` (whose never-`Init()` contract is unchanged) or default offline tests.

## Python Integration API

- `verified_driver_guest_entries(manifest, pkg_dir)` — validates archive digests, verifies ELF64 AArch64 members, and returns `CpioEntry` objects for initramfs/VM composition.
- `compile_smoke_probe(...)`, `validate_smoke_output(...)`, `validate_vit_smoke_output(...)`, `load_service_basalt_delta()`, `compose_service_basalt_manifest(...)`.
- `stereo_frame_contract()`, `compile_stereo_frame_client(...)`, `evaluate_stereo_frame_outcome(...)`, `run_stereo_frame_diagnostic(...)`.

The driver smoke probe builds offline with nightly Cargo and the checked-in lockfile. Native builds use a C++17 compiler and mold; ARM64 builds use Zig for the OpenVR boundary and the GNU glibc link (2.34 by default). Provision the matching ARM64 GNU Rust standard library or nightly `rust-src` with its vendor directory before building. `openvr_include_dir` supplies `openvr_driver.h`; `smoke_src` supplies the C++ boundary source. The Python helpers still stage the verified sysroot and launch it in bwrap with `qemu-aarch64 -cpu cortex-a76` by default.

The probe returns 0 on success, 1 on loader or ABI failure, and 2 on invalid arguments. Driver mode queries `IServerTrackedDeviceProvider_004` and `IVRWatchdogProvider_001`, requires rejection of the unsupported interface with code 105, and reads the server's interface-version list. `--no-watchdog` makes the watchdog result optional while still querying and reporting it. `--vit` calls only `vit_api_get_version()` and checks the other required exports by name. The driver probe never calls `Init()`, `Cleanup()`, or `RunFrame()`; the service check only asks the dynamic loader to list dependencies.

The stereo client builds offline from locked Cargo dependencies and the supplied Khronos OpenXR/Vulkan headers. It uses nightly Rust, Clang/libclang for header bindings, and Zig for the ARM64 GNU glibc 2.34 link. ARM64 builds need the matching GNU Rust standard library or the installed nightly `rust-src` vendor directory. The standard and visible-capture clients share one build helper; only the private visible capture enables `/run/xr/count` progress publication and acknowledgement. Both use the same renderer, full-pixel comparison and submission checks. The visible build is fixture-scoped and does not imply headset readiness.

Run the stereo client's Rust lifecycle and readback fixtures with `cargo +nightly nextest run --offline --locked --manifest-path xr/driver/stereo-frame/Cargo.toml`.

The test-only `frico-xr-headless-session-check` binary shares this crate's OpenXR
loader and header-derived ABI. The `headless-session` build without default
features needs only OpenXR headers and checks the genuine `XR_MND_headless`
session, refresh-rate and simulated pose results. The diagnostics run it under
the separate Rust sandbox supervisor in `xr/tests/sandbox-exec/`.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/driver python3 -m unittest discover -s xr/driver/tests -v
```

## Sources & Licenses

- Original `xr/driver/` source code is licensed under MIT (see repository root `LICENSE`).
- Upstream pinned FOSS runtime binaries and specs: [overpressure/packages `2026.12.6`](https://github.com/overpressure/packages/releases/tag/2026.12.6), [Monado (`BSL-1.0`)](https://gitlab.freedesktop.org/monado/monado), [Khronos OpenXR 1.1 (`XR_KHR_vulkan_enable2`)](https://registry.khronos.org/OpenXR/specs/1.1/html/xrspec.html), [Khronos Vulkan](https://registry.khronos.org/vulkan/), and [Valve OpenVR (`BSD-3-Clause`)](https://github.com/ValveSoftware/openvr).
