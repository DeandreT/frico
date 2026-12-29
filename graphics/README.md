# Native Linux Graphics & Direct-Display Readiness (`graphics/`)

`graphics/` provides `frico-gfx-check`, an MIT-licensed native Linux Rust tool for targeting Steam Frame OS (ARM64) on standard PICO 4 (`A8110` / `phoenix`, Qualcomm `SM8250` / `SXR2130P`, Adreno 650).

Using upstream Khronos Vulkan 1.2+ and Linux DRM UAPI / sysfs interfaces (with no kernel code, upstream rewrites, or proprietary assets), `frico-gfx-check`:

1. Renders and verifies a `4320×2160` bonded dual-eye stereo frame offscreen (left eye `[0, 2160)×[0, 2160)`, right eye `[2160, 4320)×[0, 2160)`) with full in-memory readback of all `9,331,200` RGBA8 pixels, including the `x=2159 | x=2160` inter-eye seam.
2. Separates offscreen GPU readiness (`gpu_offscreen_ready`), live advertised native-mode verification (`live_display_mode_advertised`), combined gate (`hardware_ready`), and physical panel scanout (`scanout_verified`, always `false`), preventing software fallbacks, Qualcomm KGSL, non-A650 GPUs, or offline fixtures from producing a false hardware pass.
3. Validates and selects published Sharp `LS026B3SA` bonded dual-DSI `90 Hz` / `72 Hz` modes non-mutatingly from opt-in live DRM UAPI (`--drm-card`), opt-in `VK_KHR_display` (`--probe-vk-display`), read-only DRM sysfs (`--drm-sysfs-dir`), or offline mode-timing fixtures (`--modes-file`).

## Separate RAM-only presentation control

`bash graphics/native/build.sh arm64-display-test "$OUT"` builds the private
`display-test-aarch64` binary with the same offline toolchain as `arm64`.
Only the isolated RAM profile may install it as `/usr/lib/frico/display-test`.
The normal checker has no display activation switch. The control uses the
system `libdrm.so.2`, `libvulkan.so.1` and Turnip. No guest ICD is suitable.

The supervisor runs it once with `--phoenix-ram-display-test` and a pipe.
The service must exclude graphical login, SteamVR and standalone Monado for
the whole trial. The helper independently checks its boot marker, credentials,
service cgroup, environment, session state, Phoenix DT, idle MSM DSI connector
and DRM master status. It never requests a master takeover. Only an A650
matching both DRM nodes may acquire the display.

At 4320×2160 and 90 Hz the control copies the same gray cross on black to both
eyes. It waits for the first present and verifies the current encoder, CRTC,
mode and framebuffer before holding for eight seconds. It then presents black,
waits again and releases the display. Pixel values do not certify luminance.
The helper never commands the backlight. A failed wait stops submission;
if a driver hangs, the independent service timeout can interrupt cleanup.
Only an observer can confirm what appeared in the lenses.

After the pattern wait the helper requests atomic property visibility on
the existing DRM file (this includes universal planes). It reads current
state without probing, taking master or committing a mode. The connected
DSI encoder and connector `CRTC_ID` must agree. Require `ACTIVE=1`, a
valid bonded Sharp mode with the pinned clock, sync positions and totals
(907932 kHz / 4534 / 2225, rounded to 90 Hz), and exactly one routed
primary with a nonzero framebuffer covering `(0,0) 4320×2160`. The legacy
`GETCRTC` framebuffer describes the designated primary, which may differ
from the routed one. Reads are bounded to 32 planes and 64 properties per
object. Missing properties, overflow and conflicting evidence fail closed.
These sequential reads do not measure physical refresh or prove light.

Each pipe line is `FRICO_PRESENT_V2 stage reason vk hz ack kms release legacy`.
`vk` is a signed Vulkan result or `?`. The stages, starting at zero, are
gate, node, master, display, surface, swapchain, pattern, hold, black, cleanup
and done. Reasons from zero are progress, pass, gate, hardware, access, busy,
unsupported, Vulkan, timeout, KMS, cleanup and I/O. `hz` is zero until mode
selection. `ack` combines completed pattern (1) and black (2) waits. `kms`
is unchecked (0), verified (1), unavailable read (2), broken route (3),
inactive (4), wrong geometry (5), invalid or unexpected timing (6),
no routed primary (7), ambiguous evidence (8), missing framebuffer (9),
wrong destination (10), missing mode (11) or wrong refresh (12).
`legacy` records unknown (0), zero (1) or nonzero (2) `GETCRTC.fb_id`.
Release is unacquired (0),
acquired (1), released (2) or failed (3). Require successful exit **and**
`FRICO_PRESENT_V2 10 1 ? 90 3 1 2 L` with `L` equal to 1 or 2. An
interrupted stream is inconclusive. V1 mismatch code 2 identified no
specific predicate and cannot be interpreted as a V2 read failure.

For device-free unit tests use `cargo +nightly nextest run --offline --locked
--manifest-path graphics/native/Cargo.toml --features display-test --bin display-test`
with an isolated target directory. These checks cover policy, pixel content
and result sequencing. They never open a graphics device.

## Packaged DXVK prerequisites

`frico-gfx-check --dxvk-status` prints one JSON report for the first
matching Turnip Adreno 650. `--mode gpu-only` selects the same adapter;
`--mode lavapipe-test` selects Mesa Lavapipe instead. The query follows
the caller's Vulkan loader and ICD settings. It needs no login or UI and
creates no logical device, surface or swapchain.

This checks the [adapter requirements](https://github.com/doitsujin/dxvk/blob/a6764047e587178283fcde4073ae6e1410af594f/src/dxvk/dxvk_device_info.cpp#L692-L716)
of `v2.7.1-498-ga6764047e587178` in the
[ARM64 UMU-Proton 11.0-2e package](https://github.com/DeandreT/frico/issues/544#issuecomment-8100754346).
The revision identifies the rules, not any locally installed DLL.
The helper checks Vulkan 1.3, a nonempty queue family supporting both
graphics and compute, and the [required features](https://github.com/doitsujin/dxvk/blob/a6764047e587178283fcde4073ae6e1410af594f/src/dxvk/dxvk_device_info.cpp#L748-L1009).
It uses core features through 1.3. This revision still looks up the
extension names for maintenance5 and maintenance6 even on Vulkan 1.4.

`required.checks` uses true, false and null for observed support, absence
and unavailable evidence. A missing extension leaves its feature bits
unqueried. Check `selected_device` and `error` first. Exit zero means the
report was produced. `observed` covers only these default adapter checks;
WineVulkan exposure, DXVK initialization, D3D feature levels, presentation
and game compatibility remain untested.

- Without an enabled descriptor heap, DXVK needs
  [256 bytes of push constants](https://github.com/doitsujin/dxvk/blob/a6764047e587178283fcde4073ae6e1410af594f/src/dxvk/dxvk_limits.h#L22).
  The [default option](https://github.com/doitsujin/dxvk/blob/a6764047e587178283fcde4073ae6e1410af594f/src/dxvk/dxvk_options.cpp)
  disables heaps even on [automatically preferred drivers](https://github.com/doitsujin/dxvk/blob/a6764047e587178283fcde4073ae6e1410af594f/src/dxvk/dxvk_device_info.cpp#L462-L475).
  `VK_EXT_descriptor_heap` reports the name alone. The helper does not
  evaluate overrides or establish that a heap can be enabled.
- `selected_device.storageBuffer8BitAccess` is informational for this
  revision. Other DXVK releases can have different requirements.

## Packaged vkd3d-proton prerequisites

`frico-gfx-check --vkd3d-status` queries the selected Linux adapter without
rendering. See the [package-specific checks and descriptor limits](../bringup/steam-play/proton/D3D12.md#inspect-the-selected-linux-adapter)
for the separate JSON report and the Lavapipe control. The normal graphics
report, C ABI and readiness gates are unchanged.

## Stock Android offscreen diagnostic

`frico-stereo` is a separate Rust example for measuring the stock Android Vulkan
stack. It uses the public loader, the first enumerated device and a graphics
queue. It creates no surface or swapchain. The result describes offscreen
readback only. Linux boot, Turnip, DRM, panel scanout and `hardware_ready`
remain independent.

Build from the repository root with a private existing `OUT` directory, the
locked Cargo dependencies, nightly Rust with `aarch64-linux-android`,
`glslangValidator` and `spirv-val`. Set `ANDROID_NDK_ROOT` to the Linux NDK
(r29, API 29). The host controls use Bubblewrap and Mesa Lavapipe.

```bash
bash graphics/native/stereo.sh host "$OUT"
bash graphics/native/stereo.sh android "$OUT"
```

The Android build prints the executable path and SHA-256. An authorized
operator can verify the temporary shell executable against this digest,
run it with no arguments and then with `--stale` after a pass, and remove it.
Limit each invocation to 15 seconds. Each frame has a three-second fence wait.

The first frame uses the canonical eye pattern. The second reverses the
shader eye IDs while keeping both 2160×2160 regions fixed. The CPU checks
every RGBA8 pixel against the expected pattern for its frame and region,
including the four columns on each side of the seam. `--stale` repeats the
first pattern to exercise mismatch detection. Exit codes: 0 verified, 1 Vulkan
or setup error, 2 usage, 3 pixel mismatch.

The shader line distinguishes checked-in SPIR-V 1.5 (loader and device
support Vulkan 1.2) from the same GLSL compiled for Vulkan 1.0. The host
control exercises both paths using `--compat` for the latter.

## Upstream Hardware and Interface Contract

Pinned public FOSS references (technical references only; no upstream code bundled):

- Bonded dual-DSI panels and modes ([`overpressure/linux` `phoenix/7.2` commit `dc26a086d9744a3fbc6f0adedd0927ea4422a67f`](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/panel/panel-pico4-ls026b3sa.c), `panel-pico4-ls026b3sa.c`):
  - Two Sharp `LS026B3SA` `2160×2160` LCD panels bonded side-by-side over dual 4-lane MIPI-DSI with DSC 1.1 (`4 × 540×16` slices/line, 8 bpc, 8 bpp, 2 slices/packet), exposed as one `4320×2160` (`92×46 mm`) `DRM_MODE_CONNECTOR_DSI` connector on `drm/msm`.
  - 90 Hz preferred: `clock = 907932 kHz`, `h = 4320 / 4428 / 4468 / 4534`, `v = 2160 / 2217 / 2221 / 2225` (`~90.000 Hz`).
  - 72 Hz VFP (`dfps_immediate_porch_mode_vfp`): `clock = 907932 kHz`, `h = 4320 / 4428 / 4468 / 4534`, `v = 2160 / 2773 / 2777 / 2781` (`~72.006 Hz`).
- Adreno 650 / Mesa Turnip identity (upstream Mesa `freedreno_devices.py`, `freedreno_dev_info.c`, `tu_device.cc`, `tu_knl_drm_msm.cc`, and mainline Linux `a6xx_catalog.c`):
  - Requires `driverID == VK_DRIVER_ID_MESA_TURNIP` (`18`), `deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU` (`1`), `vendorID == 0x5143`, and non-zero `deviceID` matching `(deviceID & 0xFFFFFF00) == 0x06050000` (e.g., `0x06050002` on SM8250 v2.1; excludes `minor != 0` siblings, `deviceID == 0`, Adreno 750 `0x43051401`, and Qualcomm KGSL `driverID == 8`).
- Direct-mode extensions and UBWC ([`overpressure/packages` commit `a78867170d00cbc4cfc6854eb6968813da10eaf3`](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix) and https://docs.overpressure.org/phoenix/docs/internals/graphics/):
  - Direct-mode extensions checked: `VK_KHR_surface`, `VK_KHR_display`, `VK_EXT_acquire_drm_display`, `VK_KHR_swapchain`, `VK_EXT_display_control`, `VK_EXT_image_drm_format_modifier`, `VK_EXT_physical_device_drm`, `VK_KHR_external_semaphore_fd`, `VK_KHR_external_memory_fd`.
  - Adreno 650 UBWC (`DRM_FORMAT_MOD_QCOM_COMPRESSED`, `0x0500000000000001`) excludes `VK_IMAGE_USAGE_STORAGE_BIT`; `frico-gfx-check` omits storage usage on its stereo render target and reports UBWC modifier flags.
  - Unprobed DSI connector hazard: detects `status=unknown` or fallback `1024×768` mode before `pico4-panel-probe` runs.
- Gamescope mandatory Vulkan device extensions ([`ValveSoftware/gamescope` commit `ea3579ed612151eaa005d526a2533e8932854f58`, `src/rendervulkan.cpp` L575–L607](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/src/rendervulkan.cpp#L575-L607), built by `overpressure-gamescope 3.16.28-1` from `overpressure/packages@a7886717`):
  - `CVulkanDevice::createDevice()` unconditionally requires four Vulkan device extensions: `VK_KHR_external_memory_fd`, `VK_EXT_external_memory_dma_buf`, `VK_KHR_external_semaphore_fd`, and `VK_EXT_robustness2`.
  - `frico-gfx-check` reuses its per-device `vkEnumerateDeviceExtensionProperties` pass to report all four extensions under both `devices[].extensions` and `gamescope_required_extensions` (per-device and report-level summary).
  - Status distinguishes enumerated presence (`ready`), enumerated missing extension names (`missing_required_extensions`, populating `missing`), failed/incomplete enumeration (`enumeration_failed`, emitting `null` under `required` and `missing: []`), and unqueried cases (`unqueried`, e.g., zero physical devices on no-GPU Turnip, failed Vulkan init, `--skip-render`, or no mode-selected device).
  - This check reports **required extensions only** (`scope: "required_extensions_only"`), remains strictly independent of offscreen stereo rendering, direct-display gates, `gpu_offscreen_ready`, `hardware_ready`, and `scanout_verified`, and never claims physical GPU support, scanout, or compositor readiness.

## Layout

```text
graphics/
├── Makefile                               # Native, ARM64 cross-build, shader regen, offline test, guest runner
├── README.md
├── manifests/
│   ├── holo_core_arm64_lavapipe.json      # Pinned Holo Core mash-20251118.3 ARM64 lavapipe closure (24 FOSS pkgs)
│   └── steamframe_arm64_turnip.json       # Pinned Steam Frame / PICO 4 ARM64 Turnip ICD closure (20 FOSS pkgs)
├── shaders/
│   ├── stereo_eye.vert                    # MIT GLSL 450 fullscreen triangle
│   └── stereo_eye.frag                    # MIT GLSL 450 per-eye quadrant + 4 px seam pattern
├── native/
│   ├── Cargo.toml / Cargo.lock             # Standalone graphics-check crate and public binary
│   ├── build.sh / build.rs                 # Offline builds and build-time C/DRM bindings
│   ├── abi.c / abi.h                       # Header-backed DRM ioctls, ICD handshake and SPIR-V access
│   └── src/                               # CLI, display readings, Vulkan, verification and reports
├── src/
│   ├── frico_pico4_gfx.h                  # Public C ABI and PICO 4 contract constants
│   └── frico_stereo_shaders.h             # Embedded Vulkan 1.2 SPIR-V (spirv-val checked)
├── tools/
│   ├── gen_shader_header.py               # Reproducible GLSL -> SPIR-V -> C header generator
│   ├── run_arm64_guest_lavapipe.py        # Public offline ARM64 guest verifier entry point
│   └── _guest_graphics/                   # Pin intake, sandboxing and per-profile controls
└── tests/
    ├── test_aarch64_harness.c             # Static ARM64 (qemu-aarch64) core/policy/display unit harness
    ├── fixtures/                          # Synthetic DRM sysfs trees and mode timing fixtures
    └── run_tests.sh                       # Self-cleaning offline test suite (uses ${TMPDIR:-/tmp})
```

## Requirements

- Host build: installed Rust nightly, the locked Cargo dependencies already cached for offline use, a C11 compiler and libclang, Khronos Vulkan headers (`/usr/include/vulkan/{vulkan.h,vk_icd.h}`), Linux DRM UAPI headers (`<drm/drm.h>`, `<drm/drm_mode.h>`, `<drm/drm_fourcc.h>`), and `libvulkan.so.1`. Host tests also need `cargo-nextest`, `bwrap`, Mesa lavapipe (`/usr/share/vulkan/icd.d/lvp_icd.json`), and Python 3.10+. Optional shader regeneration: `glslangValidator` and `spirv-val`.
- ARM64 cross-build: the same nightly with `rust-src` and its bundled vendor directory, Clang, and Zig (`aarch64-linux-gnu.2.31` by default). The static ABI harness also needs the installed nightly `aarch64-unknown-linux-musl` target and `qemu-aarch64`.
- Optional ARM64 guest verification (`test-arm64-guest`): `bwrap`, `bsdtar`, `qemu-aarch64`, and an offline `--inputs-dir` containing the pinned FOSS packages (Turnip profile: 20 packages / 77.37 MiB; lavapipe profile: 24 packages / 138.64 MiB; combined deduplicated: 30 packages / 151.25 MiB, capped at 350 MiB). Explicit opt-in HTTPS staging (`--fetch-only --dest <NEW_DIR>` or `--fetch-ephemeral`) reuses root `tools/frico_dev.py` read-only. Guest execution runs offline and device-isolated under `bwrap --unshare-all`.
- Target PICO 4 hardware prerequisites: ARM64 Linux (`drm/msm`, `panel-pico4-ls026b3sa`, `msm.dpu_use_planar_cac=0`), device-owned Adreno 650 firmware (`a650_gmu.bin`, `a650_sqe.fw`, `a650_zap.*`), `vulkan-icd-loader`, `overpressure-libdisplay-info` (`libdisplay-info.so.1`), Steam Frame `systemd-libs` (`257.7-2.2`) / `libdrm` / `wayland`, and `deckard-mesa-linux-aarch64` (`/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json` -> `/usr/lib/libvulkan_freedreno.so`).

## Build and Test Commands

Offline archive verification needs the checkout's matching, trusted prebuilt
`frico-rs`. Set `FRICO_RS_BIN=/absolute/path/to/frico-rs` before running
`test-arm64-guest` or `--fetch-ephemeral`; see
[offline Rust pairing](../docs/python-tooling.md#offline-rust-pairing-for-developer-suites).
Help, manifest planning, and `--fetch-only` do not need an engine. Before
building the guest checker, the runner takes private Rust-verified archive
snapshots. Both tar listing and extraction read those same snapshots.

```bash
# Build native (direct -lvulkan and dlopen libvulkan.so.1) and Linux ARM64 binaries
make -C graphics linux linux-dlopen linux-arm64 OUT_DIR=/path/to/build

# Run offline host-GPU-isolated test suite (uses ${TMPDIR:-/tmp}, self-cleaning)
make -C graphics test

# Optional: explicitly stage pinned FOSS ARM64 Turnip + lavapipe archives into a new private directory
python3 graphics/tools/run_arm64_guest_lavapipe.py \
  --fetch-only --dest /path/to/new-private-dir --profile all

# Run offline ARM64 guest verification (Turnip no-GPU ICD negotiation + lavapipe 4320x2160 stereo)
make -C graphics test-arm64-guest GUEST_INPUTS_DIR=/path/to/new-private-dir GUEST_PROFILE=all

# One-shot ephemeral fetch + verify + cleanup under ${TMPDIR:-/tmp}
TMPDIR=/path/to/tmp python3 graphics/tools/run_arm64_guest_lavapipe.py --fetch-ephemeral --profile all

# Remove only project build outputs in OUT_DIR
make -C graphics clean
```

The Make targets preserve the executable names `frico-gfx-check`, `frico-gfx-check-dlopen`, and `frico-gfx-check-aarch64`. Build overrides include `CC`, `CARGO`, `RUST_TOOLCHAIN`, `ZIG`, `GLIBC_TARGET`, `VULKAN_INCLUDE_DIR`, `VK_VIDEO_INCLUDE_DIR`, and `OUT_DIR`. `PYTHON` selects the interpreter for the test and guest entry points. The ARM64 Python runner builds the locked crate with the same builder as `make linux-arm64`.

Native C consumers can keep including `graphics/src/frico_pico4_gfx.h`. Build the Rust static library with `cargo +nightly build --manifest-path graphics/native/Cargo.toml --offline --locked --release --lib --target-dir /path/to/build` and link `libgraphics_check.a` with the platform C toolchain (`-ldl -lpthread -lm` on the GNU/Linux host). Callers that compiled the former C implementation directly need to change their link inputs; exported functions and struct layouts are unchanged.

### Target PICO 4 Usage (Opt-In Live Probes)

No device node or display API is opened automatically. Pass an explicit display option when running on PICO 4 hardware:

```bash
# Full hardware gate (Turnip A650 offscreen 4320x2160 stereo + live DRM mode/Hz check)
VK_DRIVER_FILES=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json \
  ./frico-gfx-check-aarch64 --mode hardware --target-hz 90 --drm-card /dev/dri/card0

# Verify live mode/Hz via read-only VK_KHR_display enumeration
VK_DRIVER_FILES=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json \
  ./frico-gfx-check-aarch64 --mode hardware --target-hz 72 --probe-vk-display

# Headless Turnip A650 offscreen GPU check without live display probe (hardware_ready=false)
VK_DRIVER_FILES=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json \
  ./frico-gfx-check-aarch64 --mode gpu-only

# Offline/sysfs display validation without opening /dev/dri/card0 or running Vulkan
./frico-gfx-check-aarch64 --skip-render --drm-sysfs-dir /sys/class/drm
```

Note on Linux primary DRM nodes: `--drm-card` opens the node `O_RDONLY` and issues only read-only `DRM_IOCTL_VERSION`, `DRM_IOCTL_MODE_GETRESOURCES`, and probe-free `DRM_IOCTL_MODE_GETCONNECTOR` ioctls (never `SETMASTER`, `SETCRTC`, or atomic commits). On Linux, however, the first opener of a primary `/dev/dri/cardN` node when no master is active can implicitly hold DRM master until closed. Use `--drm-sysfs-dir /sys/class/drm` to avoid opening a primary node (noting kernel sysfs `modes` reports resolution only and cannot verify refresh rate). On `--drm-sysfs-dir`, both `msm` and Phoenix's `msm_dpu` platform driver binding are recognized while preserving the raw reported driver name; `--drm-card` and `--modes-file` continue to require the `DRM_IOCTL_VERSION` driver string `msm`.

## Readiness Semantics and Limits

| Field / Verdict | Meaning |
|---|---|
| `gpu_offscreen_ready` | Mesa Turnip Adreno 650 (`0x060500xx`) + required direct-display extensions + verified `4320×2160` offscreen stereo readback. |
| `live_display_mode_advertised` | Live `--drm-card` or `--probe-vk-display` confirmed a bonded `4320×2160` mode matching `--target-hz` (`90` or `72` Hz within ±1%). Never set by `--modes-file` or `--drm-sysfs-dir`. |
| `hardware_ready` | True only in `--mode hardware` when both `gpu_offscreen_ready` and `live_display_mode_advertised` are true. |
| `scanout_verified` | Always `false`. This tool verifies offscreen rendering and advertised modes only; it does not perform KMS atomic commits, `VK_EXT_acquire_drm_display` presentation, DSC scanout, or vblank pacing. |
| `software_test_passed` | True only in `--mode lavapipe-test` against explicit Mesa lavapipe (`hardware_ready` and `gpu_offscreen_ready` remain `false`). |
| `icd_loaded_no_gpu` | Khronos Vulkan loader created a `VkInstance` and the explicit ICD passed `dlopen(RTLD_NOW)` and Khronos loader-ICD interface negotiation, with `0` physical GPUs enumerated. Distinct from `vulkan_init_failed` (missing manifest or missing shared library) and `fallback_software_rejected` (software renderer rejected in `hardware`/`gpu-only` mode). Always leaves `hardware_ready=false` and `gamescope_required_extensions.status="unqueried"` (`reason="no_physical_devices"`). |
| `gamescope_required_extensions` | Per-device and report-level summary of Gamescope's 4 mandatory Vulkan device extensions (`VK_KHR_external_memory_fd`, `VK_EXT_external_memory_dma_buf`, `VK_KHR_external_semaphore_fd`, `VK_EXT_robustness2`). Reports `ready`, `missing_required_extensions`, `enumeration_failed`, or `unqueried` (`scope="required_extensions_only"`). Strictly independent of offscreen stereo rendering and `hardware_ready`; never implies physical GPU support, scanout, or compositor readiness. |

### Limits

- Physical PICO 4 hardware is not verified here: live Adreno 650 Turnip execution, Qualcomm GPU firmware, `drm/msm` + `panel-pico4-ls026b3sa` DSI/DSC scanout, UBWC `DRM_FORMAT_MOD_QCOM_COMPRESSED` allocation, and SteamVR direct-mode frame pacing (`pico4-swapchain-usage`) require real hardware.
- In an isolated CPU-only query, pinned ARM64 Mesa Lavapipe `25.2.7` (`llvmpipe`, CPU) advertises `VK_KHR_external_memory_fd`, `VK_EXT_external_memory_dma_buf`, and `VK_EXT_robustness2` but lacks `VK_KHR_external_semaphore_fd` (`status="missing_required_extensions"`). This CPU software-renderer result does **not** determine physical PICO 4 Mesa Turnip support, which must be verified on real Adreno 650 hardware.
- No kernel code, firmware, or proprietary Valve binaries (`deckard-vulkan-layers-*`, SteamVR, Steam Client) are included.
- `tools/run_arm64_guest_lavapipe.py` runs `frico-gfx-check-aarch64` under `bwrap` + `qemu-aarch64` against two pinned FOSS closures: Steam Frame / PICO 4 Turnip (`deckard-mesa-linux-aarch64`, `vulkan-icd-loader`, `overpressure-libdisplay-info`, `systemd-libs 257.7-2.2`, `libdrm 2.4.134`, `wayland 1.26.0`) verifying ARM64 ELF closure, ICD negotiation, `vkCreateInstance`, 0-GPU enumeration, and negative missing-library/manifest handling with no GPU or simulated device; and Holo Core `mash-20251118.3` lavapipe (`vulkan-swrast`, `systemd-libs 258.2-2`) verifying `4320×2160` stereo readback and software-fallback rejection.
