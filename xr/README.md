# Frico Userspace OpenXR & PICO 4 XR Compatibility (`xr/`)

`xr/` provides MIT-licensed userspace verification tools, SteamVR contract validators, and isolated ARM64 Monado diagnostics for **Frico** (native **Steam Frame OS** / ARM64 SteamOS on **PICO 4**):

1. **`frico-xr-probe` (`src/`, `android/`, `tools/compare_reports.py`)** — Read-only OpenXR capability probe querying any OpenXR runtime through standard Khronos loader APIs without a graphics session. Primary target is Linux ARM64 (`aarch64-linux-gnu`), with Linux `x86_64` for reference comparison and a supplementary Android `arm64-v8a` (API 29) JNI bridge for stock PICO OS baselines.
2. **PICO 4 SteamVR Contract Validator (`bridge/validate_steamvr_contract.py`)** — Validates staged `overpressure/packages` (`pico4-monado`, `pico4-session`, optional `pico4-basalt`) ELF64 AArch64 binaries, symlinks, manifests, input profiles, bindings, and fresh-only user config staging.
3. **Isolated ARM64 Monado Diagnostics (`tools/real_monado_openxr_diag.py`, `tools/real_monado_service_diag.py`)** — Offline, network-free `bwrap --unshare-all --clearenv` + `qemu-aarch64` diagnostics verifying the genuine Holo Core OpenXR loader against pinned ARM64 `libopenxr_monado.so` and `/usr/bin/monado-service` (with simulated HMD, null compositor, and CPU Lavapipe).
4. **Offline OpenVR 2.18+ Contract Fixture (`bridge/frico_pico4_contract.h`, `bridge/src/`, `bridge/frico_pico4_openvr_bridge.cpp`)** — Offline test fixture only (requires `FRICO_PICO4_ALLOW_TEST_FIXTURE=1`, never for production headset activation) exercising Valve's `openvr_driver.h` ABI with bounded packet/SHM replay. The dependency-free Rust contract implements the existing C header ABI; the C++ OpenVR boundary is fixture-only.

Frico contains no kernel code here, no streaming client, no boot-bypass material, and no proprietary vendor binaries, firmware, render models, or factory calibration data.

---

## Upstream PICO 4 Runtime Stack (`overpressure/packages` `2026.12.6`)

Native PICO 4 XR bring-up uses the upstream open-source packages from `overpressure/packages` tag **`2026.12.6`** (`SHA256SUMS` digest `f9537f85957a8a3dda7c318dff34c28239671c569184147c8dc86588921882e8`, matching `overpressure/phoenix/main/userspace/packages.json`):

| Package | Arch | License | Size | SHA256 | Role |
|---|---|---|---|---|---|
| `pico4-monado-25.1.0-41-aarch64.pkg.tar.zst` | `aarch64` | `BSL-1.0` | 2,738,504 B | `5fbc4d1fab48983c33dac64876cbaf0fcc550f9d93893fec36111c3bef5395ca` | SteamVR driver (`driver_monado.so`), OpenXR runtime (`libopenxr_monado.so`, `monado-service`), PICO 4 controller/HMD profiles & bindings |
| `pico4-session-2026.12.7-1-any.pkg.tar.zst` | `any` | `Unlicense` | 30,568 B | `ac7926f2a11f12047c745850ce19c85da53d4c22ea0035c5808c2af8f4983218` | SteamVR registration (`openvrpaths.vrpath`), settings overrides (`steamvr.vrsettings`), controller remapping, settings merge helper, systemd units |
| `pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst` | `aarch64` | `BSD-3-Clause` | 849,059 B | `0525ad2f041913a775067317bba38a02661e1cde2d9ec3e35de7452f86ccba7a` | Optional 6DoF VIO backend (`libbasalt.so.2.0.1` + `pico4-vio.json`, enabled via `PICO4_SLAM_BACKEND=basalt`) |
| `pico4-xr-2026.11.25-2-any.pkg.tar.zst` | `any` | `Unlicense` | 36,517 B | `ccd323f7ef4eaf80772ac1fa408d146385915846c65ab149d73b8c8393f618b6` | Udev permissions (`70-pico4-xr.rules`, `60-persistent-v4l.rules`), WirePlumber camera hide rule, SLPI/CDSP/SLAM systemd services |

### Native ELF64 AArch64 Binaries & ABI Notes

- **`/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so`** (`ET_DYN`, exports `HmdDriverFactory`): links `libudev.so.1`, `libusb-1.0.so.0`, `libopencv_{imgcodecs,core}.so.412`, `libsystemd.so.0`, `libstdc++.so.6`.
- **`/usr/lib/libopenxr_monado.so`** (`ET_DYN`, exports `xrNegotiateLoaderRuntimeInterface@@OPENXR`): links `libvulkan.so.1`, `libstdc++.so.6`.
- **`/usr/bin/monado-service`** (`PIE`) & **`/usr/lib/libmonado.so.25.1.0`**: additionally link `libbsd.so.0`, `libdrm.so.2`, `libwayland-client.so.0`, `libX11.so.6`, `libX11-xcb.so.1`, `libxcb.so.1`, `libxcb-randr.so.0`, `libopencv_{core,imgcodecs}.so.412`, `libvulkan.so.1`, `libudev.so.1`, `libusb-1.0.so.0`, `libsystemd.so.0`.
- **`/usr/lib/libbasalt.so.2.0.1`** (`SONAME libbasalt.so.2`): links `libopencv_{features2d,imgproc,core}.so.412`, `libtbb.so.12`, `libfmt.so.12`.

---

## Target Staging Paths & Contract Validation (`system/`)

When `system/` unpacks `pico4-monado` and `pico4-session` (plus optional `pico4-basalt`) into a target staging root `<stage_root>`, validate the staged tree and materialize fresh user configs inside `<stage_root>` only:

```bash
python3 xr/bridge/validate_steamvr_contract.py \
  --stage-root /path/to/stage_root \
  --stage-user-config \
  --user-home-rel home/steamos
```

- **Key staged paths:**
  - `pico4-monado`: `/usr/share/steamvr-monado/{bin/linuxarm64/driver_monado.so,driver.vrdrivermanifest,resources/input/*.json}`, `/usr/share/openxr/1/openxr_monado.json`, `/etc/openxr/1/active_runtime.json`, `/usr/lib/libopenxr_monado.so`, `/usr/lib/libmonado.so*`, `/usr/bin/monado-service`, `/usr/share/licenses/pico4-monado/BSL-1.0.txt`.
  - `pico4-session`: `/usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings,frame-controller-remapping.json}`, `/usr/libexec/pico4/steamvr-settings`, systemd system/user units and drop-ins.
  - `pico4-basalt` (optional): `/usr/lib/libbasalt.so*`, `/usr/share/pico4-basalt/pico4-vio.json`, `/usr/share/licenses/pico4-basalt/LICENSE`.
  - Staged user config targets: `<stage_root>/home/steamos/.config/openvr/openvrpaths.vrpath` and `<stage_root>/home/steamos/.local/share/Steam/config/steamvr.vrsettings`.
- **Fresh-only safety:** `stage_steamvr_user_config()` rejects host `/`, system directories, live `$HOME`, symlinked staging/ancestor paths, and any pre-existing destination file, reading via `O_NOFOLLOW` and writing fresh `0644` files with `O_CREAT | O_EXCL | O_NOFOLLOW`.
- **External / proprietary dependencies not bundled in Frico:** Valve SteamVR (`deckard-steamvr-rel`, `/opt/steamvr`), Steam Client, target ARM64 OpenCV 4.12 / runtime shared libraries provided by the OS image, owner-extracted Qualcomm DSP/GPU/WLAN firmware, per-unit factory calibration (`/usr/share/qcom/pico4/calibration/*`), stock controller render models, and optional PICO OS `libSlam.so`.

---

## Isolated ARM64 Real Monado Diagnostics (`tools/`)

Both diagnostics run strictly offline once pinned FOSS `.pkg.tar.zst` archives are present in a flat local directory, executing inside closed `bwrap --unshare-all --clearenv` + `qemu-aarch64` namespaces with no networking, host sockets, user files, or hardware devices.

### 1. Client-ABI Diagnostic (`tools/real_monado_openxr_diag.py`)

Both Monado diagnostics use the paired `frico-rs` artifact verifier for local
archive and optional `packages.lock` pins. For direct `verify-inputs`, `run`,
or service `self-test` invocations, use the executable in the Python
environment's `bin` directory or set `FRICO_RS_BIN` to its absolute path.
Diagnostic applications use a prebuilt engine. Help, `pins`, and contract
reporting work without it.

The XR developer test runner shares one pairing across both Monado self-tests
and the synthetic input tests. It honors an explicit `FRICO_RS_BIN`, including
an invalid value, or builds the missing host engine once in private scratch
with the installed nightly toolchain and cached Cargo dependencies.

Archive paths reject final-component symlinks; the optional lock follows
symlinks to bounded regular files and keeps the diagnostic lock syntax. The
service prechecks every archive before extraction. Extractors consume the
verified snapshots, with private regular-file copies for the existing driver
stage. Scratch uses the requested work directory where applicable, or `TMPDIR`.

Loads genuine Holo Core `libopenxr_loader.so.1.1.53` and `libopenxr_monado.so` without a running service:

- Verifies loader negotiation, exact 46 advertised Monado extensions (including `XR_BD_controller_interaction`, `XR_FB_display_refresh_rate`, `XR_MND_headless`, `XR_KHR_vulkan_enable{,2}`), honest `XR_ERROR_RUNTIME_FAILURE` on `xrCreateInstance` when `/run/monado_comp_ipc` is absent, and distinct negative controls for missing/malformed manifest, missing `libvulkan.so.1`, and missing loader.
- Reusable API: `resolve_diagnostic_pins()`, `guest_contract()`, `verify_inputs_dir()`, `classify_openxr_outcome()`, `evaluate_probe_outcome()`, `run_isolated_diagnostic()`.

```bash
python3 xr/tools/real_monado_openxr_diag.py pins
python3 xr/tools/real_monado_openxr_diag.py guest-contract
python3 xr/tools/real_monado_openxr_diag.py verify-inputs --inputs-dir /path/to/inputs --packages-lock /path/to/packages.lock
python3 xr/tools/real_monado_openxr_diag.py run --inputs-dir /path/to/inputs --probe-bin /path/to/frico-xr-probe-aarch64
python3 xr/tools/real_monado_openxr_diag.py self-test
```

### 2. Service + Client Software Diagnostic (`tools/real_monado_service_diag.py`)

Runs genuine ARM64 `/usr/bin/monado-service` (`pico4-monado-25.1.0-41`) alongside `libopenxr_loader.so.1.1.53` and `libopenxr_monado.so` using pinned manifests (`xr/driver/manifests/pico4_driver_monado_closure.json`, `xr/driver/manifests/pico4_monado_basalt_delta.json`, `graphics/manifests/holo_core_arm64_lavapipe.json`, and `real_monado_openxr_diag.py` pins). Deliberately prefers Steam Frame `libdrm 2.4.134-1`, `systemd-libs 257.7-2.2`, and `wayland 1.26.0-1` over Holo preview pins and fails closed on unexpected conflicts or duplicate paths.

- **Observed behavior (`qemu-aarch64 -cpu cortex-a76`, null compositor, no GPU/HMD):**
  - **No-ICD control:** `monado-service` opens `/run/monado_comp_ipc`, the loader negotiates `libopenxr_monado.so` (46 extensions) and creates an instance, and `xrGetSystem` fails cleanly (`XR_ERROR_RUNTIME_FAILURE`) with Vulkan ICD initialization error evidence in logs.
  - **Native preflight control (`SIMULATED_ENABLE=false`):** Disabling `SIMULATED_ENABLE` alone does **not** prevent simulated fallback when hardware probing fails; Monado's `legacy` prober still instantiates `Monado: Simulated HMD`. Native preflight checks must inspect `systemName` or hardware indicators rather than relying on `SIMULATED_ENABLE=false`.
  - **Lavapipe + null compositor (`SIMULATED_ENABLE=1`, `XRT_COMPOSITOR_NULL=1`):** `frico-xr-probe` and the test-only Rust `frico-xr-headless-session-check` verify `xrGetSystem`, `systemName == "Monado: Simulated HMD"`, stereo view config (`2` views, `320x240`), `simple_controller` and `pico4_controller` profile acceptance, `xrCreateSession` (`XR_MND_headless`), `xrEnumerateDisplayRefreshRatesFB` (`[20.0]`), `xrBeginSession`, `xrConvertTimespecTimeToTimeKHR`, stereo `xrLocateViews` (`0.063 m` eye separation), `xrLocateSpace`, and `xrEndSession`.
- **Unsupported under `XR_MND_headless`:** Headless sessions have no graphics swapchain binding, so Monado's `xrWaitFrame` returns `XR_SUCCESS` with `shouldRender=false, predictedDisplayTime=0, predictedDisplayPeriod=0` and `xrBeginFrame` returns `XR_ERROR_CALL_ORDER_INVALID`. A full swapchain frame loop requires `XR_KHR_vulkan_enable2`. Also note `P_OVERRIDE_ACTIVE_CONFIG=simulated` logs an unknown active config in Monado `v25.1.0`; `SIMULATED_ENABLE=1` selects the simulated builder.

```bash
python3 xr/tools/real_monado_service_diag.py pins
python3 xr/tools/real_monado_service_diag.py service-contract
python3 xr/tools/real_monado_service_diag.py verify-inputs --inputs-dir /path/to/flat_inputs
python3 xr/tools/real_monado_service_diag.py run \
  --inputs-dir /path/to/flat_inputs \
  --probe-bin /path/to/frico-xr-probe-aarch64 \
  --headless-bin /path/to/frico-xr-headless-session-check-aarch64 \
  --work-dir /path/to/scratch
python3 xr/tools/real_monado_service_diag.py self-test
```

---

## Opt-in PICO 4 OpenXR Identity Check (`--require-pico4`)

Default `frico-xr-probe` behavior is unchanged and continues to succeed on any reachable OpenXR runtime (including simulated runtimes used in offline tests). Passing `--require-pico4` enables a fail-closed positive identity check evaluated directly on OpenXR loader API results (`XrInstanceProperties.runtimeName` and `XrSystemProperties.systemName`), never on logs, environment variables, or config files:

```bash
frico-xr-probe --format json --require-pico4
```

- **Verified upstream identity (`pico4-monado-25.1.0-41`):**
  - `libopenxr_monado.so` (`xrGetInstanceProperties`) formats `runtimeName` as `Monado(XRT) by Collabora et al '<version-tag>'` (`Monado(XRT) by Collabora et al 'v25.1.0'` in pinned `25.1.0-41`).
  - `monado-service` (`u_system_fill_properties` + `pico4_hmd_create`) formats `systemName` as exact `Monado: PICO 4` (`hmd->base.str = "PICO 4"`; `PICO 4 (SSC IMU)` and `PICO 4 (SLAM)` are written to `serial`, not `str`).
- **Fail-closed rejections (exit `1`, `pico4_identity_check.passed: false`):**
  - Missing loader/runtime (`failed_no_runtime`), missing HMD (`failed_no_hmd`), missing/failed/malformed properties (`failed_missing_properties`).
  - Simulated, dummy, mock, fixture, or synthetic runtime/system names (`rejected_simulated`), including `Monado: Simulated HMD` even when `SIMULATED_ENABLE=false`.
  - Unrecognized runtimes, non-matching formats, or other PICO/headset variants such as `Monado: PICO 4 Pro`, `Monado: PICO 4 Ultra`, or bare `PICO 4` (`rejected_unrecognized`); broad substring matching is intentionally not used.
- **Privacy in `--require-pico4` mode:** Emits only fixed status/profile/scope tokens under `pico4_identity_check` (`runtime.name` is set to `null` / `<omitted>`); raw runtime/system names, `systemId`, `vendorId`, serials, filesystem paths, poses, and room data are never emitted.
- **Explicit limits & unverified runtimes:** Passing `--require-pico4` verifies only the OpenXR runtime/system identity reported through the loader API (`physical_tracking_or_rendering_verified: false`); it does **not** verify live 6DoF tracking, controllers, Vulkan rendering, or display scanout. Exact `runtimeName`/`systemName` pairs for proprietary Valve SteamVR OpenXR and stock PICO OS Android OpenXR runtimes are not verified in Frico's pinned open-source inputs and remain intentionally unaccepted under `--require-pico4`.

---

## Verification Scope, Limits & Privacy

| Component | Verified Offline | Not Verified Offline |
|---|---|---|
| `frico-xr-probe` | Khronos loader (`direct`/`dlopen`), manifest discovery, OpenXR `1.1`→`1.0` negotiation, `xrGetSystem` flags, `PRIMARY_STEREO` recommended sizes, read-only `XR_FB_display_refresh_rate` via `XR_MND_headless`, `xrSuggestInteractionProfileBindings` schema acceptance, and opt-in `--require-pico4` positive/negative identity gating. | Live 6DoF/3DoF tracking accuracy, SLAM cameras, paired controllers, live input (`xrSyncActions`), Vulkan rendering, physical panel scanout or Hz (`xrRequestDisplayRefreshRateFB` never called), and unverified proprietary SteamVR / stock PICO OS OpenXR identities. |
| `validate_steamvr_contract.py` | Release package SHA256s, `.PKGINFO` FOSS licenses, ELF64 AArch64 headers/symbols/`DT_NEEDED`, symlinks, mutual consistency across all shipped JSON configs (verbatim fixtures + upstream license texts under `tests/fixtures/overpressure-2026.12.6/`). | Live `driver_monado.so` loading inside Valve's `vrserver`, SLPI/SPI/V4L2 hardware I/O, direct-mode display scanout. |
| `real_monado_service_diag.py` | Real ARM64 `monado-service` IPC socket handshake, no-ICD Vulkan failure control, `SIMULATED_ENABLE=false` legacy fallback behavior, Lavapipe + null-compositor `XR_MND_headless` session lifecycle and simulated stereo view/space queries. | Physical PICO 4 tracking, controller input, real display Hz, or graphics swapchain rendering (`XR_KHR_vulkan_enable2`). |
| `frico_pico4_openvr_bridge.cpp` | Offline OpenVR 2.18+ contract fixture: stale/future head pose rejection, honest `poseTimeOffset`, un-tracked IMU-only controller state (`poseIsValid=false`), timeout/EOF release & disconnect. | Production SteamVR execution or hardware control. |

**Privacy & read-only rules:** Probe and diagnostic tools never modify host active runtime files (`~/.config/openxr/1/active_runtime.json`), SteamVR settings, or display refresh rates, never open hardware/camera devices, and omit `systemId`, `vendorId`, `systemName`, serials, room UUIDs, and host paths from `frico-xr-probe` reports (and additionally omit raw `runtimeName` when `--require-pico4` is enabled).

---

## Layout

```text
xr/
├── Makefile                                     # Probe (Linux/ARM64/Android), offline OpenVR fixture, test target
├── README.md                                    # Overview, pinned packages, staging paths, diagnostics, limits
├── src/
│   ├── probe_cli.rs, probe.rs, queries.rs       # Native CLI and read-only OpenXR probe
│   ├── report*.rs                              # Deterministic JSON and text reports
│   └── frico_xr_probe.h, frico_xr_json.h        # Public C ABI used by JNI and test harnesses
├── bridge/
│   ├── validate_steamvr_contract.py             # SteamVR/PICO 4 contract validator & fresh-only staging helper
│   ├── frico_pico4_contract.h/.c                # Public pico4_slam_feed, ble_mcu, and aim-to-grip C11 contracts
│   └── frico_pico4_openvr_bridge.cpp            # Offline OpenVR 2.18+ contract test fixture
├── android/
│   ├── frico_xr_android_jni.c                   # Supplementary stock PICO OS (arm64-v8a, API 29) JNI adapter
│   ├── FricoXrProbe.java                        # Minimal Activity/Context Java wrapper
│   └── AndroidManifest.xml.example              # Khronos Android OpenXR broker <queries>
├── tools/
│   ├── compare_reports.py                       # Stdlib-only OpenXR capability report comparator
│   ├── real_monado_openxr_diag.py               # Isolated Holo loader + real libopenxr_monado.so client-ABI diagnostic
│   └── real_monado_service_diag.py              # Isolated ARM64 monado-service + client (Lavapipe/null-compositor) diagnostic
└── tests/
    ├── fixtures/overpressure-2026.12.6/         # Verbatim open-source JSON configs + NOTICE.md + LICENSES/{BSL-1.0,Unlicense}.txt
    ├── sandbox-exec/                          # In-sandbox service/client supervisor with bounded timeouts
    ├── mock_openxr_runtime.c                    # Khronos-ABI deterministic mock OpenXR runtime
    ├── mock_openxr_profiles.h                   # Synthetic profile data for the mock runtime
    ├── test_aarch64_harness.c                   # OpenXR AArch64 ABI/probe harness (qemu-aarch64)
    ├── test_openvr_bridge.cpp                   # OpenVR 2.18.4 driver-host harness for offline contract fixture
    ├── test_pico4_contract_aarch64.c            # PICO 4 contract ARM64 ABI/math harness (qemu-aarch64)
    └── run_tests.sh                             # Self-cleaning offline test suite (honors TMPDIR)
```

---

## Building & Testing

The probe builds with nightly Rust, Cargo, libclang, and official Khronos OpenXR headers (`OPENXR_INCLUDE_DIR`, default `/usr/include/openxr`). It has no third-party Rust runtime dependencies. The build-only, locked `bindgen` dependency generates the used Khronos types and the public Frico C ABI from headers into Cargo's output directory.

The direct Linux variant also links `libopenxr_loader`; the other variants resolve it dynamically at runtime. Linux ARM64 uses Zig to link against glibc 2.31. Its libc entry point uses the same Rust CLI and probe code with `core` and `alloc`, so it can run in the VM initramfs, which does not ship `libpthread.so.0`. The target builds `core` and `alloc` with `panic=abort` from matching installed nightly `rust-src`. When using dependencies bundled with `rust-src`, Cargo uses a temporary package under the build directory and checks that the probe's locked dependencies are unchanged. All Make probe targets use offline Cargo; provision the toolchains and cache separately. Set `OUT_DIR` to a private directory outside the checkout for Cargo and final outputs.

The Android target requires Rust `aarch64-linux-android` and an NDK API 29 compiler; JNI marshals `JavaVM`/`Context` and calls the same Rust core. Set `ANDROID_NDK_HOME` or `ANDROID_CC` if the NDK isn't in the default search path, and use `ANDROID_NDK_SYSROOT` when the compiler path doesn't identify its sysroot.

The OpenVR fixture uses Valve's driver headers (`OPENVR_INCLUDE_DIR`, default `/usr/include/openvr`). The offline ARM64 C ABI harness uses the Rust `aarch64-unknown-linux-musl` target and `qemu-aarch64` to run the same assertions without a target libc installation or physical XR hardware.

For OpenVR replay parity, build `openvr-fixture` and `openvr-fixture-arm64`, then compile `tests/test_openvr_bridge.cpp` with the same 2.18.4 header and the corresponding `frico_pico4_contract*.o` from `OUT_DIR` (`-Ibridge -isystem "$OUT_DIR/ovr_inc" -ldl -lm`). Use Zig `c++ -target aarch64-linux-gnu.2.31` for the GNU ARM64 harness. Pass each harness the fixture `.so`, a private writable scratch directory, and `--trace`; compare baseline and candidate stdout within each architecture. The trace records ordered mock-host callbacks and per-hand state. The harness creates its own synthetic SHM and packets.

Run the GNU ARM64 harness with the [driver sandbox launcher](driver/README.md) (`build_isolated_qemu_cmd`, `qemu-aarch64 -cpu cortex-a76`) and scratch under `/tmp`. Stage only the loader and libraries required by `DT_NEEDED` from the [pinned FOSS package closure](driver/manifests/pico4_driver_monado_closure.json). No XR runtime or service is needed. Compare the fixture's defined dynamic symbols as well as the trace: the private replay decisions must remain absent from the export table.

```bash
# OpenXR probe targets
make -C xr linux                  # Native Linux direct link (-lopenxr_loader)
make -C xr linux-dlopen           # Native Linux indirect link (dlopen libopenxr_loader.so.1)
make -C xr linux-arm64            # Cross-compiled Linux ARM64 (aarch64-linux-gnu.2.31)
make -C xr android-arm64          # Supplementary Android arm64-v8a JNI library (API 29)

# Offline OpenVR 2.18+ contract test fixture
make -C xr openvr-fixture         # Native Linux libfrico_pico4_openvr_fixture.so
make -C xr openvr-fixture-arm64   # Cross-compiled Linux ARM64 libfrico_pico4_openvr_fixture_arm64.so

# Offline verification suite (honors TMPDIR, defaults to /tmp, removes scratch on exit)
make -C xr test
TMPDIR=/path/to/scratch PYTHON=/path/to/python3 make -C xr test
RUSTUP_AUTO_INSTALL=0 cargo +nightly nextest run --offline --locked \
  --manifest-path xr/src/Cargo.toml --target-dir /path/to/scratch/cargo

# Clean local build outputs
make -C xr clean
```

### Target Hardware Verification Workflow

1. Validate the staged `pico4-monado` + `pico4-session` tree with `validate_steamvr_contract.py --stage-root ... --stage-user-config`.
2. Capture a known-good Linux reference (`frico-xr-probe --format json > reference_runtime.json`) and, optionally, a stock PICO OS baseline via an owner-built diagnostic APK wrapping `libfrico_xr_probe.so`.
3. Run `frico-xr-probe-aarch64 --format json > port_runtime.json` on the target ARM64 environment and diff with `python3 xr/tools/compare_reports.py reference_runtime.json port_runtime.json`. To fail closed against simulated HMD fallback on a `pico4-monado` OpenXR target, run `frico-xr-probe-aarch64 --format json --require-pico4`.
4. Remaining hardware integration covers target OpenCV 4.12 / SteamVR runtime assembly, owner-supplied firmware/calibration bring-up, Vulkan (`XR_KHR_vulkan_enable2`) swapchain rendering, optical controller tracking calibration, and on-headset pose/display-pacing checks.

---

## Primary References & Licenses

- **Frico `xr/` original source:** MIT License (see repository root `LICENSE`).
- **Pinned fixture notices & verbatim upstream license texts:** [`tests/fixtures/overpressure-2026.12.6/NOTICE.md`](tests/fixtures/overpressure-2026.12.6/NOTICE.md) (`BSL-1.0`, `Unlicense`).
- **Khronos OpenXR 1.1 & Loader Specification:** https://registry.khronos.org/OpenXR/specs/1.1/loader.html
- **Khronos OpenXR Runtime Inventory:** https://github.com/KhronosGroup/OpenXR-Inventory
- **Valve OpenVR Driver Interface (`openvr_driver.h` 2.18.4):** https://github.com/ValveSoftware/openvr
- **Monado OpenXR Runtime (`v25.1.0`, `BSL-1.0`):** https://gitlab.freedesktop.org/monado/monado
- **overpressure PICO 4 Packages (`2026.12.6`) & Manifest:** https://github.com/overpressure/packages/releases/tag/2026.12.6 , https://raw.githubusercontent.com/overpressure/phoenix/main/userspace/packages.json
- **overpressure PICO 4 XR & Session Documentation (`Unlicense`):** https://docs.overpressure.org/phoenix/docs/internals/xr/ , https://docs.overpressure.org/phoenix/docs/internals/xr/controllers/ , https://docs.overpressure.org/phoenix/docs/internals/xr/head-tracking/ , https://docs.overpressure.org/phoenix/docs/internals/session/
