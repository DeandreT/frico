# Frico ARM64 PICO 4 OpenXR Controller Action Verification (`xr/controllers/`)

MIT-licensed, strictly offline OpenXR controller action pipeline verifier for standard consumer **PICO 4** (`/interaction_profiles/bytedance/pico4_controller`) targeting isolated ARM64 **Monado** (`pico4-monado-25.1.0-41`) and Khronos **OpenXR Loader** (`libopenxr_loader.so.1.1.53`).

> **Emulation & Privacy Boundaries:** Runs exclusively in closed, network-free `bwrap --unshare-all --clearenv` + `qemu-aarch64` emulation with no host hardware, gameplay, physical contact, or haptics activation (`haptics_invoked: false`). Emits only standardized OpenXR status codes, profile tokens, and validity booleans; raw pose coordinates/quaternions, raw runtime/system names, `systemId`, `vendorId`, serials, host filesystem paths, and service logs are never retained or emitted (`physical_pico4_controllers_verified: false`).

## Exercised PICO 4 Actions & Real Monado Simulation Limits

The Rust `frico-xr-controller-actions` client exercises `XR_MND_headless`, `XR_KHR_convert_timespec_time`, and `XR_BD_controller_interaction` through `dlopen("libopenxr_loader.so.1")` with no graphics swapchain. It requests OpenXR 1.0 so the missing-BD-extension control cannot succeed through OpenXR 1.1 core bindings. Rust owns the lifecycle, bindings, query checks, pose math, classification and JSON. The ABI adapter uses only the Linux LP64 Khronos layouts needed by the client; the C fixture tests those layouts against the Khronos headers.

- **Left hand (`/user/hand/left`):** `input/x/click`, `input/y/click`, `input/menu/click`, `input/trigger/click`, `input/trigger/value`, `input/grip/pose`, `input/aim/pose`.
- **Right hand (`/user/hand/right`):** `input/a/click`, `input/b/click`, `input/menu/click`, `input/trigger/click`, `input/trigger/value`, `input/grip/pose`, `input/aim/pose`.
- **Control action:** `unbound_control_btn` (in the attached action set with zero suggested bindings; must stay `is_active: false`).
- **Real `pico4-monado-25.1.0-41` simulation limit:** Monado's simulated devices builder supports only `simple`, `wmr`, and `ml2` controllers (not a simulated PICO 4 controller) and does not cross-bind them onto `/interaction_profiles/bytedance/pico4_controller`. Accordingly:
  - **`pico4_profile_only`** suggests only `/interaction_profiles/bytedance/pico4_controller`, attaches the action set, advances the headless session to `FOCUSED`, runs `xrSyncActions`, and verifies `pico4_profile_bindings_accepted: true` alongside honest inactive state (`current_interaction_profile: null`, `is_active: false`, `orientation_valid: false`, `position_valid: false`, classified as `accepted_bindings_no_active_controllers`).
  - **`pico4_with_simulated_wmr_control`** requires explicit `--allow-simulated-fallback-profile` and additionally suggests `/interaction_profiles/microsoft/motion_controller` against `SIMULATED_LEFT=wmr` / `SIMULATED_RIGHT=wmr`. It proves active left/right button (`menu/click`), float trigger (`trigger/value`), and `grip/pose` + `aim/pose` action-space `xrLocateSpace` validity while keeping PICO-4-only actions and `unbound_control_btn` inactive, explicitly classified as `emulated_simulated_fallback_active` (never physical PICO 4 hardware).

## Verified Negative Controls

- **`negative_missing_bd_extension`:** Verifies `XR_ERROR_PATH_UNSUPPORTED` when suggesting `/interaction_profiles/bytedance/pico4_controller` on OpenXR 1.0 without enabling `XR_BD_controller_interaction`.
- **`negative_wrong_profile_or_component`:** Verifies `XR_ERROR_PATH_UNSUPPORTED` when suggesting an unknown interaction profile, binding a right-hand component on the left hand (`/user/hand/left/input/a/click`), or binding a non-PICO component (`/user/hand/left/input/select/click`).
- **`negative_unfocused_and_invalid_sequences`:** Verifies `XR_ERROR_ACTIONSET_NOT_ATTACHED` (`xrSyncActions`, `xrGetCurrentInteractionProfile`, and `xrGetActionStateBoolean` before attach, plus syncing an unattached action set in `FOCUSED`), `XR_ERROR_ACTIONSETS_ALREADY_ATTACHED` (duplicate attach and `xrSuggestInteractionProfileBindings` after attach), `XR_SESSION_NOT_FOCUSED` (sync before `xrBeginSession`, with action state inactive), and `XR_ERROR_ACTION_TYPE_MISMATCH` (boolean query on a float action).
- **`negative_no_service`:** Runs the real ARM64 loader + `libopenxr_monado.so` without `/usr/bin/monado-service` and verifies clean `XR_ERROR_RUNTIME_FAILURE` on `xrCreateInstance` with no session or bindings accepted.

## Usage & Offline Tests

The verifier builds with installed nightly Rust and locked, cached Cargo dependencies. The ARM64 build uses Zig's `aarch64-linux-gnu.2.31` linker and either a preinstalled Rust ARM64 GNU standard library or locally vendored nightly `rust-src`. The Zig adapter omits the Cortex-A53-only linker workaround that Zig does not accept; the PICO 4 and the default Cortex-A76 guest CPU are unaffected.

Guest qualification reuses the exact 51-package FOSS Monado, OpenXR and Lavapipe closure and `bwrap` + `qemu-aarch64` helpers from [`xr/tools/real_monado_service_diag.py`](../tools/real_monado_service_diag.py). Its `pins` command prints the exact filenames, sizes, SHA-256 hashes and conflict selections for the flat `--inputs-dir`. The verifier stages `usr/lib/libpthread.so.0` from a verified snapshot of the pinned ARM64 glibc archive. `run` uses the prebuilt paired `frico-rs` in the Python environment's `bin` directory or at the absolute path in `FRICO_RS_BIN`; `contract` and help do not require a pairing.

```bash
# Rust decision and pose-math tests (choose a disposable Cargo target)
cargo +nightly nextest run --offline --locked \
  --manifest-path xr/controllers/Cargo.toml --target-dir /path/to/disposable-target

# Device-free controller, closed host loader, and ARM64 build tests
make test EXTRA_ARGS='--suite xr-controllers --verbose'

# Exact pinned FOSS inputs for guest qualification (metadata only)
PYTHONDONTWRITEBYTECODE=1 python3 xr/tools/real_monado_service_diag.py pins

# Print machine-readable verification contract
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/controllers \
  python3 -m frico_xr_controllers contract

# Run all 6 isolated ARM64 Monado service + loader controller checks against a read-only inputs directory
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/controllers \
  python3 -m frico_xr_controllers run \
    --inputs-dir /path/to/verified-foss-inputs \
    --work-dir /path/to/disposable-scratch
```

The six device-free fixture cases cover both positive modes and every negative control. With Khronos headers, a host C compiler, the installed loader library and `bwrap`, the host tests run the software fixture behind the genuine loader in an isolated filesystem and network namespace. Only the guest run qualifies the pinned ARM64 Monado runtime; neither run verifies physical PICO 4 controllers.
