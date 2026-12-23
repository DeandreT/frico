# Frico ARM64 PICO 4 OpenXR Controller Action Verification (`xr/controllers/`)

MIT-licensed, strictly offline OpenXR controller action pipeline verifier for standard consumer **PICO 4** (`/interaction_profiles/bytedance/pico4_controller`) targeting isolated ARM64 **Monado** (`pico4-monado-25.1.0-41`) and Khronos **OpenXR Loader** (`libopenxr_loader.so.1.1.53`).

> **Emulation & Privacy Boundaries:** Runs exclusively in closed, network-free `bwrap --unshare-all --clearenv` + `qemu-aarch64` emulation with no host hardware, gameplay, physical contact, or haptics activation (`haptics_invoked: false`). Emits only standardized OpenXR status codes, profile tokens, and validity booleans; raw pose coordinates/quaternions, raw runtime/system names, `systemId`, `vendorId`, serials, host filesystem paths, and service logs are never retained or emitted (`physical_pico4_controllers_verified: false`).

## Exercised PICO 4 Actions & Real Monado Simulation Limits

The C11 OpenXR client ([`src/frico_xr_controller_actions.c`](src/frico_xr_controller_actions.c)) exercises `XR_MND_headless`, `XR_KHR_convert_timespec_time`, and `XR_BD_controller_interaction` through `dlopen("libopenxr_loader.so.1")` with no graphics swapchain:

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

Reuses the pinned 51-package FOSS Monado + OpenXR + Lavapipe closure and `bwrap` + `qemu-aarch64` helpers read-only from [`xr/tools/real_monado_service_diag.py`](../tools/real_monado_service_diag.py) (no downloads or duplicated manifests).

```bash
# Discoverable offline unit, C classification, host loader, and ARM64 cross-compile tests
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/controllers \
  python3 -m unittest discover -s xr/controllers/tests -v

# Print machine-readable verification contract
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/controllers \
  python3 -m frico_xr_controllers contract

# Run all 6 isolated ARM64 Monado service + loader controller checks against a read-only inputs directory
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/controllers \
  python3 -m frico_xr_controllers run \
    --inputs-dir /path/to/verified-foss-inputs \
    --work-dir /path/to/disposable-scratch
```
