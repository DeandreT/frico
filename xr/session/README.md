# Frico ARM64 SteamVR + Gamescope Session Prerequisite Inspector (`xr/session/`)

MIT-licensed offline, read-only prerequisite verifier and safe user-config seeder for porting native **Steam Frame OS** SteamVR (`vrserver` / `vrcompositor`) + nested **Gamescope** (`--backend openvr`) user sessions to standard consumer **PICO 4** (`A8110` / `SM8250`) ARM64 hardware.

> **Scope & Policy Boundary:** Offline read-only prerequisite inspection only (`offline_prerequisite_only: true`, `session_executed: false`, `hardware_tested: false`, `tracking_verified: false`). Never executes files from the inspected OS base, never downloads or redistributes proprietary Valve SteamVR / Steam Client / firmware assets, never touches live `$HOME` or activates systemd units, and refuses PAM/autologin/polkit/RT-CPU-tuning files in the staged target overlay. All CLI/API outputs redact host root paths and usernames by default.
>
> **Static ELF & Dependency Inspection Limits:** Binaries are validated statically for execute bits (`gamescope`, `Xwayland`, `vrserver`, `vrcompositor`) and minimally loadable bounded ELF64 AArch64 structure (program header table, `PT_LOAD` segment, and bounded segment/section extents). Dependency checks verify direct `DT_NEEDED` entries for `driver_monado.so`, `vrserver`, and `vrcompositor` (resolving system lib dirs plus `$ORIGIN` `RPATH`/`RUNPATH` and `/opt/steamvr/{bin,lib}/linuxarm64`) and a selected set of core graphics libraries plus `sdl2-compat` → `libSDL3.so.0` for `gamescope`/`Xwayland`. Offline inspection does **not** run `ld.so`, resolve full transitive dependency closures, bind symbols, or inspect `dlopen`-only proprietary SteamVR plugins or wrapper `LD_LIBRARY_PATH` directories.

## ARM64 Session Component & Consumer Map

| Path in Target ARM64 Root | Origin | Consumers | Role |
|---|---|---|---|
| `/home/<user>/.config/openvr/openvrpaths.vrpath` | Owner-seeded from `/usr/share/pico4/openvrpaths.vrpath` (`pico4-session`) | `vrserver`, `vrcompositor`, `gamescope --backend openvr` | Registers `external_drivers: ["/usr/share/steamvr-monado"]`, `runtime: ["/opt/steamvr"]`, and Steam config/log paths. |
| `/home/<user>/.local/share/Steam/config/steamvr.vrsettings` | Owner-seeded from `/usr/share/pico4/steamvr.vrsettings` (`pico4-session`) | `vrserver`, `vrcompositor` | Sets `steamvr.forcedDriver = "monado"`, enables `driver_monado`, disables conflicting Steam Frame drivers (`driver_cv`, `driver_frame_hmd`, `driver_frame_controller`), and configures Facet/standby defaults. |
| `/usr/share/steamvr-monado/driver.vrdrivermanifest` | `pico4-monado` | `vrserver` | Declares active `monado` external driver (`resourceOnly: false`). |
| `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` | `pico4-monado` | `vrserver` | ELF64 AArch64 `HmdDriverFactory` plugin linking OpenCV 4.12 (`libopencv_{core,imgcodecs}.so.412`), `libudev`, `libusb-1.0`, and `libsystemd`. |
| `/usr/share/steamvr-monado/resources/input/pico4_{controller,hmd}_profile.json` + bindings | `pico4-monado` | `vrserver`, `vrcompositor` | Declares `pico_controller` / PICO 4 HMD inputs, poses, haptics, and default compositor/vrlink bindings. |
| `/usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json` | `pico4-monado` symlink → `/opt/steamvr/resources/input/default_pico_controller_remapping.json` | `vrserver` | Maps `pico_controller` to Touch/Index/Vive/Frame bindings inside owner's `/opt/steamvr`. Reference Frame mapping lives at `/usr/share/pico4/frame-controller-remapping.json`. |
| `/usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf` | `pico4-session` | `systemd --user` (`gamescope-session.service`) | Sets `WLR_LIBINPUT_NO_DEVICES=1` and `MESA_LOADER_DRIVER_OVERRIDE=zink` for nested Gamescope on Turnip. |
| `/usr/bin/gamescope` + `/usr/bin/Xwayland` | ARM64 base (`overpressure-gamescope` 3.16.28 `BSD-2-Clause` or Steam Frame `gamescope` 3.16.28 `MIT`) | `systemd --user` (`gamescope-session.service`) | Nested Wayland/Xwayland compositor supporting `--backend openvr`, `--xwayland-count`, and `--vr-overlay-*`. Note: when `libSDL2-2.0.so.0` is `sdl2-compat`, `libSDL3.so.0` (`sdl3`) is `dlopen`ed at startup. |
| `/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json` + `/usr/lib/libvulkan_freedreno.so` | ARM64 base (`deckard-mesa-linux-aarch64` Turnip) | `vrcompositor`, `gamescope`, `Xwayland` (Zink) | Adreno 650 Turnip Vulkan ICD for direct-mode display WSI and Zink OpenGL. |
| `/opt/steamvr/bin/linuxarm64/{vrserver,vrcompositor}` | Owner-supplied restricted Valve SteamVR ARM64 runtime | `systemd --user` (`steamvr.service`) | Restricted owner prerequisite (never bundled or downloaded by Frico). |

Expected owner-configured `steamvr.service` user environment for PICO 4 pacing (not auto-activated by Frico): `XRT_COMPOSITOR_SCALE_PERCENTAGE=100`, `PICO4_FRAMES_AHEAD=1`, `PICO4_VSYNC_LEAD_US=5000`, `PICO4_LAZY_DEPTH_CLEAR=1`, `SDL_VIDEO_ALLOW_SCREENSAVER=1`. Standalone `monado-service` and SteamVR `driver_monado` are mutually exclusive for DRM/SLPI/camera/SPI19/UART1 access.

## Verified Public FOSS ARM64 Gamescope Support

Reference metadata lives in [`data/gamescope_openvr_evidence.json`](data/gamescope_openvr_evidence.json). Both published ARM64 FOSS packages (`overpressure-gamescope-3.16.28-1`, `BSD-2-Clause`, and Valve's `deckard-arch-hotfixes` `gamescope-3.16.28-1`, `MIT`) bundle open-source OpenVR client glue with zero proprietary `DT_NEEDED` libraries and expose `--backend openvr` (`openvr => use OpenVR backend (outputs as a VR overlay)`), `--xwayland-count`, and `--vr-overlay-*`. `overpressure-gamescope` additionally carries PICO 4 ReparentNotify crash and non-Steam Xwayland click fixes.

## Python API & CLI Usage

Reuses [`xr/bridge/validate_steamvr_contract.py`](../bridge/validate_steamvr_contract.py) and [`target/src/frico_target/verifier.py`](../../target/src/frico_target/verifier.py) read-only:

- `inspect_session_prerequisites(base_root, target_stage, *, verify_target_manifest=True, redact_paths=True) -> dict`
- `seed_user_config(target_stage, output_dir, *, user_home_rel="home/steamos", base_root=None, redact_paths=True) -> dict`
- `load_session_reference() -> dict`

```bash
# Inspect two read-only layers (offline ARM64 OS base + staged frico_target directory)
PYTHONPATH=xr/session python3 -m frico_xr_session inspect \
  --base-root /path/to/private/arm64-base \
  --target-stage /path/to/private/frico-target-stage \
  --format json

# Opt-in: generate owner-provisioning user-config seed into a brand-new non-existent 0700 directory
# (strictly outside base, target-stage, live $HOME, and repo; never reuses/chmods existing paths;
# supports only home/steamos matching upstream pico4-session openvrpaths.vrpath)
PYTHONPATH=xr/session python3 -m frico_xr_session seed-user-config \
  --target-stage /path/to/private/frico-target-stage \
  --base-root /path/to/private/arm64-base \
  --output-dir /path/to/private/fresh-seed-dir

# View verified FOSS ARM64 Gamescope evidence and component-to-consumer map
PYTHONPATH=xr/session python3 -m frico_xr_session reference --format json
```

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/session python3 -m unittest discover -s xr/session/tests -v
```
