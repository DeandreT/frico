# Frico ARM64 SteamVR + Gamescope Session Prerequisite Inspector (`xr/session/`)

MIT-licensed offline, read-only prerequisite verifier and safe user-config seeder for porting native **Steam Frame OS** SteamVR (`vrserver` / `vrcompositor`) + nested **Gamescope** (`--backend openvr`) user sessions to standard consumer **PICO 4** (`A8110` / `SM8250`) ARM64 hardware.

> **Scope & Policy Boundary:** Offline read-only staged-configuration prerequisite inspection only (`offline_prerequisite_only: true`, `staged_configuration_only: true`, `live_runtime_proven: false`, `session_executed: false`, `hardware_tested: false`, `tracking_verified: false`). Never executes files from the inspected OS base or private user-config seed, never downloads or redistributes proprietary Valve SteamVR / Steam Client / firmware assets, never reads or modifies live `$HOME`, never activates systemd units, and refuses PAM/autologin/polkit/RT-CPU-tuning files in the staged target overlay. Passing offline inspection verifies staged files/metadata/ELF linkage only and does **not** prove live SteamVR, Basalt tracking, Vulkan scanout, or hardware execution. All CLI/API outputs redact host root paths and usernames by default.
>
> **Static ELF & Dependency Inspection Limits:** Binaries are validated statically (bounded by `MAX_INSPECT_ELF_BYTES = 64 MiB`; pinned `libgallium-26.3.0-devel.so` is `23.8 MiB` with no LLVM/Lavapipe) for execute bits (`gamescope`, `Xwayland`, `vrserver`, `vrcompositor`, plus script helpers `/usr/bin/displays_turn_off_drm_master` and `/usr/libexec/pico4/monado-service`) and minimally loadable bounded ELF64 AArch64 structure (program header table, `PT_LOAD` segment, and bounded segment/section extents). Dependency checks verify direct `DT_NEEDED` entries for `driver_monado.so`, `libbasalt.so` (with all 9 VIT exports and `/usr/share/pico4-basalt/pico4-vio.json`), `libVkLayer_PICO4_swapchain_usage.so` (paired with implicit Vulkan layer manifest `VkLayer_PICO4_swapchain_usage.json`), `vrserver`, `vrcompositor`, GLVND/EGL/GLX/Wayland-EGL/XCB-GLX/GBM dispatchers (`libEGL.so.1`, `libGLESv2.so.2`, `libOpenGL.so.0`, `libGL.so.1`, `libGLdispatch.so.0`, `libGLX.so.0`, `libwayland-egl.so.1`, `libxcb-glx.so.0`, `libgbm.so.1`), GLVND EGL vendor providers (`egl_vendor.d/*.json` with `file_format_version` `1.0.x` → `libEGL_mesa.so.0`), `libGLX_mesa.so.0`, GBM backend (`usr/lib/gbm/dri_gbm.so` split plugin or direct-linked Gallium `libgbm.so.1`), every linked `libgallium-*.so` library (catching missing Gallium dependencies such as `libsensors.so.5` without requiring legacy `usr/lib/dri/zink_dri.so` or `libdril_dri.so`), and selected core graphics libraries plus `sdl2-compat` → `libSDL3.so.0` for `gamescope`/`Xwayland`. Verification targets the verified modern Mesa 26.3 direct-linked Gallium + split `dri_gbm.so` layout; unsupported pre-split non-Gallium GBM layouts remain conservatively unverified/blocked rather than guessed. Offline inspection does **not** run `ld.so`, resolve full transitive dependency closures, bind symbols, inspect `dlopen`-only proprietary SteamVR plugins, or prove that dynamic EGL/GLX/Zink/Basalt runtime execution succeeds.

## Physical Steam Frame login layer

With the restored Valve system tree and the verified PICO board export, build
a separate private layer. Keep the result local: it contains SteamVR layout data.

```bash
PYTHONPATH=xr/session python3 -m frico_xr_session.frame_overlay \
  --base-root "$FRAME_ROOT" --pico-overlay "$BOARD/overlay" --output "$NEW_LAYER"
```

By default this leaves the Steam client unchanged. For the reviewed recovery
image, append `--frame-recovery-steam-client-env` to the command above.
It uses the [recovery seed checks and settings](#steam-client-environment-opt-in)
but places both files in the image's `etc/systemd/user/steam.service.d/`.
They apply to user managers on that image even with an empty home. The
same-name `disable_bootstrapper.conf` shadows the vendor fragment in place;
later owner settings still win. The pinned Mesa `EnvironmentFile=` sets
none of these five variables. Rebuild from reviewed inputs for each image.
This option neither activates Steam nor verifies hardware behavior.

For a separate **0.3.0** volume comparison, generate the default layer above and a
second fresh layer with **`--steam-volume-only`**. This option is mutually
exclusive with the full client bundle. It adds only
`/etc/systemd/user/steam.service.d/60-pico4-volume.conf` with the
[PICO volume setting](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-session/steam.service.d-50-pico4.conf#L19-L20):

```ini
[Service]
Environment=STEAM_ENABLE_VOLUME_HANDLER=1
```

With no profile argument, `--steam-volume-only` selects **0.3.0**. Keep its
pinned Steam unit, bootstrap fragment, Mesa file, selector and launcher
intact. Both control and selected layers retain `-skipinitialbootstrap`.

For **0.5.11** (`vr/aarch64` build `20261201.6121205`), use the explicit
permanent PICO session selection:

```bash
PYTHONPATH=xr/session python3 -m frico_xr_session.frame_overlay \
  --base-root "$FRAME_ROOT" --pico-overlay "$BOARD/overlay" --output "$NEW_LAYER" \
  --steam-volume-only 0.5.11
```

The only Steam client assignment is volume handling. The stock unit leaves `STEAM_EXTRA_ARGS`
empty. The recovery bootstrap fragment must be absent. The unit updates
`RUNSTEAM.sh` with `cp -u`, so the profile checks the packaged launcher
and the client archive containing the matching copy. The selector, Mesa
file and unit match the recovery inputs. An existing home can still supply
a newer launcher or client.

**Gamescope library protection on 0.5.11.** The stock Gamescope user service
runs `/usr/lib/steamos/gamescope-session` on each launch, including restarts.
After creating the runtime directory, before Gamescope starts or the session
target is selected, the script checks `df "$HOME" --output=avail -B1048576`.
Below 500 reported MiB it visits immediate directories in
`~/.local/share/Steam/steamapps/common` by oldest directory mtime first.
It searches `steamapps/*.acf` for the folder basename as a literal substring
on an `installdir` line. It takes the text before `:` from grep output as
one path. A single input manifest normally yields no filename prefix;
multiple matches normally yield an unusable multiline path. If the
resulting path exists, it recursively
removes the folder, that manifest and `steamapps/shadercache/<appid>` derived
from the filename, then rechecks home space and continues while below 500.
This is a text match, not reliable game ownership or last-play information.
The script leaves `compatdata` out of the removal list, but local saves,
mods and user files inside the game directory are exposed.

The [installed home](../../bringup/full/STORAGE.md#installed-startup) shares
the writable ext4 state volume with `upper` and `frame.btrfs`. Other writes
can trigger pruning even if the library is on another mount: `--one-file-system`
applies separately to each removal operand. The script checks home space,
not space on the read-only Frame filesystem or each candidate's filesystem.

The explicit profile pins the Gamescope target, service, helpers, launcher
and fast-decode SteamVR unit together. It stages a private executable at the
same launcher path with only the space check and deletion loop removed.
It retains `STEAMVR_SUPPORTS_FAST_DECODE=1` from the base unit. The default
and recovery paths refuse the recognized 0.5.11 launcher or VR unit.
Pack the complete session overlay and verify the effective launcher is mode
`0755`, SHA-256 `5b624cb2acff54f647f50c17f59bb405f5a212685fb8038a2171ae4aa3ecc81e`.
Check later layers, persistent upper and user overrides separately. A reused
0.3.0 session layer lacks this protection. Low space can still prevent login
or updates; free space explicitly without automatic library removal.

Both profiles require an unassigned volume variable in the effective
control. They preserve the stock `0xf8` masks and graphics settings.
The generic
[assembly recipe](../../bringup/full/ASSEMBLY.md#shared-pack-arguments)
includes a repair overlay that rewrites the Steam unit. Keep that overlay
out of this comparison and check the final merged inventories.

The volume check models the normal system-wide user unit directories in
the base and board, including `service.d` and `steam.service.d`. It compares
the effective control with the pinned vendor environment before adding
the volume request. Unrelated owner settings remain in place. Conflicting
settings, Steam aliases, byte order marks and unsupported environment
sources stop generation. Separate
layers, writable overrides, home files and the live manager can change
the result. Offline selection cannot establish Steam input delivery,
handler activation, sink gain or audible output.

Place its contents above the board overlay and below the writable upper layer.
Provide a writable `/home/steamos` for the ordinary `steamos` account. SDDM
starts `gamescope-session.target` through the packaged Wayland session.
Gamescope refuses manual service starts. Its user-unit pre-start hook copies
missing PICO OpenVR paths and settings before the deferred OpenVR backend
starts. The SteamVR journal forwarder waits for Gamescope so it can resolve
the log directory on first login. Its stock ordering still places it before
SteamVR. SteamVR follows Gamescope and its first-init helper preserves the
existing registry. Existing user files take precedence; this hook does not
migrate an already configured Deckard home.

The registry selects `/opt/steamvr` and registers `/usr/share/steamvr-monado`.
The board supplies the Zink and input defaults for Gamescope. The layer adds
the SteamVR tracking and pacing environment and merges the Frame layout into
SteamVR's PICO remapping collection, preserving other layouts. It refuses a
conflicting Frame entry. The offline inspector's original stock-unit checks
are separate from this customized deployment. Building the layer does not
check shared-library availability or start SteamVR.

## ARM64 Session Component & Consumer Map

| Path in Target ARM64 Root | Origin | Consumers | Role |
|---|---|---|---|
| `/home/<user>/.config/openvr/openvrpaths.vrpath` | Owner-seeded from `/usr/share/pico4/openvrpaths.vrpath` (`pico4-session`) | `vrserver`, `vrcompositor`, `gamescope --backend openvr` | Registers `external_drivers: ["/usr/share/steamvr-monado"]`, `runtime: ["/opt/steamvr"]`, and Steam config/log paths. Evaluated separately from `/usr/share/pico4/*` templates and required before owner-ready. |
| `/home/<user>/.local/share/Steam/config/steamvr.vrsettings` | Owner-seeded from `/usr/share/pico4/steamvr.vrsettings` (`pico4-session`) | `vrserver`, `vrcompositor` | Sets `steamvr.forcedDriver = "monado"`, `enableLinuxVulkanAsync = true` (Turnip compute queue), `activateMultipleDrivers = false`, enables `driver_monado`, and disables conflicting Steam Frame drivers (`driver_cv`, `driver_frame_hmd`, `driver_frame_controller`). Evaluated at the effective `openvrpaths.vrpath` `config[0]` path. |
| `/home/<user>/.config/systemd/user/steamvr.service.d/60-pico4-env.conf` | Opt-in private seed (inert `Environment=` only; never staged in base/target) | `systemd --user` (owner-supplied `steamvr.service`) | Selects FOSS Basalt 6DoF VIO (`PICO4_SLAM=1`, `PICO4_SLAM_BACKEND=basalt`, `VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so`, `PICO4_SLAM_VIO_CONFIG=/usr/share/pico4-basalt/pico4-vio.json`) and reviewed PICO 4 pacing vars without `Exec*`, `[Install]`, or privileges. |
| `/usr/share/steamvr-monado/driver.vrdrivermanifest` | `pico4-monado` | `vrserver` | Declares active `monado` external driver (`resourceOnly: false`). |
| `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so` | `pico4-monado` | `vrserver` | ELF64 AArch64 `HmdDriverFactory` plugin linking OpenCV 4.12 (`libopencv_{core,imgcodecs}.so.412`), `libudev`, `libusb-1.0`, and `libsystemd`. |
| `/usr/lib/libbasalt.so` + `/usr/share/pico4-basalt/pico4-vio.json` | `pico4-basalt` | `driver_monado.so` / `monado-service` (VIT `dlopen`) | FOSS Basalt 2.0.1 VIO shared library (9 VIT exports, linking `libopencv_{features2d,flann,imgproc,core}.so.412`, `libtbb.so.12`, `libfmt.so.12`) and PICO 4 VIO JSON config. |
| `/usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json` + `/usr/lib/libVkLayer_PICO4_swapchain_usage.so` | `pico4-swapchain-usage` | `vrcompositor` (Vulkan loader) | Turnip implicit Vulkan layer for SteamVR compositor swapchain usage/pacing (disabled via `PICO4_SWAPCHAIN_USAGE_DISABLE=1`; incompatible with Steam Frame's implicit `XrApiLayer_VALVE_fdm_injection.json`). |
| `/usr/share/steamvr-monado/resources/input/pico4_{controller,hmd}_profile.json` + bindings | `pico4-monado` | `vrserver`, `vrcompositor` | Declares `pico_controller` / PICO 4 HMD inputs, poses, haptics, and default compositor/vrlink bindings. |
| `/usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json` | `pico4-monado` symlink → `/opt/steamvr/resources/input/default_pico_controller_remapping.json` | `vrserver` | Must contain a schema-valid `layouts[]` array with a valid `frame_controller` entry merged from `/usr/share/pico4/frame-controller-remapping.json` before owner-ready. |
| `/usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf` | `pico4-session` | `systemd --user` (`gamescope-session.service`) | Sets `WLR_LIBINPUT_NO_DEVICES=1` and `MESA_LOADER_DRIVER_OVERRIDE=zink` for nested Gamescope on Turnip. |
| `/usr/bin/displays_turn_off_drm_master` + `/usr/libexec/pico4/monado-service` | `pico4-session` | `steamvr.service` `ExecStopPost` / standalone Monado | The PICO display helper is an executable no-op. The inspector checks both scripts for in-root resolution, non-empty content and execute bits. These checks cannot establish execution or DRM master release. |
| `/usr/bin/gamescope` + `/usr/bin/Xwayland` | ARM64 base (`overpressure-gamescope` 3.16.28 `BSD-2-Clause` or Steam Frame `gamescope` 3.16.28 `MIT`) | `systemd --user` (`gamescope-session.service`) | Nested Wayland/Xwayland compositor supporting `--backend openvr`, `--xwayland-count`, and `--vr-overlay-*`. Note: when `libSDL2-2.0.so.0` is `sdl2-compat`, `libSDL3.so.0` (`sdl3`) is `dlopen`ed at startup. |
| `/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json` + `/usr/lib/libvulkan_freedreno.so` | ARM64 base (`deckard-mesa-linux-aarch64` Turnip) | `vrcompositor`, `gamescope`, `Xwayland` (Zink) | Adreno 650 Turnip Vulkan ICD for direct-mode display WSI and Zink OpenGL. |
| `/usr/share/glvnd/egl_vendor.d/50_mesa.json`, `/usr/lib/libEGL_mesa.so.0`, `/usr/lib/libGLX_mesa.so.0`, `/usr/lib/gbm/dri_gbm.so`, `/usr/lib/libgallium-*.so` + GLVND dispatchers (`libEGL.so.1`, `libGLESv2.so.2`, `libOpenGL.so.0`, `libGL.so.1`, `libGLdispatch.so.0`, `libGLX.so.0`, `libwayland-egl.so.1`, `libxcb-glx.so.0`, `libgbm.so.1`) | ARM64 base (`deckard-mesa-linux-aarch64`, `libglvnd`, `wayland`, `libxcb`, `lm_sensors`) | `gamescope`, `Xwayland`, OpenGL/EGL/GLX clients under `MESA_LOADER_DRIVER_OVERRIDE=zink` | Modern Mesa 26.3 direct-links `libgallium-*.so` (requiring e.g. `libsensors.so.5`) from `libEGL_mesa.so.0`, `libGLX_mesa.so.0`, and split `/usr/lib/gbm/dri_gbm.so` loaded by stub `libgbm.so.1` (no legacy `usr/lib/dri/zink_dri.so` or `libdril_dri.so` needed). Direct-linked Gallium built-in `libgbm.so.1` is also accepted; unsupported pre-split non-Gallium GBM layouts remain conservatively unverified/blocked. |
| `/opt/steamvr/bin/linuxarm64/{vrserver,vrcompositor}` | Owner-supplied restricted Valve SteamVR ARM64 runtime | `systemd --user` (`steamvr.service`) | Restricted owner prerequisite (never bundled or downloaded by Frico). |
| `/opt/steamvr/bin/linuxarm64/vrclient.so` | Owner-supplied SteamVR runtime | `gamescope --backend openvr` | AArch64 `ET_DYN` library with a `VRClientCoreFactory` export and resolvable direct `DT_NEEDED` dependencies. No execute bit required. |

## Steam client environment (opt-in)

Add `--steam-client-env` to `seed-user-config` or to `inspect --seed-user-config-dir DIR`
to include `home/steamos/.config/systemd/user/steam.service.d/60-pico4-env.conf`
in the fresh private seed. Steam runs as a sibling of Gamescope and SteamVR,
so their service environments do not reach the client. Frico selects five
assignments from the [pinned PICO session source](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-session/steam.service.d-50-pico4.conf):
Zink for OpenGL, Vulkan for the web helper (`STEAM_EXTRA_ARGS=-cef-use-vulkan`),
Steam's volume handler, and `0xf0` (cores 4–7) for game and desktop launchers.
It omits the Proton mapping hook and never starts or enables Steam.

Use this option only when replacing earlier values for those five variables
is intended. `STEAM_EXTRA_ARGS` replaces the entire earlier argument string.
Frico never merges existing options or writes to a live home. A same-name
user drop-in can shadow a vendor file; later assignments, `EnvironmentFile=`
or `UnsetEnvironment=` can change the result. The seed report identifies the
file only. `inspect` does not evaluate the effective Steam client environment.

On the reviewed Frame recovery image, `disable_bootstrapper.conf` sorts after
`60-pico4-env.conf`, so the generic export leaves only `-skipinitialbootstrap`
in `STEAM_EXTRA_ARGS`. To keep that flag **and** request `-cef-use-vulkan`,
use `--frame-recovery-steam-client-env` instead of `--steam-client-env`, with
`--base-root` pointing to the unmodified recovery root. This private option
checks the pinned Steam unit, bootstrap fragment, Mesa defaults, selector and
launcher. It writes four settings at `60-pico4-env.conf` and shadows only the
reviewed `disable_bootstrapper.conf` at its original sort position.

Use a fresh seed only. Do not overwrite owner fragments or carry the shadow
across image changes. Later owner overrides still win. The optional
[one-launch updater](../../bringup/full/STORAGE.md) temporarily removes only
`-skipinitialbootstrap`. Neither export runs Steam or verifies rendering,
CPU placement or volume handling.

## Offline PICO 4 Proton mapping (opt-in, Linux)

The [PICO session report](https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/docs/internals/session.md#the-steam-client)
observed DXVK 3.1 in Proton Experimental rejecting Adreno 650 because
Turnip lacked `storageBuffer8BitAccess`. Proton 11 stable used DXVK 2.7
in that test. **`proton-stable` is a moving alias.** Check the versions
before choosing this workaround. Frico does not test the GPU or run games.

Use only offline copies in a dedicated, owner-only directory named
`frico-proton-stage` outside home and Steam trees. Supply plain file names
and repeat `--log` oldest first. For example:

```sh
frico-rs steam-proton-mapping --stage /mnt/scratch/frico-proton-stage \
  --config input.vdf --log previous.txt --log current.txt --output proposed.vdf
```

Following the [PICO mapping contract](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-session/steam-proton-mapping),
the last non-user recommendation in file order wins. Only unmapped apps
recommended `proton-experimental-arm64` get `proton-stable`, empty config
and priority 250. Existing entries and defaults stay intact. The new
private output contains the **entire sensitive config**, unchanged when
nothing qualifies. Keep it private. No live discovery, installation or
startup hook runs; incomplete logs can yield stale recommendations.

Use UTF-8 quoted KeyValues with `//` comments, unique mapping paths and
decimal app keys. Use single-link regular files, up to four logs, 8 MiB
per file including output, 50,000 recommended apps and 64 nested blocks.
The command requires Linux `openat2`, `/proc/self/fd` and a filesystem
supporting linkable `O_TMPFILE`. It refuses existing output names.

## SteamVR User Environment

Frico does not auto-activate `steamvr.service`. `frico_xr_session seed-user-config` writes an inert, environment-only user drop-in at `~/.config/systemd/user/steamvr.service.d/60-pico4-env.conf`:

```ini
[Service]
# Basalt 6DoF VIO
Environment=PICO4_SLAM=1
Environment=PICO4_SLAM_BACKEND=basalt
Environment=PICO4_SLAM_VIO_CONFIG=/usr/share/pico4-basalt/pico4-vio.json
Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so
# PICO 4 SteamVR pacing
Environment=XRT_COMPOSITOR_SCALE_PERCENTAGE=100
Environment=PICO4_FRAMES_AHEAD=1
Environment=PICO4_VSYNC_LEAD_US=5000
Environment=PICO4_LAZY_DEPTH_CLEAR=1
Environment=SDL_VIDEO_ALLOW_SCREENSAVER=1
```

### Upstream Defaults & Required Values
- `PICO4_SLAM_BACKEND=basalt` and `VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so` are required. Upstream `pico4_slam.c` defaults `PICO4_SLAM_BACKEND` to proprietary `stock` (`pico4-slamd`), which Frico omits.
- In `pico4_slam.c`, `PICO4_SLAM` defaults to `true` and `PICO4_SLAM_VIO_CONFIG` defaults to `/usr/share/pico4-basalt/pico4-vio.json` when omitted. The seed emits all four Basalt assignments explicitly.
- Any explicit `VIT_SYSTEM_LIBRARY_PATH` or `PICO4_SLAM_VIO_CONFIG` override must resolve canonically to the verified Basalt library or VIO config.

### Restrictions & Parser Behavior
- **Private seed drop-ins:** Single-line `[Service]` `Environment=KEY=VALUE` entries only; no `Exec*`, `[Install]`, privileges, or line continuations.
- **Staged launch units:** Owner bring-up for the nested session requires effective `steamvr.service` and `gamescope-session.service` in the staged root (user config, `/etc/systemd/user`, then `/usr/lib/systemd/user`). For ordinary direct-launch services, `gamescope-session.target` is reported separately and the service can be the entry point without it; for the packaged MIT `gamescope-session.service` (which sets `RefuseManualStart=yes`), the effective vendor base `gamescope-session.target` is also required. The check applies direct unit drop-in precedence and `ExecStart=` resets, and requires a statically resolvable, nonempty executable. It reports statuses without exposing commands or arguments. A private seed cannot supply or override launch units (or `gamescope-session.target` when using the packaged unit).
- **Pinned packaged `EnvironmentFile=` exception:** Effective vendor base units at `/usr/lib/systemd/user/gamescope-session.service` and `/usr/lib/systemd/user/steamvr.service` may carry a single exact non-continued `EnvironmentFile=/usr/share/deckard/mesavars.sh` directive only when unshadowed, single-link, regular, and symlink-free in the confined base root. For `gamescope-session.service`, the unit itself, the effective unmasked and unoverridden vendor base `/usr/lib/systemd/user/gamescope-session.target` (with no competing or invalid target drop-ins and no private seed shadow), and all five shipped MIT `deckard-steamvr-session` `1.6.1-8` support files (`/usr/share/deckard/mesavars.sh`, `/usr/lib/steamos/gamescope-session`, `gamescope-onready`, `gamescope-cleanup`, `gamescope-env-list`) must match exact mode, size, and SHA-256 pins in the base layer; for vendor base `steamvr.service` (whose proprietary unit bytes are not distributed), `/usr/share/deckard/mesavars.sh` must match its exact pin. The inspector applies the three reviewed Mesa assignments (`MESA_GL_VERSION_OVERRIDE`, `MESA_GLSL_VERSION_OVERRIDE`, `VRCOMPOSITOR_TU_DEBUG`) after `Environment=` and before final `UnsetEnvironment=` without parsing or executing shell code.
- **Conservative failures:** Missing, masked, malformed, or unusable launch services block owner readiness. Missing launch units do not block a FOSS-only stage waiting for owner SteamVR. Malformed environment syntax, repeated or optional (`-`) or unrecognized `EnvironmentFile=` directives, any `EnvironmentFile=` in drop-ins, higher-precedence unit overrides, or private seeds, `PassEnvironment=`, credential directives, `PAMName=`, and unresolved environment-affecting overrides block readiness. Missing, masked, overridden, or drop-in-conflicted packaged `gamescope-session.target` and missing, altered, wrong-mode, symlinked, hardlinked, directory-decoy, or upper-layer-shadowed packaged support files also fail closed. Standard `systemd.syntax(7)` continuations skip comments and end on blank lines; unrelated settings such as `RestartMode=` and `RuntimeDirectory=` are not evaluated.
- **Runtime mutual exclusion:** Standalone `monado-service` and SteamVR `driver_monado` require exclusive DRM, SLPI, camera, SPI19, and UART1 access and cannot run simultaneously.

### Offline Inspection Meaning
- Passing `frico_xr_session inspect` verifies staged configuration, active user config files, and static AArch64 ELF linkage only.
- Offline inspection does not execute staged services, evaluate the full systemd dependency graph or prove that a unit will launch. It does not touch live `$HOME` or prove live SteamVR, Basalt tracking, Vulkan scanout, or hardware operation.

## Verified Public FOSS ARM64 Gamescope Support

For default OpenVR discovery, the staged template and active registry must select `/opt/steamvr` at `runtime[0]`. [OpenVR reads the first entry](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/src/vrcore/vrpathregistry_public.cpp#L317-L323). Safe trailing paths are allowed. The Monado driver may appear anywhere in `external_drivers`. The check does not establish which registry or runtime an environment override would select.

The [OpenVR client loader](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/src/openvr_api_public.cpp#L111-L170) opens `vrclient.so` by path. Owner readiness therefore checks that library separately from Gamescope's static dependencies. The inspector checks the export name without loading the library, invoking the factory, negotiating `IVRClientCore_003` or connecting to SteamVR. An absent owner runtime still permits `foss-ready-pending-owner-steamvr`.

Reference metadata lives in [`data/gamescope_openvr_evidence.json`](data/gamescope_openvr_evidence.json). Both published ARM64 FOSS packages (`overpressure-gamescope-3.16.28-1`, `BSD-2-Clause`, and Valve's `deckard-arch-hotfixes` `gamescope-3.16.28-1`, `MIT`) bundle open-source OpenVR client glue with zero proprietary `DT_NEEDED` libraries and expose `--backend openvr` (`openvr => use OpenVR backend (outputs as a VR overlay)`), `--xwayland-count`, and `--vr-overlay-*`. `overpressure-gamescope` additionally carries PICO 4 ReparentNotify crash and non-Steam Xwayland click fixes.

## Python API & CLI Usage

`inspect` uses the paired host `frico-rs` from the same checkout for ELF structure and direct linkage checks. Set `FRICO_RS_BIN` to the absolute path of the built executable if it is outside the Python environment’s `bin` directory. One inspector is reused for the session and reads only bounded ranges of each confined buffer.

Reuses [`xr/bridge/validate_steamvr_contract.py`](../bridge/validate_steamvr_contract.py) and [`target/src/frico_target/verifier.py`](../../target/src/frico_target/verifier.py) read-only:

- `inspect_session_prerequisites(base_root, target_stage, *, verify_target_manifest=True, user_config_dir=None, user_home_rel="home/steamos", redact_paths=True) -> dict`
- `seed_user_config(target_stage, output_dir, *, user_home_rel="home/steamos", base_root=None, verify_target_manifest=True, redact_paths=True, steam_client_env=False) -> dict`
- `load_session_reference() -> dict`

```bash
# Inspect two read-only layers (FOSS-only base without user home -> foss-ready-pending-owner-steamvr)
PYTHONPATH=xr/session python3 -m frico_xr_session inspect \
  --base-root /path/to/private/arm64-base \
  --target-stage /path/to/private/frico-target-stage \
  --format json

# Opt-in: generate owner-provisioning user-config seed into a brand-new non-existent 0700 directory
# (writes openvrpaths.vrpath, steamvr.vrsettings, logs/, relative .steam/{steam,root} links,
# and inert environment-only steamvr.service.d/60-pico4-env.conf strictly outside base/target/$HOME/repo)
PYTHONPATH=xr/session python3 -m frico_xr_session seed-user-config \
  --target-stage /path/to/private/frico-target-stage \
  --base-root /path/to/private/arm64-base \
  --output-dir /path/to/private/fresh-seed-dir

# Read-only audit evaluating an explicit private user-config seed alongside base + target
PYTHONPATH=xr/session python3 -m frico_xr_session inspect \
  --base-root /path/to/private/arm64-base \
  --target-stage /path/to/private/frico-target-stage \
  --user-config-dir /path/to/private/fresh-seed-dir \
  --format json

# View verified FOSS ARM64 Gamescope evidence and component-to-consumer map
PYTHONPATH=xr/session python3 -m frico_xr_session reference --format json
```

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=xr/session python3 -m unittest discover -s xr/session/tests -v
```
