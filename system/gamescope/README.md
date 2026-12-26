# Optional ARM64 Gamescope & Xwayland Session Layer (`system/gamescope/`)

MIT-licensed offline builder, read-only verifier, base composer, rootless ext4 handoff, and closed-sandbox verifier that stages an optional, self-contained open-source ARM64 **Gamescope** (`--backend openvr`) + **Xwayland** + **SDL2-compat / SDL3** + **XKB** overlay layer outside the repository.

Designed to compose cleanly atop [`frico_system_base`](../base/README.md) (`pico4-runtime`) for downstream [`frico_native`](../../native/README.md) (`native-build --base-dir`) and [`frico_target`](../../target/README.md) workflows with zero path clobbering, zero modifications to default builds or pristine clean roots, and zero proprietary software.

## Pinned FOSS Delta & Sibling Pin Reuse

No upstream archives or binaries are stored in this repository. Pin metadata lives in [`manifests/pico4_gamescope_delta.json`](manifests/pico4_gamescope_delta.json):

- **48 new pinned FOSS delta packages** (~19.30 MiB compressed):
  - `overpressure-gamescope` `3.16.28-1` (`BSD-2-Clause`, `overpressure/packages` `2026.12.6`): `/usr/bin/gamescope` (with compiled `COpenVRBackend` `--backend openvr` and `--vr-overlay-*`), helper utilities, Vulkan WSI implicit layer, and Lua scripts/looks.
  - `xorg-xwayland` `24.1.9-1`, `xorg-server-common` `21.1.20-1`, `xorg-xkbcomp` `1.4.7-1`, and `xkeyboard-config` `2.46-1` (matched to `overpressure/packages` `packages.lock`).
  - `sdl2-compat` `2.32.58-1.2` (`Zlib`) and `sdl3` `3.2.26-1` (`Zlib`, required because `sdl2-compat` `dlopen`s `libSDL3.so.0` in its static constructor).
  - `lm_sensors` `1:3.6.2-1.2` (`GPL-2.0-only OR LGPL-2.1-only`, matched to `overpressure/packages` `packages.lock` and `holo-core-aarch64-preview` `extra.db.tar.xz`): extracts **only** `/usr/lib/libsensors.so.5*` (required `DT_NEEDED` by Mesa 26.3 `libgallium-26.3.0-devel.so`), strictly omitting `sensord`/`fancontrol`/`sensors` utilities, systemd units, and `/etc` config files.
  - Exact missing transitive `DT_NEEDED` libraries (`seatd` `libseat.so.1`, `libinput`, `libei`/`libeis`/`liboeffis`, `libxkbcommon` without `libxkbregistry`, `libdecor` without Cairo/GTK plugins, `pixman`, `libepoxy`, `libxcvt`, `libxfont2`, `libtirpc`, `nettle`, `luajit`, `lcms2`, `libavif` + AV1 codecs, and X11/XKB/input runtime libraries).
- **5 already-pinned packages reused read-only via `frico_system_base.describe_profile_inputs("pico4-runtime")` (`all_packages`, zero duplicate pins or redownloads):**
  - `glibc` (`steamframe/manifests/steamframe_systemd_257_foss.json`): `usr/lib/libmvec.so*` (required by `gamescope`).
  - `wayland` (`xr/driver/manifests/pico4_monado_basalt_delta.json`): `usr/lib/libwayland-server.so*` (`gamescope`), `usr/lib/libwayland-egl.so.1*` (`dlopen`ed by `SDL3`), and `usr/share/licenses/wayland/COPYING`.
  - `libglvnd` (`xr/driver/manifests/pico4_driver_monado_closure.json`): `usr/lib/libEGL.so.1*`, `usr/lib/libGLESv2.so.2*`, `usr/lib/libOpenGL.so.0*`, and `usr/share/licenses/libglvnd/LICENSE` (GLVND dispatch `dlopen`ed by `Xwayland`/`libepoxy` and `SDL3`, complementing base `libGL`/`libGLX`/`libGLdispatch`).
  - `libxcb` (`graphics/manifests/steamframe_arm64_turnip.json`): `usr/lib/libxcb-glx.so.0*` (`DT_NEEDED` by `libGLX_mesa.so.0`) and `usr/share/licenses/libxcb/COPYING`.
  - `deckard-mesa-linux-aarch64` (`graphics/manifests/steamframe_arm64_turnip.json`): Mesa 26.3 GBM loader (`usr/lib/libgbm.so*`) + split DRI GBM plugin (`usr/lib/gbm/dri_gbm.so`), GLVND vendor manifest (`usr/share/glvnd/egl_vendor.d/50_mesa.json` → `libEGL_mesa.so.0`), `usr/lib/libEGL_mesa.so.0*`, `usr/lib/libGLX_mesa.so.0*`, directly linked `usr/lib/libgallium-26.3.0-devel.so` (Zink over Turnip; zero LLVM, zero Lavapipe, zero swrast), and `usr/share/drirc.d/00-{mesa,turnip,zink}-defaults.conf`. Legacy `/usr/lib/dri/*` DRIL stubs (`zink_dri.so`, `libdril_dri.so`) are not used by Mesa 26.3 direct-link EGL/GLX/GBM and are strictly excluded.

## Clean Layer, Verification & Composition Boundaries

- Stages into a brand-new private (`0700`) directory outside the repository, live `$HOME`, system trees, and inputs; refuses to reuse, overwrite, or `chmod` any pre-existing path, while preserving exact internal directory modes (`0755`, plus special base modes like `0555`/`1777` during `compose-base`) even under `umask 077`.
- Rejects leaf-vs-leaf, leaf-vs-directory, directory-vs-leaf, and ancestor-symlink conflicts at build, verify, and merge time using strictly no-follow confined file descriptors (never mutating `--inputs-dir`, `--base-dir`, `--base-out-dir`, or `--gamescope-out-dir`).
- Default `verify`, `verify-composed-base`, and `verify-sandbox` enforce shipped canonical provenance (`is_shipped_default_manifest=true`, exact 53-package catalog match, `REQUIRED_OVERLAY_PATHS`, merged common-directory/layer counts, `scope_boundaries`, modes, bounded no-follow reads of key ARM64 ELFs + `50_mesa.json`, forbidden-path refusal, and source-controlled deterministic shipped tree SHA-256 pins in [`profile.py`](src/frico_system_gamescope/profile.py)). Both `verify-sandbox` modes reject unverified/unpinned trees or `/usr/lib/dri` entries **before** host loader discovery or any subprocess runs, with no `--expected` or override flag. Custom fixtures require explicit `--manifest` for static `verify` only and are never accepted by `compose-base`, `compose-ext4`, or `verify-sandbox`.
- **Maintaining trusted shipped tree digest pins:** When shipped `pico4-runtime` (`system/base/`) or `manifests/pico4_gamescope_delta.json` archive pins or extracted member lists change intentionally, rebuild `clean-base`, `gamescope-layer`, and `compose-base` from verified SHA-pinned FOSS archives and update `TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256`, `TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256`, and `TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256` together in [`profile.py`](src/frico_system_gamescope/profile.py).
- `compose-base` emits `<OUT>/base/` (directly usable by `native-build --base-dir <OUT>/base` alongside native manager/audio/Wi-Fi overlays) and a distinct `0600` `<OUT>/composed-manifest.json` so it is never conflated with an unmodified `frico_system_base` `manifest.json`.
- Strictly excludes Lavapipe (`vulkan-swrast`/`llvm-libs`), legacy `/usr/lib/dri/*` DRIL/swrast stubs, proprietary Valve SteamVR (`/opt/steamvr`), Steam Client, device firmware, SUID/SGID files, `lm_sensors` daemons/configs/utilities, PAM/polkit/sysusers/tmpfiles/udev/systemd service activation policy, and dev headers. Every manifest records `boot_ready: false` and `flashable_image: false`.

## Optional GTK2 and IBus libraries

The [ARM64 client](https://docs.overpressure.org/phoenix/docs/internals/session/#the-steam-client)
loads GTK2 for the UI and IBus for its web helper. To prepare the libraries
offline, supply the unmodified `compose-base` output, its original `libxcb`
archive, and the public FOSS packages listed in
[`client_libraries.json`](manifests/client_libraries.json). Keep the exact
filenames, including version epochs. The command does no downloading.

```bash
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope compose-client-libraries \
  --base-dir /work/composed/base --inputs-dir /work/basepkgs \
  --inputs-dir /work/clientpkgs --output /work/with-libraries \
  --probe-loader --format json
```

Use `/work/with-libraries/base` as the offline system assembly's `--base-dir`.
The paired `frico-rs` verifies archive snapshots and computes canonical tree
digests. Only the pinned Gamescope tree is accepted; a different provider,
broken link or existing addition requires separate review. The builder copies
the base, adds only missing shared objects, SONAME links and package notices,
and checks the complete result against a separate pin before publishing `base/`.
The original `verify-composed-base` contract continues to cover the unextended
composition. No client, input-method daemon, launch hook or service is included.
Retain upstream notices and satisfy corresponding-source obligations before
redistribution; the manifest records the GTK2 source release and digest.

`--probe-loader` requires Linux, Bubblewrap and QEMU AArch64. It runs the
guest loader and checks each SONAME and its symbols with immediate binding in
separate guest processes. This checks shared-library loading only. Display,
fonts, input-method services, Steam and physical hardware remain untested.
For the optional integration test, set `FRICO_CLIENT_LIBRARY_FIXTURE` to the
private directory containing `composed/base`, `basepkgs` and `clientpkgs`.
The test removes selected links only inside a disposable copy and checks
that missing dependencies and unresolved symbols fail.

## Optional stock user-manager files

After `compose-client-libraries`, use the matching `frico-rs` and a flat directory
of the five stock archives pinned in
[`user_service_inputs_policy.rs`](../../rust/artifact-integrity/src/user_service_inputs_policy.rs)
(systemd, pam, pambase, libnsl and libtirpc):

```bash
PYTHONPATH=system/gamescope/src python3 -B -m frico_system_gamescope compose-user-services \
  --base-dir /work/with-libraries/base --inputs-dir /work/user-archives \
  --output /work/with-user-services --format json
```

Pass `/work/with-user-services/base` to `native-build --base-dir` with the
usual combined ext4 options. The optional PICO-only driver remains a separate
native selection. The original base and the Gamescope layer's extraction
exclusions stay unchanged.

The command verifies the exact client-library tree and uses the Rust collector
for all stock files. The paired `user-service-composition` operation prefixes
the unchanged `user-service-payload` frame with one JSON layout line. The
composer pins that line and the v1 header together. Only the stock libtirpc
library, SONAME link and license may already exist; their modes, bytes and
link text must match. The composer derives the expected tree from the verified
predecessor, the remaining 38 files, two links and missing parent directories.
It checks the private copy and rechecks the source before publishing `base/`.
Keep the reported tree digest for the native handoff.

This adds stock PAM policy, modules and systemd units **offline**. It creates
no account, credentials, login path, activation links or privileged helper.
It runs no package scripts or services. A separate guest check is necessary
to establish session behavior. Preserve notices and corresponding-source
obligations for the selected packages before redistribution.

For opt-in controls, set `FRICO_USER_ARCHIVES` to the dedicated five-archive
directory. After verifying the native PICO-only bundle with full ext4 byte
readback, set `FRICO_CLIENT_BASE` and `FRICO_USER_BASE` to the two `base/`
directories, `FRICO_USER_EXT4_MANIFEST` to the combined ext4 manifest and
`FRICO_USER_EXT4_MANIFEST_SHA256` to the manifest pin from the verified
bundle's `combined_rootfs_identity`. Run the handoff check alone:

```bash
PYTHONPATH=system/gamescope/src:system/gamescope/tests python3 -B -m unittest \
  test_user_services.StockInputsTests.test_verified_native_handoff
```

## Optional stock Wi-Fi authorization files

Use the exact `compose-user-services` output above and the paired `frico-rs`.
Supply the following unsigned ARM64 archives in one local directory. Their
[fixed pins](../../rust/artifact-integrity/src/user_service_inputs/wifi_policy.rs)
match the [Overpressure lock](../network/network_pins.json) and the official
Holo `mash-20251118.3` extra and Deckard `release/0.3.x` package metadata.

- `polkit-126-2.2-aarch64.pkg.tar.zst` (LGPL-2.0-or-later)
- `duktape-2.7.0-7-aarch64.pkg.tar.zst` (MIT, license included)
- `networkmanager-1.52.1-1.1-aarch64.pkg.tar.zst` (LGPL-2.1-or-later and GPL-2.0-or-later)

```bash
PYTHONPATH=system/gamescope/src python3 -B -m frico_system_gamescope compose-wifi-authorization \
  --base-dir /work/with-user-services/base --inputs-dir /work/authorization-archives \
  --output /work/with-authorization --format json
```

Pass `/work/with-authorization/base` to `native-build --base-dir` and select
`--include-wifi` separately. The offline composer adds the stock authority,
libraries, SONAME links, service and D-Bus descriptors, action XML, default
administrator rule, sysusers and tmpfiles declarations. It leaves existing
files intact and excludes setuid helpers, agents and activation links. Keep
the original notices and corresponding sources for redistribution.

The installed service uses `polkitd` (UID/GID 102). At boot, stock sysusers
and tmpfiles must establish that identity and `/etc/polkit-1/rules.d`
(`0750`, root:polkitd). The composer creates no account or local rule and
starts no service. The system bus can activate the installed authority on
demand. File verification alone establishes neither a local login session
nor permission to change connections.

## Stable CLI & Python API (for Root Workflows & Composition)

Run from the repository root with `PYTHONPATH=system/gamescope/src`.
For standalone `check-viability`, `inspect-session`, and `verify-sandbox` with
`--target-stage-dir`, use the paired host `frico-rs` from the same checkout.
If it is not installed alongside Python, set `FRICO_RS_BIN` to the absolute
path of the trusted prebuilt executable. The developer test runner already
provides this pairing.

```bash
# 0. Machine-readable offline pin plan (delegated sibling manifests + 48 delta pins)
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope layer-inputs --format json

# 1. Verify local staged FOSS inputs offline (repeatable --inputs-dir; handles missing pins cleanly)
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope plan \
  --inputs-dir /path/to/shared-inputs \
  --inputs-dir /path/to/base-runtime-delta \
  --inputs-dir /path/to/gamescope-delta \
  --format json

# 2. Materialize optional layer into a brand-new private (0700) output dir outside the repo
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope build \
  --inputs-dir /path/to/shared-inputs \
  --inputs-dir /path/to/base-runtime-delta \
  --inputs-dir /path/to/gamescope-delta \
  --base-dir /path/to/pico4-runtime-base/base \
  --output /path/to/private/gamescope-layer-out

# 3. Verify staged manifest.json, canonical package pins, modes, digests, ARM64 ELFs, and non-clobber
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope verify \
  /path/to/private/gamescope-layer-out \
  --base-dir /path/to/pico4-runtime-base/base

# 4. Compose verified shipped pico4-runtime base + Gamescope layer into a fresh private base/
#    usable directly by `frico_native build --base-dir <OUT>/base` (with manager/audio/Wi-Fi overlays)
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope compose-base \
  --base-out-dir /path/to/pico4-runtime-base \
  --gamescope-out-dir /path/to/private/gamescope-layer-out \
  --output /path/to/private/composed-base-out

PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope verify-composed-base \
  /path/to/private/composed-base-out

# 5. Offline ELF viability + xr/session prerequisite check on composed base + target
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope check-viability \
  --base-dir /path/to/pico4-runtime-base/base \
  --gamescope-overlay-dir /path/to/private/gamescope-layer-out/overlay \
  --target-overlay-dir /path/to/staged-target/overlay

PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope inspect-session \
  --base-dir /path/to/pico4-runtime-base/base \
  --gamescope-overlay-dir /path/to/private/gamescope-layer-out/overlay \
  --target-stage-dir /path/to/staged-target \
  --format json

# 6. Closed bwrap --unshare-all + qemu-aarch64 proof on VERIFIED inputs only (no compositor/SteamVR)
PYTHONPATH=system/gamescope/src python3 -m frico_system_gamescope verify-sandbox \
  --composed-base-dir /path/to/private/composed-base-out \
  --target-stage-dir /path/to/staged-target \
  --format json
```

Importable Python API (`frico_system_gamescope`): `describe_layer_inputs`, `plan_gamescope_layer`, `build_gamescope_layer`, `verify_gamescope_layer`, `compose_base_with_gamescope`, `verify_composed_base`, `check_composed_viability`, `inspect_composed_session`, `compose_and_verify_ext4`, `verify_sandbox_execution`, `LAYER_NAME`, `COMPATIBLE_BASE_PROFILE`, `DELTA_MANIFEST_RELPATH`.

`check-viability` exit codes: `0` when all reported ELFs are viable (ABI/4 KiB page-size compatible, valid ELF, resolved `PT_INTERP`, and satisfied `DT_NEEDED`) and all script `#!` interpreters resolve across the composed base and any supplied `--target-overlay-dir`; `1` on any reported nonviable ELF, missing SONAME, or unresolved interpreter; and `2` on input or paired `frico-rs` errors. JSON reports still record `boot_ready: false`, and `frico_system_base check-viability` retains its diagnostic exit behavior.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=system/gamescope/src python3 -m unittest discover -s system/gamescope/tests -v
```

## Limits

- Staging, base composition, and closed sandbox verification prove static integrity, non-clobbering composition, ARM64 ELF linkage, `gamescope --version` / `--help` OpenVR backend flags, `Xwayland -version`, `xkbcomp -version`, confined ARM64 `dlopen(RTLD_NOW)` loading of GLVND + Mesa 26.3 EGL/GLX/GBM-DRI/Gallium-Zink (`libEGL.so.1`, `libGLESv2.so.2`, `libOpenGL.so.0`, `libGL.so.1`, `libGLX.so.0`, `libGLdispatch.so.0`, `libwayland-egl.so.1`, `libxcb-glx.so.0`, `libsensors.so.5`, `libgbm.so.1`, `libgallium-26.3.0-devel.so`, `usr/lib/gbm/dri_gbm.so`, `libEGL_mesa.so.0`, `libGLX_mesa.so.0`) without legacy `/usr/lib/dri/*` stubs, and offline `xr/session` FOSS readiness (`foss-ready-pending-owner-steamvr`).
- No compositor session, Xwayland display server, SteamVR daemon, GPU scanout, or physical PICO 4 hardware test is performed. Owner-supplied `/opt/steamvr` (`vrserver`, `vrcompositor`, controller remapping destination), Steam Client, device firmware, and live user-session bringup remain external prerequisites.

## Licensing

Original code, tests, manifests, and documentation under `system/gamescope/` are **MIT-licensed** ([`LICENSE`](../../LICENSE)). Staged upstream packages retain their respective upstream open-source licenses recorded in [`manifests/pico4_gamescope_delta.json`](manifests/pico4_gamescope_delta.json):

- **45 of 48** delta packages plus reused `libglvnd` (`usr/share/licenses/libglvnd/LICENSE`), `wayland` (`usr/share/licenses/wayland/COPYING`), and `libxcb` (`usr/share/licenses/libxcb/COPYING`) copy upstream license/copyright texts into `/usr/share/licenses/` in the staged overlay. Reused `deckard-mesa-linux-aarch64` (`usr/share/licenses/deckard-mesa-linux-aarch64/LICENSE`) is already carried by the `pico4-runtime` clean base and is not duplicated in the overlay.
- **SPDX-only upstream archives** (`lm_sensors` `GPL-2.0-only OR LGPL-2.1-only`, `libgudev` `LGPL-2.1-or-later`, `nettle` `LGPL-3.0-or-later` / `GPL-2.0-or-later`, and reused `glibc` `GPL-2.0-or-later` / `LGPL-2.1-or-later`) ship no `/usr/share/licenses/` text file in upstream Arch packaging; their verified SPDX identifiers are preserved in `.PKGINFO` and [`manifests/pico4_gamescope_delta.json`](manifests/pico4_gamescope_delta.json).
