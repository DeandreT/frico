# Curated integrated OpenXR user session

This opt-in diagnostic (`foss-compose-user-xr-v1`) extends
[Curated headless user graphics](CURATED_USER_GRAPHICS.md) on the curated ARM64
Btrfs boot with an integrated simulated Monado OpenXR stereo-frame proof running
under the same locked `frico-user` (`1000:1000`) PAM-backed `systemd --user`
manager.

It retains all 7 core service checks, all 7 user-service checks, the headless
Gamescope/Xwayland stack, the guest-local XTEST repaint check, and both 320×240
`gamescopectl` PNG captures. During the post-repaint window while Gamescope
stays live, it starts two additional RAM-staged diagnostic `systemd --user`
units:

- `frico-user-monado.service`: executes the verified unmodified sealed-target
  `/usr/bin/monado-service` directly with `SIMULATED_ENABLE=1`,
  `XRT_COMPOSITOR_NULL=1`, `XRT_NO_STDIN=1`, `LP_NUM_THREADS=1`, and
  `VK_LOADER_LAYERS_DISABLE=~all~`. No target-supplied unit or ambient unit is
  activated (`target_unit_activation_allowed: false`).
- `frico-user-xr-client.service`: executes the fixed offline-built OpenXR
  stereo-frame client (`--mode render --allow-software-gpu --frames 2`) against
  the stock system default runtime chain (`/etc/openxr/1/active_runtime.json` ->
  `/usr/share/openxr/1/openxr_monado.json` -> `/usr/lib/libopenxr_monado.so`)
  without `XR_RUNTIME_JSON` or user-level OpenXR overrides.

## Inputs and prerequisites

Run with the same curated base/target, kernel, five user-service archives, and
95 Gamescope smoke archives described in
[Preparing curated boot inputs](CURATED_INPUTS.md), plus the six pinned Holo
Core `mash-20251118.3` Lavapipe archives from
[`holo_core_arm64_lavapipe.json`](../graphics/manifests/holo_core_arm64_lavapipe.json):

```bash
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_xr \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --lavapipe-packages "$LAVAPIPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR"
```

In addition to the [curated boot prerequisites](README.md#prerequisites) and
the `curated_boot_user_graphics` prerequisites (Python with **Pillow**,
`/usr/bin/zstd`, and `mold`), this mode requires:

- `/usr/bin/zig` and system Khronos headers (`/usr/include/openxr/openxr.h`,
  `/usr/include/vulkan/vulkan.h`) for compiling the offline ARM64
  `stereo-frame` client via `xr/driver/frico_xr_driver/stereo_frame.py`.
- A private mode-`0700` work directory (`--work-dir`).

## Isolation, budgets, and scope

- **Separate software Vulkan closure:** The 6-archive / 7-ELF Holo Core
  Lavapipe payload and compiled `stereo-frame` client are staged in an
  independent manifest-pinned read-only RAM subtree mounted at `/run/frico-xr`
  (`/run/frico-xr/lvp`). Both XR units use the sealed base dynamic loader,
  `libc.so.6`, `libopenxr_loader.so.1.1.53`, `libvulkan.so.1.4.328`, and sealed
  target Monado binaries with zero `/run/frico-gfx/` library crossover.
- **Process and runtime checks:** The guest witness verifies UID/GID `1000:1000`,
  `NoNewPrivileges=1`, zero effective/permitted/ambient capabilities, exact
  per-unit cgroups, `/run/user/1000/monado_comp_ipc` ownership, live library
  mappings, that `monado-service` remains running after the client exits, that
  Gamescope and `/run/user/1000/gamescope-0` stay live through XR teardown,
  empty cgroups after ordered stop, and zero failed user units.
- **Budgets (XR mode only):** Fixed **2816 MiB** QEMU guest RAM (`768 MiB` for
  ordinary/services/user-services and `2304 MiB` for graphics-only remain
  unchanged), `RuntimeMaxSec=220s` for `frico-user-graphics.service` (90s
  post-repaint coexistence wait), `280s` guest witness timeout, and `330s` host
  boot timeout. The sealed 1 GiB read-only Btrfs disk, `MAX_OUTPUT` (256 KiB),
  and QEMU kernel command line remain unchanged.
- **Boundaries:** Software CPU Vulkan (`llvmpipe`), simulated HMD, and null
  compositor only. Does not exercise hardware, physical displays, visible
  headset output, Steam/OpenVR, interactive logins, or seats.
