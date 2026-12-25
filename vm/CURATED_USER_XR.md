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

## Opt-in combined AV mode (`--audio-mode`)

Pass `--audio-mode routed` or `--audio-mode no-wireplumber` to combine this
OpenXR + Gamescope proof with the PipeWire/WirePlumber user-audio proof inside
one PAM-backed `frico-user` (`1000:1000`) session (`foss-compose-user-xr-audio-v1`).
Omitting `--audio-mode` leaves the default XR-only mode unchanged.

```bash
# Combined routed AV proof (Gamescope + Monado OpenXR + PipeWire/WirePlumber auto_null)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_xr \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --lavapipe-packages "$LAVAPIPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR" \
  --audio-mode routed

# Combined matched control (WirePlumber masked; zero links and zero audio frames)
PYTHONPATH=vm python3 -m frico_vm.curated_boot_user_xr \
  --packages "$FOSS_PACKAGES" \
  --user-service-packages "$USER_SERVICE_PACKAGES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" \
  --lavapipe-packages "$LAVAPIPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" \
  --work-dir "$PRIVATE_WORK_DIR" \
  --audio-mode no-wireplumber
```

- **Additional prerequisites:** Vendored nightly `rust-src` alongside `/usr/bin/zig`
  so `system/audio/_frico_audio_probe.py` can compile the offline ARM64
  `spa-alsa-probe` client, plus hermetic system `/usr/bin/cargo`, `/usr/bin/rustc`,
  and `/usr/bin/zig` with cached Cargo registry and rustup toolchain under the
  account's passwd home (compiler-wrapper isolation clears `RUSTC_WRAPPER` and
  `RUSTC_WORKSPACE_WRAPPER`) for the `audio-barrier` stereo client.
- **Explicit admission & synchronization:** In combined mode only, the host
  compiles `stereo-frame` with `audio_barrier=True` and explicit
  `timeout_seconds=120` for cold ARM64 cross-compilation (XR-only keeps the
  default compile call without `audio_barrier`), adds the root mode-`0400`
  `/boot-user-xr-audio` marker (`foss-compose-user-xr-audio-v1\n`) to the XR
  initramfs fragment, appends the standard mode-pinned user-audio initramfs
  fragment, and pins all three mode hashes into `compose-boot-init`. Partial or
  accidental mixes are refused. After submitting the first verified stereo
  frame, `stereo-frame` signals `submitted` and waits up to **90s** from that
  first submitted frame for an atomically published root-owned `resume` marker.
  The guest witness grants held audio probe clients bounded extra time, verifies
  the active routed audio window (or matched WirePlumber-withheld control) with
  live processes, publishes `resume` atomically, and keeps the audio stack live
  through frame two before teardown.
- **PipeWire socket isolation:** In combined mode, Gamescope looks for its
  optional PipeWire connection in the read-only graphics runtime. Both audio
  test clients use the normal user socket, so the consumer still triggers the
  first activation. The test proves routed user audio during XR; it does not
  exercise Gamescope capture or streaming.
- **Evidence & budgets:** Runs at fixed **2816 MiB** TCG guest RAM with no
  network or peripherals and a **360s** combined host boot ceiling (XR-only
  stays at `330s`). The host requires ordered `handoff`, `services`,
  `user-services`, `FRICO_USER_GRAPHICS` (preserving allowlisted
  `graphics_frame_verdict` failure details), `FRICO_USER_XR`,
  `FRICO_USER_AUDIO`, a single `FRICO_USER_AV` handshake record bound to all
  digests and `--audio-mode`, and `pass`, plus unchanged sealed disk and input
  readbacks. Standalone modes refuse combined evidence.
- **Scope limits:** Proves software-emulated coexistence in TCG only; it makes
  no physical hardware, display, ALSA device, headset, or general readiness
  claims.

## Boot the authenticated session from disk

`session-disk build` puts the pinned Phoenix Image, combined initramfs, and
U-Boot FIT script in the first GPT partition. The second partition holds the
unchanged 1 GiB curated Btrfs system. Add `--withheld-output` to build the
WirePlumber-withheld control from the same root and client binaries. Each boot
uses one sealed disk. The build also writes the paired host frame verifier.

From the paired Python environment, use the same pinned inputs as above:

```bash
PYTHONPATH=vm python3 -B -m frico_vm session-disk build \
  --packages "$FOSS_PACKAGES" --user-service-packages "$USER_SERVICE_PACKAGES" \
  --gamescope-packages "$GAMESCOPE_PACKAGES" --lavapipe-packages "$LAVAPIPE_PACKAGES" \
  --kernel-gzip "$PHOENIX_KERNEL" --work-dir "$PRIVATE_WORK_DIR" \
  --output "$ROUTED_DISK_SET" --withheld-output "$WITHHELD_DISK_SET" \
  --verifier-output "$PRIVATE_WORK_DIR/user-gamescope-frames"
```

Keep the returned manifest pins separately. Verify or boot an existing disk
set with the pinned stock QEMU U-Boot used by `native-disk`. Boot also needs the
paired `frico-rs`, `user-gamescope-frames`, and Pillow for evidence verification.
The launcher does not use the build inputs or compiler.

```bash
PYTHONPATH=vm python3 -B -m frico_vm session-disk verify \
  --disk-set "$ROUTED_DISK_SET" --manifest-sha256 "$ROUTED_PIN" --firmware "$UBOOT"
PYTHONPATH=vm python3 -B -m frico_vm session-disk boot \
  --disk-set "$ROUTED_DISK_SET" --manifest-sha256 "$ROUTED_PIN" --firmware "$UBOOT" \
  --frame-verifier "$PRIVATE_WORK_DIR/user-gamescope-frames"
```

U-Boot loads the kernel, initrd, and fixed command line from disk and relocates
QEMU's device tree below `0x90000000`. Linux checks the in-place initrd range
and verifies `/dev/nvme0n1p2` before asking for one fresh serial challenge. The
launcher supplies only that challenge after Linux is ready. The same PAM,
graphics, XR, and audio checks bind their ordered evidence to it. Each run starts
with a fresh RAM upper layer and verifies clean poweroff and unchanged root and
disk. This is a QEMU-only proof.
