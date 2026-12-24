<!-- SPDX-License-Identifier: MIT -->
# Full-system ARM64 guest XR diagnostic

The opt-in diagnostic boots a verified **pico4-runtime** native bundle in an
isolated ARM64 QEMU `virt` machine. A bundle may include Gamescope; the test
does not start it or SteamVR. Use a hardware-free host with
`qemu-system-aarch64`, Zig, nightly Rust/Cargo with cached locked
dependencies, libclang, OpenXR and Vulkan development headers (plus
Khronos EGL, GLES2, KHR headers, and `readelf` for `--check-zink`), and the
normal native bundle verification tools (`debugfs` and `e2fsck`). Use
Python's `compression.zstd` or `zstd` to read the already-staged archives.
ARM64 GNU builds use installed target std or build it offline from matching
installed nightly `rust-src` with its bundled dependency sources.
The [guest supervisor](guest-xr/README.md) uses the installed nightly
`aarch64-unknown-linux-musl` target and is linked statically.

From the checkout, with existing read-only bundle and package directories
and an existing private scratch directory outside both inputs and the repo:

```bash
TMPDIR="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=vm \
  python3 -m frico_vm.guest_xr \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" --work-dir "$SCRATCH"
```

For a handed-off image, add `--expected-disk-sha256 "$DISK_SHA256"` to bind
the run to the expected disk bytes. Add `--check-zink` on a verified
Gamescope-enabled native bundle to also exercise the disk's pinned GLVND
(`libEGL.so.1`, `libGLESv2.so.2`, `libGLdispatch.so.0`), Mesa 26.3 Gallium
Zink (`libEGL_mesa.so.0`, `libgallium-26.3.0-devel.so`, `50_mesa.json`),
Turnip ICD, and `lm_sensors` providers inside the same read-only QEMU boot.
The local inputs must include the pinned BusyBox and glibc bootstrap packages
and the pinned `vulkan-swrast`, `llvm-libs`, `libedit`, `libxml2`, `icu`,
and `xcb-util-keysyms` archives. There are no downloads.

The guest boots the disk's systemd and uses the disk's pinned Monado,
Vulkan loader, and OpenXR loader/runtime. Only the seven needed Lavapipe
ELFs, relocated ICD, compiled stereo client, static Rust supervisor, and
diagnostic units are added to guest RAM (plus the small EGL/GLES Rust probe
under `--check-zink`). The guest uses 1 GiB RAM, a dedicated 224 MiB tmpfs under `/run`, an
80 MiB compressed initramfs cap, and a bounded QEMU deadline (120 seconds by
default, 180 seconds with `--check-zink`). Each case uses an ordinary guest
user, a fresh private `XDG_RUNTIME_DIR`, and an idle pollable FIFO for
Monado stdin. The image is attached read-only and SHA-256 checked before and
after the boot.

Exit zero and `"passed": true` require two successful
`XR_KHR_vulkan_enable2` frames, complete distinct per-eye pixel readback,
and two-view projection submission. The same boot checks absent service,
absent Vulkan ICD without Turnip fallback, and CPU renderer rejection
without the client opt-in. With `--check-zink`, preflight fails closed on
disks missing the pinned GLVND/Mesa 26.3 providers or containing on-disk
Lavapipe, and the guest additionally runs two offscreen EGL/OpenGL ES Zink
renders (surfaceless FBO and pbuffer, verifying Mesa 26.3 Zink/Lavapipe
renderer identity, runtime library provenance from disk vs. RAM, and exact
multi-region 64x64 pixel readback) plus three fail-closed negative controls
(software GPU disallowed without `LIBGL_ALWAYS_SOFTWARE=1`, Turnip with no
`/dev/dri` GPU, and missing Vulkan ICD). The report also includes the pin
and payload digests. The scratch subdirectory is removed on exit.

This is a simulated HMD, null compositor, and offscreen Mesa Zink test using
CPU Lavapipe (`boot_ready=false`, `flashable_image=false`,
`hardware_tested=false`). It does not qualify Gamescope execution, live
Wayland/XCB presentation, a physical PICO 4, Adreno/Turnip GPU execution,
tracking, scanout, SteamVR, or a deployable image.
