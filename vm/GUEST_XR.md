<!-- SPDX-License-Identifier: MIT -->
# Full-system ARM64 guest XR diagnostic

The opt-in diagnostic boots a verified **pico4-runtime** native bundle in an
isolated ARM64 QEMU `virt` machine. A bundle may include Gamescope; the test
does not start it or SteamVR. Use a hardware-free host with
`qemu-system-aarch64`, Zig, OpenXR and Vulkan development headers, and the
normal native bundle verification tools (`debugfs` and `e2fsck`). Use
Python's `compression.zstd` or `zstd` to read the already-staged archives.

From the checkout, with existing read-only bundle and package directories
and an existing private scratch directory outside both inputs and the repo:

```bash
TMPDIR="$SCRATCH" PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=vm \
  python3 -m frico_vm.guest_xr \
  --bundle-dir "$BUNDLE" --inputs-dir "$INPUTS" --work-dir "$SCRATCH"
```

For a handed-off image, add `--expected-disk-sha256 "$DISK_SHA256"` to bind
the run to the expected disk bytes. The local inputs must include the pinned
BusyBox and glibc bootstrap packages and the pinned `vulkan-swrast`,
`llvm-libs`, `libedit`, `libxml2`, `icu`, and `xcb-util-keysyms` archives.
There are no downloads.

The guest boots the disk's systemd and uses the disk's pinned Monado,
Vulkan loader, and OpenXR loader/runtime. Only the seven needed Lavapipe
ELFs, relocated ICD, compiled stereo client, and diagnostic scripts/units
are added to guest RAM. The guest uses 1 GiB RAM, a dedicated 224 MiB tmpfs
under `/run`, an 80 MiB compressed initramfs cap, and a 120-second QEMU
deadline. Each case uses an ordinary guest user, a fresh private
`XDG_RUNTIME_DIR`, and an idle pollable FIFO for Monado stdin. The image
is attached read-only and SHA-256 checked before and after the boot.

Exit zero and `"passed": true` require two successful
`XR_KHR_vulkan_enable2` frames, complete distinct per-eye pixel readback,
and two-view projection submission. The same boot checks absent service,
absent Vulkan ICD without Turnip fallback, and CPU renderer rejection
without the client opt-in. The report also includes the pin and payload
digests. The scratch subdirectory is removed on exit.

This is a simulated HMD and null compositor test using CPU Lavapipe. It
does not qualify Gamescope execution, a physical PICO 4, Adreno, tracking,
scanout, or a deployable image.
