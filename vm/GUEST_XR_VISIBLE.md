<!-- SPDX-License-Identifier: MIT -->
# Visible ARM64 guest XR projection

This opt-in diagnostic runs stock Gamescope/Xwayland and stock PICO 4
Monado with CPU Lavapipe in one isolated full-system ARM64 QEMU guest.
It does not run Steam, boot a production image, or test a physical GPU,
tracking, display scanout or a device.

Prepare inputs **offline from the checked-in project pins**:

- Build a private clean base with `frico_system_base build --profile
  pico4-runtime --inputs-dir … --output …`, using the default shipped package
  manifests and source epoch. Pass the output directory containing `base/`
  and `manifest.json`. The diagnostic recomputes the base tree and requires
  the independently pinned `pico4-runtime` identity; it does not accept a
  disk image or a caller-supplied digest. It builds and verifies a separate
  private ext4 image and compares every member to the pinned base.
- Stage the default PICO 4 target with `frico_target stage --pkg-dir …
  --sha256sums … --output …`, using [the checked-in target
  catalog](../target/README.md), without standalone session opt-ins. The
  target is matched against an independent tree pin; only the three stock
  Monado executable/runtime/JSON members are copied, with member pins.
- Stage the 95 archives from [the Gamescope software pins](manifests/gamescope_software_smoke.json),
  the pinned Phoenix `7.2-15` and BusyBox from the VM manifest, and the six
  Holo archives `vulkan-swrast`, `llvm-libs`, `libedit`, `libxml2`, `icu` and
  `xcb-util-keysyms` from the [Lavapipe manifest](../graphics/manifests/holo_core_arm64_lavapipe.json).
  Each of these three input directories contains plain files named as
  listed in the corresponding pin, not symlinks.

With an existing mode-`0700` scratch parent outside the checkout and the
input trees, and the normal offline e2fsprogs, nightly Rust (`aarch64-unknown-linux-musl`),
Zig, OpenXR/Vulkan header, `bwrap`, QEMU, zstd, and Pillow prerequisites:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=vm python3 -m frico_vm.guest_xr_visible \
  --base "$BASE" --target "$TARGET" --gamescope-inputs "$GAMESCOPE" \
  --boot-inputs "$BOOT" --holo-inputs "$HOLO" --work-dir "$SCRATCH"
```

The guest orchestration builds offline from the locked static ARM64 Rust crate
[`vm/guest-xr-visible`](guest-xr-visible/README.md) and is staged as `/init`,
`/guest-run`, and `/target/opt/xr-run`, replacing the legacy guest shell scripts
while preserving the Gamescope `guest_scripts` override boundary. The two
userlands keep their pinned CPU providers separate and share only the local
guest X11 endpoint. The compiled test-only stereo client still reads back every
eye pixel and submits real two-view projection layers. The test first captures
a neutral window with no OpenXR client. It waits for verified left and right
patterns in the mapped, focused Monado X11 window, then requests exactly one
stock Gamescope screenshot during active submissions. It samples the submission
count after the image completes and requires a new successful submission before
acknowledging capture. The Gamescope process must exit normally or in response
to the guest's shutdown signal. The two opaque backgrounds and two colored
centers must be in their corresponding 640×240 screenshot regions; successful
client submission alone cannot pass. The JSON receipt contains bounded counts
and digests, with no guest logs, screenshot bytes, or filesystem paths.

When compiled with the `visible-capture` feature, the test stereo client renders
each eye in one render pass using `VK_ATTACHMENT_LOAD_OP_DONT_CARE` and clears a
complete, non-overlapping partition of the four background strips plus the
center rectangle through `vkCmdClearAttachments`. This writes every swapchain
pixel once directly in its final color before synchronized full-image readback,
layout restoration, and `xrReleaseSwapchainImage`, avoiding any intermediate
whole-image clear color while keeping the exact pixel patterns, source hashes,
per-frame OpenXR/Vulkan lifecycle, and host screenshot checks intact. Passing
this diagnostic proves only software-rendered stereo projection through stock
Monado, Xwayland, and Gamescope inside an isolated ARM64 QEMU guest; it does not
validate physical PICO 4 GPU rendering, display scanout, hardware timing, or
synchronization behavior outside this test client.
