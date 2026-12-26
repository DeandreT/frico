# Visible translated OpenXR stereo layers

`frico_vm.guest_fex_visible` is an opt-in, diskless ARM64 software diagnostic.
The `fex-visible` feature builds a Linux x86-64 `stereo-frame` client and
a static ARM64 supervisor. It leaves the two-frame `fex-stereo` protocol
and the native `visible-capture` application available separately.

## Inputs and boundaries

Prepare `INPUTS`, `ARM`, `RUNTIME` and `WORK` as in
[FEX OpenXR](GUEST_FEX_OPENXR.md). Use the signed packages and pinned
Phoenix kernel, the full ARM64 service closure and the
[source-built Monado IPC client](../xr/driver/OPENXR_CLIENT.md).
That recipe applies the packaged Vulkan mutex fix and checks the upstream
tag identity. Keep IPC version checks enabled. Stage the resulting
`libopenxr_monado.so` as a regular 0444 file in `RUNTIME`.
Use the [translated stereo build prerequisites](GUEST_FEX_OPENXR_STEREO.md)
and cache the locked dependencies for both Rust crates. Build the
[paired host verifier](../rust/README.md#userspace-workspace--builds)
and export its absolute path as `FRICO_RS_BIN`.

Follow [Gamescope input staging](GUEST_GAMESCOPE.md#local-inputs) for
Bubblewrap, Pillow, QEMU and `DISPLAY_INPUTS`: 95 pinned archives plus
BusyBox. The kernel comes from `ARM`. Keep the two package sets separate.
Use exact pinned filenames, including epochs. If a mirror has rolled,
use a verified copy matching the recorded size and digest. The command
builds its own supervisor and client offline. It never runs the client
on the host. `WORK` must be a caller-owned 0700 directory outside the
checkout and inputs.

From `vm/`, with those absolute paths exported:

```sh
python3 -B -m frico_vm.guest_fex_visible \
  --inputs "$INPUTS" --arm "$ARM" --runtime "$RUNTIME" \
  --display "$DISPLAY_INPUTS" --work "$WORK"
```

Success prints a JSON receipt with the challenge, PNG hashes, region
matches, eye counts and submission observations. Failure exits nonzero.
The temporary guest tree is removed on return. The command does not
install packages, modify system binaries or configure a host display.

The outer initramfs runs headless Gamescope, Xwayland and the neutral
XLogo client with Mesa 26.3.3 and LLVM 23. The `/xr` chroot runs FEX and
stock ARM64 `monado-service` with Mesa 25.2.7 and LLVM 21. It has its own
interpreter, ICD, runtime directory and shared memory. The X11 socket is
local to the guest. Monado selects the simulated HMD and fullscreen XCB
with the null compositor disabled. The translated application has no
`DISPLAY` and submits one stereo projection and two eye-specific quads.

The single newc writer enforces 800 MiB and 16,384 members, including
both roots. The compressed image is limited to 384 MiB. The guest uses
four Cortex-A76 TCG CPUs, 2,304 MiB, UID 12345/GID 992, a 290-second
deadline and a 2 MiB console. No disk, host display, GPU, KVM or network
is attached.

## Guest-local SHM compatibility

This feature and the [D3D11 guest](guest-wine-d3d11/README.md) set
`WLR_XWAYLAND` on their respective guest Gamescope launches.
The [launcher](guest-xr-visible/src/renew.rs) execs the pinned rootless
Xwayland and places a helper on its inherited Wayland socket. For the
single-buffer SHM pools used by Xwayland 24.1.9 it defers pool destruction
until buffer destruction. On reattachment after `wl_buffer.release`, it
destroys the server-side buffer, synchronizes, waits for `delete_id`, then
recreates the buffer with the same pool, offset, dimensions, stride and
format. It reserves one completed startup callback ID for the round trips.
It forwards descriptors without mapping pixels. The client still sees its
original buffer. Reuse before release and unsupported pool operations fail
closed. The helper limits renewals to 4,096, sync waits to 256 messages
and its outer loop to 65,536 iterations. It is specific to this fixture.

With the same pool retention and synchronization alone, the X11 window
showed the patterns while the Gamescope PNG stayed black. Renewing the
object restored both eyes. In the pinned Gamescope source,
[texture lookup](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/src/steamcompmgr.cpp#L1601-L1626)
can return a cached texture,
[SHM import](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/src/rendervulkan.cpp#L4410-L4510)
copies pixels, and [buffer destruction](https://github.com/ValveSoftware/gamescope/blob/ea3579ed612151eaa005d526a2533e8932854f58/src/BufferMemo.cpp#L13-L85)
retires the cache entry. A stale copy on reuse is therefore plausible.
The helper can affect timing. The check cannot inspect the cached texture,
attest XWM-to-Wayland transport or identify the submission in the PNG.

## Evidence

The host generates two independent 28-bit challenges and adds four
orientation marks per eye. Each eye contains an 8 by 4 grid inside the
central half of the original angular field. The left eye uses a
red surround with blue and cyan cells. The right uses green with yellow
and magenta cells. Each render pass clears a disjoint partition, waits
for GPU completion, verifies every source pixel and restores the image
layout before release.

### LOCAL exterior and VIEW charts

The translated supervisor requests the stock graphics renderer with
`XRT_COMPOSITOR_COMPUTE=0`. The request alone cannot prove which code ran.
In Monado v25.1.0 (`3b450e37b624f5edea366492ee2d267d673a35aa`),
`comp_compositor.c` selects the projection fast path only for a single
projection layer. In `comp_render_gfx.c`, `calc_mvp_full` uses the eye
matrix for VIEW quads. `crg_distortion_after_squash` applies distortion
without a second timewarp. This diagnostic checks layered presentation;
it cannot establish registration of a solitary world-locked projection.

Require three supported layers, mutable primary stereo FOV, and two
896 by 1007 recommended views. Locate both eyes in LOCAL and VIEW, and
VIEW in LOCAL, at the same predicted display time. Submit in this order:

1. A stereo LOCAL projection with the located poses and enlarged guard
   FOV. Its `[0,896) × [0,496)` subimages supply all eight exterior regions.
2. An opaque left-only VIEW quad with the left chart and markers.
3. An opaque right-only VIEW quad with the right chart and markers.

Each eye has one swapchain with three images. Acquire, wait, render,
synchronize, read back and release one image per eye per submitted frame.
Both subimages refer to the same last release, array index zero. The client
resolves the submitted handles to eye and image indices. The host checks
those indices, the independent mapping observations, layer flags, spaces,
eye order, geometry, poses, timing and whole-image hashes. OpenXR exposes
no per-layer acknowledgement of which image the service ultimately sampled.

The chart subimage is `[224,672) × [500,1003)`. Its 448 by 503 texels
use 56-column cells and rows of 125, 126, 126 and 126 texels. Replicate
four texels on each edge, including corners, because linear filtering can
cross an image rectangle. The padded chart accounts for 233,016 verified
pixels, including 7,672 padding pixels. The remaining 669,256 are the eye
background. The host rebuilds all 902,272 pixels from its own challenge
and the declared channel order, then compares FNV-1a with the synchronized
readback. FNV-1a is a consistency check, not cryptographic authentication.

For half tangents `a` and `b`, the original grid spans `[-a/2,a/2]`
horizontally and `[-501b/1007,505b/1007]` vertically. Compose each actual
VIEW eye pose with the centre `(0,2b/1007,-1)` and size `(a,1006b/1007)`
in metres. The eye view matrix cancels the eye pose, so the chart transform
contains no world head rotation or frame-age estimate.

In Monado v25.1.0 `simulated_hmd.c`, the normalized wobble quaternion
has scalar input 1 and vector norm at most `sqrt(18)/64`. Relative rotation
is at most `d = 4 atan(sqrt(18)/64)`. For horizontal and vertical tangents
`a = tan(42.5°)` and `b = 70a/65`, a target ray has length at most
`R = sqrt(1+a²+b²)` at unit depth. For either axis `t`, the enclosing
half-angle is `atan(t) + asin(R sin(d) / sqrt(1+t²))` from the angular
distance to the bounding plane. Required tangents are below 1.833 and
1.948. The extended tangents exceed 1.900 and 2.068, leaving over 15
horizontal and 14 vertical texels on the projection subimage before filtering.
Only the fixed screenshot establishes registration. No frame is selected by age.

Use opaque 8-bit sRGB swapchains. Each active channel uses sRGB code 188
(about half linear intensity). Full-intensity yellow/magenta interpolation
can produce white seams. With the chosen palette, any linear mixture
preserves red plus blue on the left or green plus blue on the right at
the same linear intensity. At equal weights the two channels encode near
137, so they cannot both classify high. Every source byte, including alpha,
is checked exactly. The output palette tests and coverage limits are unchanged.

The native observer requires direct-execution `ENOEXEC`, a clean failure
with only the translated Vulkan bridge withheld, live process and library
identities, matching IPC metadata and three distinct shared images per eye at
the four [translated stereo checkpoints](GUEST_FEX_OPENXR_STEREO.md).

Gamescope takes a neutral baseline before the XR worker starts. After
at least eight successful submissions the worker checks the XCB initialization
log and the mapped, focused Monado window over the X11 core protocol.
The outer worker then requests a single stock `gamescopectl screenshot`.
The host checks both 320 by 240 halves of that 640 by 240 PNG against
the original challenge. Every grid cell and each of four background
regions must meet 95% interior coverage independently.

For each 320 by 240 eye, require 49,000–64,000 background pixels,
13,000–24,500 grid pixels, at least 72,000 recognized pixels in total
and fewer than 400 wrong colors. The whole PNG must be opaque. To allow
for black border sampling, scan straight inward from each edge. Exempt
only a contiguous run of exact RGB (0, 0, 0) starting at that edge and
no longer than 1% of the perpendicular dimension rounded up (four
columns or three rows). An over-wide run earns no exemption along that
axis. Count a pixel only once if both axes qualify. Exempt pixels never
increase recognized coverage. Detached and interior black count as wrong;
colored pixels at the edge follow the same palette checks as elsewhere.
The rule makes no assumption about which component produced a border.

The client continues until the
image is complete and the observer sees a subsequent submission, with
at least three submissions since the request. Both workers must exit
cleanly and PID 1 must power off.

The result concerns software compositor output inside the guest.
It makes no claim about headset scanout, hardware timing or tracking.

## Entry points

From `vm/`, run the synthetic Python controls with
`python3 -B -m unittest tests.test_guest_fex_visible tests.test_fex_layers`.
The optical model requires NumPy and Pillow. It rotates exterior rays,
samples the two layers visible to each eye in linear light, quantizes the
sRGB scratch image and filters again for the undistorted simulated display.
It does not execute the compositor, Xwayland or Gamescope. The Rust crates
support `cargo +nightly nextest run --locked --offline --features fex-visible`;
prepare the [inert lifecycle fixture](guest-xr-visible/README.md) for
the supervisor suite.

The synthetic controls reject swapped eyes, a stale challenge cell on
either side, mirrored or partial images and a contaminated baseline.
