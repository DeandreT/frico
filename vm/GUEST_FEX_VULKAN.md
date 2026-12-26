# Offscreen Linux x86-64 Vulkan through FEX

This separate opt-in VM exercises the Linux Vulkan ABI. From a trusted `vm/`
directory, run:

```sh
python3 -B -m frico_vm.guest_fex_vulkan --inputs-dir "$INPUTS" --work-dir "$WORK"
```

Use the same host and private path requirements as [the CPU test](GUEST_FEX.md),
plus `glslc`, the installed x86-64 GNU Rust standard library and at least
2 GiB of free scratch space. No package installation, online fetch, Cargo
hook, host binfmt change or host execution of either guest binary occurs.
The runner compiles fixed Rust and GLSL sources. The only x86-64 program
under test is [the probe](guest-fex-vulkan/probe.rs).

## Inputs

Supply single-link regular files using the exact names below. All bytes
are checked before use; retain the original license terms and notices.

* From [GUEST_FEX.md](GUEST_FEX.md): the Phoenix kernel, FEX certificate,
  signed index and package, and signed **x86-64** glibc with its `.sig`.
  Omit the two ARM64 Holo library archives. This guest uses a consistent
  Arch Linux ARM runtime matching Mesa.
* From [Arch Linux core](https://geo.mirror.pkgbuild.com/core/os/x86_64/):
  `libgcc-16.2.1+r23+gd564253eb6c8-1-x86_64.pkg.tar.zst` and
  `libstdc++-16.2.1+r23+gd564253eb6c8-1-x86_64.pkg.tar.zst`, each with its
  `.sig` (GCC runtime exception 3.1, GPL-3.0-or-later; package documentation
  GFDL-1.3-or-later). Both require the same Arch signer as x86 glibc.
* [ash-0.38.0+1.3.281.crate](https://static.crates.io/crates/ash/ash-0.38.0+1.3.281.crate),
  pinned to [Frico's graphics lockfile](../graphics/native/Cargo.lock).
  The fixture uses the MIT option and includes the MIT notice. It builds
  the binding's Rust sources directly with `rustc`, without `build.rs`.
* From [the signed-package pins](manifests/gamescope_software_smoke.json),
  use each exact `filename` for these 25 `alarm` packages:
  `expat`, `glibc`, `icu`, `libdisplay-info`, `libdrm`, `libedit`, `libffi`,
  `libgcc`, `libstdc++`, `libx11`, `libxau`, `libxcb`, `libxdmcp`, `libxml2`,
  `libxshmfence`, `llvm-libs`, `ncurses`, `spirv-tools`, `systemd-libs`,
  `vulkan-icd-loader`, `vulkan-swrast`, `wayland`, `xcb-util-keysyms`, `zlib`,
  `zstd`. Use the manifest's source URLs and per-package licenses. The
  [ARM publisher](https://archlinuxarm.org/about/package-signing) signs
  archives. This offline runner checks the recorded sizes and SHA-256
  commitments for previously verified versions; it does not refresh those
  signatures. Rolling mirrors can retire pins. Do not substitute versions.

## Evidence

The networkless, diskless 2304 MiB TCG Cortex-A76 VM checks Phoenix
`7.2.0-pico4`, ARM64, 4096-byte pages and direct-exec `ENOEXEC`. It runs
FEX as UID/GID 1000. The x86 loader resolves `libvulkan.so.1` directly to
the verified guest thunk. Its partner occupies FEX's native `HostThunks`
directory. The only Vulkan loader and ICD are AArch64; no x86 renderer,
display server, GPU passthrough or physical headset is present.

The probe requires exactly one CPU device named `llvmpipe…`. It clears a
16×8 unsigned RGBA image, draws a triangle over the left half using a
second challenge color, copies to coherent memory and waits for a fence.
While the device is live, ARM64 PID 1 checks the process mappings for the
workload, FEX, both thunks, loader and Lavapipe. The host independently
compares all 512 bytes. Separate runs with the same challenge must fail
when the native ICD and then the native thunk are withheld.

Success also requires kernel poweroff and zero QEMU status. The runner
caps the console at 256 KiB and QEMU at 150 seconds. This check says
nothing about Turnip, physical GPU performance, presentation, XR, Steam,
Proton or game compatibility.
