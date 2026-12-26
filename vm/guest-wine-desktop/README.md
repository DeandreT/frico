# Wine on ARM64 Gamescope

`frico-wine` runs a Windows executable through x86-64 Wine and FEX on the
local Xwayland display assigned by Gamescope. It keeps the caller's X11
authority, working directory and arguments. Run it as the session user
with a writable home. Set an absolute `WINEPREFIX` for each application
or use the default `$HOME/.frico-wine`. `frico-wine --wait` waits for
that prefix's server to exit.

The ARM64 compositor and the translated Wine client need different
libraries with the same SONAMEs. The layer places Wine's Unix X11 driver
beside `win32u.so` and the x86-64 libraries under `/rootfs/usr/lib`.
The native loader, Mesa and Gamescope continue to use `/usr/lib`.
Fontconfig uses the packaged DejaVu Sans font and a per-user cache.

## Build a private layer

Use a matching [Gamescope base](../GUEST_GAMESCOPE.md), including its
ARM64 libraries, BusyBox `/bin/sh`, writable `/tmp`, procfs and Xwayland.
Provide enough writable space for Wine to initialize its prefix. Use the
[Wine Vulkan recipe](../guest-fex-wine-vulkan/README.md) for `BASE`,
`EXTRA` and the independently built corrected `libvulkan-host.so` in
`HOST`. No PE or init artifact from that check is needed.

For `DESKTOP`, stage the exact files in
[the package manifest](../manifests/wine_desktop.json) and each matching
`.sig` from the Arch x86-64 `core` or `extra` repository. Use the
`https://geo.mirror.pkgbuild.com/{repo}/os/x86_64/{filename}` layout or
the corresponding Arch archive if the repository has advanced. Preserve
the literal filename locally, including any epoch. The builder checks
size, SHA-256, detached signature and signer before unpacking selected
members. It uses the public Arch keyring and never runs package scripts.
Use a private mode-0700 work directory outside the checkout and inputs,
and the matching `FRICO_RS_BIN` from the VM build.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_desktop --layer-only \
  --base "$BASE" --extra "$EXTRA" --desktop "$DESKTOP" \
  --host "$HOST" --work "$WORK"
```

This writes `wine-desktop.cpio.gz` exclusively in `WORK`. It contains
the runtime and launcher, without the test executable, challenge, PID 1
or compositor. Use as a supplemental initramfs with a compatible private
base that has no conflicting Wine or FEX installation. Do not unpack over
a live host. Inside the guest, start `frico-wine /path/to/app.exe` from
the Gamescope session. This is a standalone Wine path; it does not select
or replace a Steam compatibility tool.

Keep the layer private. Retain the matching upstream packages, sources
and notices. The selected desktop packages include their license files;
DejaVu Sans is unmodified and retains the Bitstream Vera and Arev terms.
Wine, FEX, the corrected thunk, glibc and the GCC runtime retain their
upstream licenses and source obligations. This repository ships no
third-party binaries or fonts.

## Exercise the display path

Replace `--layer-only` with `--gamescope "$GAMESCOPE"` pointing to the
stock Gamescope inputs, kernel and BusyBox. Use the existing offline
nightly Rust ARM64 musl and Gamescope prerequisites, GNU tar, and the
MinGW-w64 x86-64 GCC cross compiler. This mode builds a fixed Win32
program and the opt-in guest supervisor. It accepts no application path.

The Windows client creates a 320×240 borderless window and checks the
selected TrueType face before drawing a label and five rows of tiles.
The supervisor checks the live process, display and library mappings
around a Gamescope screenshot. The host verifies transfer integrity,
the bright text region and all 40 tile interiors against a fresh challenge.
The image check does not perform OCR. A missing FreeType diagnostic,
failed client, lost display, server drain failure or unclean shutdown
fails the run. The guest uses software rendering under TCG, without
network or GPU passthrough. This covers GDI presentation, not Direct3D,
Vulkan swapchains, Steam/Proton or game compatibility.
