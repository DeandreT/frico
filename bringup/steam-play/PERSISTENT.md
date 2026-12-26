# Install Wine and FEX on fresh Frame state

Use the private [desktop export](../../vm/guest-wine-desktop/README.md)
from `--layer-only`. Start from the matching Valve ARM64 Btrfs recovery
root with no other system Wine or FEX installation. Keep the original root
and all installation media private.

## Build

Follow [offline provisioning](../full/PROVISION.md) and add this option
to `pack.py` alongside `--kind btrfs --state-gib "$SIZE"`:

```sh
--wine-desktop "$WORK/wine-desktop.cpio.gz"
```

Use a fresh output directory, GNU cpio, e2fsprogs and util-linux `unshare`
with unprivileged user namespaces enabled. The packer checks the bounded
decompressed newc against the qualified digest before extraction. It runs
`mkfs.ext4 -d` in a user namespace so the builder's files belong to root
in the guest, including when the builder's UID is 1000. No mount or host
installation is needed.

The runtime occupies about 413 MiB of file contents in `state.ext4` under
`upper`, plus filesystem overhead. Run the provisioning check on the
finished pair. Reserve room for first-boot verity, Steam updates, prefixes
and games. The runtime adds no payload to the boot ramdisk. Omit both the
compressed-home overlay and the separate Steam Play overlay.

The upper layer adds the x86-64 libraries in `/rootfs`, Wine in `/usr`,
the host thunk in the FEX directory and a dedicated Fontconfig file.
Desktop package notices live in `/usr/share/frico-wine-licenses`.
FEX and FEXServer use Frame's ARM64 loader and system libraries. No
system graphics libraries, Vulkan ICDs or runtime selection settings are
installed by this option. As with any writable upper, trust the volume:
fs-verity measures the underlying Valve image only.

After login, use the [local tool instructions](README.md#opt-in).
`/usr/local/bin/frico-fex` and the manifests under
`/usr/local/share/steam/compatibilitytools.d/frico-wine-fex` are already
installed. Steam supplies the writable per-app directory; `frico-wine`
inside it holds Wine state separately from `pfx`. For later boot-only
changes use `--state-spec` with the original root and omit `--wine-desktop`.
Keep the populated volume. The packer does not upgrade existing state.
Creating and writing a replacement state image would discard user data.

## Optional Linux x86-64 OpenVR dependencies

For a private Linux OpenVR application launched with `frico-fex`, add the
following supplement when creating **fresh** desktop state. Leave it out
for an ordinary desktop. It can coexist with either or both DXVK layers.
`--state-spec` reuses an existing volume and cannot install the supplement.
Keep existing state intact.

Use the same signed x86-64 glibc archive and signature in `BASE` as the
[desktop export](../../vm/guest-wine-desktop/README.md). In a separate
`PACKAGES` directory stage these Arch x86-64 files and their detached
`.sig` files from the official `extra` and `core` repositories respectively:

- `libglvnd-1.7.1-1-x86_64.pkg.tar.zst`
- `util-linux-libs-2.42.4-1-x86_64.pkg.tar.zst`

The [manifest](../../vm/manifests/wine_openvr.json) pins archive and
signature digests, signers and selected files. Use the desktop builder's
offline environment and absolute paths. `WORK` must be private (0700)
and outside the checkout. The export refuses to replace an existing file.

```sh
PYTHONPATH=vm python3 -B -m frico_vm.guest_wine_openvr \
  --base "$BASE" --packages "$PACKAGES" --work "$WORK"
```

Add `--wine-openvr "$WORK/wine-openvr.cpio.gz"` alongside `--wine-desktop`
in `pack.py`. Pass the same `--wine-openvr` argument to the
[fresh media check](../full/PROVISION.md#create-and-inspect-the-pair)
with `--media` and `--root`. Look for `wine_openvr_verified: true` in
the JSON. This compares each library and notice in the ext4 upper to
the pinned export. It does not run an application.

The supplement adds `libGL.so.1`, `libEGL.so.1`, `libGLX.so.0`,
`libGLdispatch.so.0` and `libuuid.so.1` for Valve's Linux x86-64
`vrclient.so`. It also supplies `libdl.so.2`, `libpthread.so.0` and
`librt.so.1` from the matching glibc for `libopenvr_api.so`. All go
under `/rootfs/usr/lib`; notices go under `/usr/share/frico-wine-licenses`.
The application still needs its own loader or a matching loader from
the owner-supplied runtime and a working OpenVR registry and server.

Use `/usr/local/bin/frico-fex /absolute/path/to/linux-application` as
the ordinary session user. This leaves the native graphics stack, Steam
tool selection and Wine launchers alone. GL dispatch libraries satisfy
dynamic linking; rendering still needs a working graphics provider.
See [the application check](../../xr/driver/FEX_OPENVR.md) for the
server-only scope and the separate Steam-managed FEX and Proton paths.

## Optional x64 Direct3D

Pass either or both of these additional options on the same fresh build
as `--wine-desktop`. Each input is a separate private `--layer-only`
export:

* `--wine-d3d9 "$NINE/wine-d3d9.cpio.gz"` installs the
  [D3D9 launcher](../../vm/guest-wine-d3d9/README.md) and x64 `d3d9.dll`.
* `--wine-d3d11 "$ELEVEN/wine-d3d11.cpio.gz"` installs the
  [D3D11 launcher](../../vm/guest-wine-d3d11/README.md) and x64 `d3d11.dll`
  and `dxgi.dll`.

The packer checks each decompressed archive separately. Each supplement
adds a local tool in `/usr/local/share/steam/compatibilitytools.d`.
Select **Frico Wine (FEX, DXVK D3D9 x64)** or **Frico Wine (FEX, DXVK
D3D11 x64)** only for the intended title if offered. The original Frico
Wine choice and Steam's own selections remain available. No default or
global DLL override is set.

The corresponding prefix under `STEAM_COMPAT_DATA_PATH` is
`frico-wine-d3d9` or `frico-wine-d3d11`. Leave it absent for first use:
the launcher initializes it and installs the DLL links. On a subsequent
`waitforexitandrun`, it waits for that prefix's server before launching.
Keep separate space for each prefix. Switching tools does not migrate saves.
An incomplete prefix without the intended links fails closed. Preserve
its contents before moving it aside for a fresh launch.

For an explicit CLI launch inside the user's X session, with a private
absolute `STEAM_COMPAT_DATA_PATH` already created and exported:

```sh
TOOLS=/usr/local/share/steam/compatibilitytools.d
"$TOOLS/frico-d3d9/frico-dxvk-tool" d3d9 waitforexitandrun -- "$PROGRAM" "$@"
```

For D3D11 replace both occurrences of `d3d9` with `d3d11`. Use the
normal Vulkan driver and Xwayland display. The device must expose the
features and presentation support required by DXVK. These options install
no software ICD or replacement ARM64 loader. They do not provide 32-bit
DXVK, D3D12 or Proton.

## Isolated two-start check

Use a **disposable** private pair with the full Phoenix kernel. Follow the
[probe build](README.md#account-free-engineering-check) with
`STAGE="$WORK/check/opt/check"` (create it first). Copy only the genuine
launchers from the extracted ARM64 client into that directory:

```sh
install -m755 "$BOOTSTRAP/linuxarm64/steam-launch-wrapper" "$STAGE/"
install -m755 "$BOOTSTRAP/steamrtarm64/reaper" "$STAGE/"
```

For this test only, add `--overlay "$WORK/check" --overlay bringup/steam-play/fixture`
to the fresh pack command. The test service requires an empty Steam home.
Never install these fixtures on a user's system. Use the
[two-start NVMe procedure](../full/STORAGE.md#two-start-guest-check)
with these changes:

* Omit `storage-fixture`, use `-cpu cortex-a76`, and select
  `systemd.unit=frico-wine-check.service`. Allow up to 950 seconds per
  start under TCG. Keep networking disabled.
* On `seed`, require `FRICO_WINE_OK=seed`. The service checks the ARM64
  loader, switches to the stock `steamos` account, starts an isolated
  Xvfb display and exercises both probes through the original wrappers.
* On `readback`, require `FRICO_WINE_OK=readback` on the same disk.
  The user checks both result files and the Wine registry against their
  saved hashes, then runs the Windows probe in a new working directory
  using the existing prefix. Check poweroff after each phase.

This checks CLI launch and persistence. It does not establish client UI
selection, authenticated library access, graphics acceleration or physical
partition fit.

## Virtual graphics check

Use a disposable copy of fresh state with the selected supplements.
Use a **separate** `--state-spec` repack for all test overlays below;
keep the production boot image free of the test service, ICD and probes.
Use the two ARM64 wrappers above and the same fixture unit. The test
starts its own 320×240 Xvfb server; it needs no user session or network.

1. Under the private test overlay, stage ARM64 `libvulkan_lvp.so`,
   `libLLVM.so.21.1`, `libxml2.so.16`, `libicuuc.so.78` and
   `libicudata.so.78` in `opt/lvp` as regular files. Use the compatible
   Mesa 25.2.7 / LLVM 21.1.5 guest set. In its `lvp.json` copy of the
   ICD manifest, set `library_path` to `/opt/lvp/libvulkan_lvp.so`.
   The service scopes this directory and ICD to the virtual check.
2. Build `vm/guest-wine-d3d9/triangle.c` as `opt/check/triangle.exe`
   with the MinGW flags in `frico_vm.guest_wine_desktop.build`. Put a
   fresh six-byte `challenge` at the overlay root (first three bytes
   0–143, remaining bytes 128–255). Start with `frico.fixture=d3d9`.
   Require `FRICO_WINE_OK=d3d9` and poweroff. Retain the private serial
   log and original challenge together until checked.
3. To reuse the D3D9 prefix on another boot, use `frico.fixture=d3d9-reuse`.
   For the D3D11 check after D3D9, use `frico.fixture=d3d11` on that same
   disk and repack only the fixture boot with `opt/check/orbit.exe` built
   from the D3D11 source and shaders using the same build helper. Replace
   the challenge with three fresh bytes (80–143, 144–207, 192–255).
   Require the matching success marker. This checks the saved D3D9
   registry before and after the separate D3D11 run.
4. From the repository with the packer's Python paths, run
   `python3 bringup/full/check_dxvk.py "$LOG" "$CHALLENGE"` for each
   capture, adding `--d3d11` for the shader probe. The test reads the X
   root window while the application is presenting. The host checks the
   depth-tested colors or shader output against the original challenge.

The fixture sets the API-specific reproducible command stream only for
bounded software rendering. It records child status inside `reaper`,
checks live DLL, thunk, loader and ICD mappings and rejects device loss
or submission timeouts even if presentation started. An Xvfb capture
does not establish Gamescope scanout or physical GPU support.

When diagnosing presentation, check the `vulkaninfo` device name and
driver first. A loader warning about the PICO swapchain layer declaring
Vulkan 1.3 while the query requests 1.4 does not establish device loss.
Check the actual DXVK swapchain, application exit and image result. Keep
the board layer enabled. The software test uses the same Frame loader as
the application; its isolated ICD does not validate the headset's driver.
