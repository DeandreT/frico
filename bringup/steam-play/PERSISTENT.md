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
