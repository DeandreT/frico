# SteamVR with a virtual KMS display

This optional ARM64 guest separates display output, OpenVR tracking and
compositor startup. Use only authorized offline inputs. The guest runs no
Steam client or login manager. It uses a private temporary home and a RAM
overlay on a read-only Frame Btrfs image. QEMU has no network card, host
shares, host GPU or physical device passthrough. Keep the staging tree,
serial logs and runtime private. Never install this fixture on a board.

## Inputs

Use an empty private directory `$I` on build storage, with space for a
temporary initramfs alongside each new log. Use simple paths without commas.
Supply the following trusted inputs; the runner does not authenticate an
owner image or fetch dependencies.

- `rootfs-A`: clean, uncompressed Frame Btrfs image with `/opt/steamvr`,
  `select_steamvr.sh`, Xorg modesetting, xauth, xsetroot, xdpyinfo, xrandr,
  modetest and vulkaninfo. `busybox`: its static ARM64 `/usr/bin/busybox`.
- `kernel`: extract `data.tar.xz` from Debian's
  [6.12.117 ARM64 package](https://deb.debian.org/debian/pool/main/l/linux-signed-arm64/linux-image-6.12.117+deb13-arm64_6.12.117-1_arm64.deb)
  (SHA-256 `73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a`).
  The runner reads the raw ARM64 Image in `boot` and resolves the NVMe,
  Btrfs, overlay and virtio PCI/GPU modules with the host's `modprobe`.
  It never loads a host module. The Phoenix kernel lacks virtio GPU.
- `extra`: ARM64 Holo Lavapipe `libvulkan_lvp.so`, `libLLVM.so.21.1`,
  `libxml2.so.16`, `libicuuc.so.78` and `libicudata.so.78`; Ubuntu Noble
  software GL `libLLVM-17.so.1`, `libglapi.so.0`, `libGLX_mesa.so.0.0.0`,
  `swrast_dri.so` and `libedit.so.2`. Use regular files readable by UID
  1000. Keep the Frame loader, glibc and Turnip. Put the matching Lavapipe
  ICD manifest at `$I/lvp.json` with its library resolving under `/usr/lib`.
- `board`: assemble a **guest-only copy** of the
  [Frame providers and driver resources](OPENVR_LIFECYCLE.md#steam-frame-system-image).
  Include `usr/share/steamvr-monado`, `usr/share/pico4-basalt`,
  `usr/lib/libbasalt.so*`, the PICO swapchain layer and implicit manifest,
  `usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}`, and the private
  session's controller remapping and `60-pico4-env.conf`. Preserve symlinks
  and searchable directories. Replace the guest plugin with the pinned
  [Frame controller fixture](OPENVR_LIFECYCLE.md#optional-valve-arm64-host-check-private-guest-only).
  Copy that procedure's observer to `$I/probe`. Both host and guest check
  the fixture digest. Never point `board` at a live system.

From the repository root, with GNU cpio, kmod, QEMU and Zig available:

```bash
umask 077
depmod -b "$I/kernel" -m /usr/lib/modules 6.12.117+deb13-arm64
zig cc -target aarch64-linux-gnu.2.39 -O2 xr/driver/tests/frame_reap.c -o "$I/reap"
runner=xr/driver/tests/frame_kms_guest.py
python3 -IB "$runner" "$I" "$WORK/server.log" --server-only
python3 -IB "$runner" "$I" "$WORK/display.log"
```

## Interpret the two boots

Both use Xorg's modesetting driver on `virtio_gpu`, with shadow framebuffer
and acceleration disabled. `FRAME-KMS` and `FRAME-RANDR` indicate a connected
connector. The display run uses QMP to check every pixel of red and blue
1280×800 frames before starting SteamVR. It deletes each capture immediately.
This proves virtual scanout only. Check `FRAME-VULKAN` per ICD: a failed
Turnip device query on virtio supplies no information about Adreno support.
Surface and swapchain support alone cannot establish direct display.

The server control invokes the vendor selector with `bin/linuxarm64/vrserver`.
Connect the background client promptly: waiting for driver activation first
can leave the server waiting for a client. `--ongoing` checks two pose
windows separated by four seconds on one connection. Require both windows,
correct hand roles and grip centers, changing HMD transforms, normal server
shutdown and no compositor. The guest returns failure on an early quit.

The display run uses `bin/linuxarm64/vrstartup`. Inspect the compositor
connection separately from OpenVR client initialization. `FRAME-REAP` reports
Linux `waitid` results for adopted children: code 1 is an exit status, code
2 a terminating signal. A compositor exit followed by IPC 307 fails the
check. `FRAME-QUIT` indicates the client acknowledged the server's request
to leave. A successful launcher alone does not prove ongoing presentation.
Check compositor lifetime and actual frame delivery independently. A last
log message is insufficient to identify a crash cause.
