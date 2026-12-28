# Phoenix volume route: offline prerequisites

Hold before graphical use. The command line checks two **local public
archives** in memory with `bsdtar`. It never launches their contents.

```sh
python3 -IB route.py "$DEBIAN_ARM64_KERNEL_DEB" "$FRAME_GAMESCOPE_PACKAGE"
python3 -B test_route.py
```

Use the [Debian arm64 6.12.117-1 package](https://snapshot.debian.org/file/f5dbc5e0c5f6b5fd51e9f35cee32e7e2a74a504a)
and [Frame gamescope 3.16.28-1](../../xr/session/data/gamescope_openvr_evidence.json).
The archive hashes select the kernel, matching modules and stock ARM64
compositor. The patched Overpressure build has a different digest.
Use the [virtual seat's software graphics stack](../full/virtual-seat.md)
only in a disposable guest. Omit its virtual keyboard, pointer, other
input devices and automatic client startup. Select only QEMU `cirrus-vga`
and Debian's `cirrus` KMS driver with udmabuf; leave
the modular traffic equalizer unloaded and require loopback alone.

## Why DRM

The [DRM backend](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/Backends/DRMBackend.cpp#L3576-L3592)
initializes Vulkan, a real wlroots session and KMS without SteamVR.
The [session path](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L2045-L2057)
adds libinput. Headless skips it. With no Vulkan primary ID,
[Gamescope permits GPU discovery](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/Backends/DRMBackend.cpp#L1260-L1296).
Keep a single QEMU Cirrus 5446 card. A real atomic modeset, successful
[DMA-BUF export](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/rendervulkan.cpp#L2409-L2428)
and import, and sustained presentation still need runtime evidence.
Do not allow deferred startup or fallback to another backend.

The [pinned software ICD](../../vm/manifests/gamescope_software_smoke.json)
uses [llvmpipe udmabuf](https://gitlab.freedesktop.org/mesa/mesa/-/blob/mesa-26.3.3/src/gallium/drivers/llvmpipe/lp_texture.c#L1446-1534).
Gamescope [imports the exported FD](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/Backends/DRMBackend.cpp#L1634-L1681).
This kernel's [virtio-gpu rejects foreign scatter-gather imports](https://github.com/gregkh/linux/blob/v6.12.117/drivers/gpu/drm/virtio/virtgpu_prime.c#L187-L212).
Use [Cirrus shmem PRIME](https://github.com/gregkh/linux/blob/v6.12.117/drivers/gpu/drm/tiny/cirrus.c#L653-L664)
with its [shadow blit into visible VRAM](https://github.com/gregkh/linux/blob/v6.12.117/drivers/gpu/drm/tiny/cirrus.c#L378-L420).
Check changing QMP pixels independently of flip notifications.

## Passive descriptor check

`snapshot` is an import-only helper for an isolated seat supervisor.
Use Python 3.11+ as the existing UID 1000, on active local seat0 VT1.
Require explicit fixture opt-in, a disposable ARM64 virt DT without the
power key, no NIC, no forwarding, an empty event inventory and an empty
home. Keep Steam, SteamVR and audio clients absent for this prerequisite.
Use `route.ARGS` exactly. Omit `--steam`: it selects
[SteamControlled](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/main.cpp#L790-L794),
which [filters out ordinary untagged windows](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L4159-L4163).
Both Xwayland servers still start through `--xwayland-count 2`.
Call `bind` once before compositor startup with the supervisor's live
producer `Popen` and its two `UI_GET_SYSNAME` results in Up, Down order.
Keep the producer's original writers open until retirement. Use the same
binding with the managed Gamescope PID and original start ticks for every
`snapshot`. Never discover the target by process name or event number.

The producer must independently verify [the split devices](https://github.com/DeandreT/frico/issues/1083#issuecomment-8159181084):
`pm8941_resin` bus 0, key 115 only; `gpio-keys` BUS_HOST, vendor/product
1:1, version 0x0100, key 114 only. Preserve group and logind authorization,
stock udev classification and reader census. No extra reader or proxy.
Sample before and after observation, requiring the same three device
identities and descriptor maps. Each pass checks filesystem, inode, device
number and fdinfo. Two samples cannot rule out an intervening close and
reopen of the same inode with identical flags. Any exception, inaccessible procfs, unexpected holder or change
means incomplete. Never add privileges. The helper opens no device and
can only establish descriptor presence at the samples. Verify login,
exclusive ownership, KMS activity and teardown separately.

## Evidence limits for a handler measurement

- The [Phoenix Steam settings](../../xr/session/README.md#steam-client-environment-opt-in)
  explicitly request `STEAM_ENABLE_VOLUME_HANDLER=1`. Verify that one
  value on the real client without dumping its environment. Require
  separate evidence of handler activity before sign-in.
- [Physical volume edges](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L304-L334)
  temporarily use [server zero's input window main surface](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L9743-L9749)
  when present. Otherwise ordinary processing continues. Local X focus,
  a welcome drawable and a running Xwayland cannot certify that surface.
  Never force focus or substitute libei. If independently available,
  XRes PID attribution and narrowly scoped [RECORD delivered events](https://gitlab.freedesktop.org/xorg/xserver/-/blob/xwayland-24.1.9/record/record.c#L643-705)
  can show X delivery to a specific connection. They cannot show internal
  handler dispatch or exclude direct evdev reads. Check actual holders.
- Use one silent virtual default sink at midrange, no streams or physical
  endpoints. [PipeWire Pulse logs requests before validation](https://github.com/PipeWire/pipewire/blob/1.6.8/src/modules/module-protocol-pulse/pulse-server.c#L2958-L3025).
  A client label alone cannot identify the writer. Require a trusted
  connection-to-process mapping, a successful request and independent
  sink Props observations. Account for native PipeWire clients too.
  Treat gaps, coalesced writes or unknown attribution as inconclusive.
- Separate each ordinary pair, the grabbed Up press, its unmatched raw
  release after ungrab, and both recovery pairs. Require one independently
  calibrated directional step per ordinary pair, no duplicate requests,
  no orphan action and a stable baseline after recovery. Preserve the
  2.3-second step cap and quiet windows. Score cleanup and shutdown
  separately. Neither a popup nor the final volume alone proves this.
