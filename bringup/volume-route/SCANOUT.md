# Idle Phoenix devices and two DRM frames

**Hold before boot.** The helpers have no guest launcher. Use only in a
separately reviewed, single offline ARM64 `virt` guest. No client login,
Steam, SteamVR, audio, real peripherals, persistent home, network or input
forwarding. No EIS, XTEST, focus requests, game IDs or key edges.

## Select the route

Use [the verified kernel and compositor](README.md) with the unmodified
[ARM64 Mesa 26.3.3 software ICD](../../vm/manifests/gamescope_software_smoke.json).
Use only `-nodefaults -no-user-config -nic none -display none -device
cirrus-vga,id=screen` for the display and network selection. Use private
serial and QMP channels, no monitor or multiplexed input. Verify the PCI
subsystem IDs, no competing display, and `/dev/dri/card0` before observation.
Use the matching `cirrus` module closure, evdev and uinput. Suppress only
the disposable DT power key and leave TEQL unloaded. Require a read-only
verified Frame lower tree, RAM overlay, fresh empty home and idle user
manager. Preserve stock udev and active local logind seat0 VT1.

The [Gamescope output images](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/rendervulkan.cpp#L3287-L3318)
use Vulkan DMA-BUF export and [DRM PRIME import](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/Backends/DRMBackend.cpp#L1634-L1680).
The direct Mesa display adapter used in [the earlier comparison](https://github.com/DeandreT/frico/issues/958#issuecomment-8151585329)
does not exercise that import. Avoid virtio-gpu here. VKMS is absent
from this Debian build. [Cirrus](https://github.com/gregkh/linux/blob/v6.12.117/drivers/gpu/drm/tiny/cirrus.c#L327-L424)
supports linear XRGB8888, GEM shmem and a CPU shadow copy. At its preferred
1024×768 it converts 4096-byte XRGB rows to 3072-byte RGB rows. Imported
[shmem maps](https://github.com/gregkh/linux/blob/v6.12.117/drivers/gpu/drm/drm_gem_shmem_helper.c#L319-L331)
delegate to [udmabuf vmap](https://github.com/gregkh/linux/blob/v6.12.117/drivers/dma-buf/udmabuf.c#L75-L100).
This establishes a compatible source path. Actual DMA-BUF allocation,
import, atomic commit and presentation each remain runtime questions.

## Build and generated controls

Use the guest's matching ARM64 libc, Linux UAPI, XCB and libdrm headers
and libraries. Run only the generated controls on the development host.

```sh
"$CC" --sysroot="$SYSROOT" -I"$SYSROOT/usr/include/libdrm" \
  -std=gnu11 -O2 -Wall -Wextra -Werror idle.c -ldrm -lxcb -o "$WORK/idle"
python3 -B -m unittest test_route test_scanout
```

## Supervisor contract

1. Use one ordinary UID 1000 supervisor in the active session. No added
   groups, capabilities, file grants or privileged reads. Check stock
   access to uinput, udmabuf, DRM and the required same-user procfs
   entries first. Stop at the first required denial. Verify zero event
   nodes in sysfs and devtmpfs and loopback
   alone. Pass `FRICO_IDLE_DRM=once` only to the fixture children.
2. Start `idle producer` with private pipes. Require `NODES inputN inputM`
   in Up, Down order and wait for stock udev settlement. Keep both writers
   alive. Call `route.bind(producer, up, down)` once, then
   `scanout.verify_keys(binding)`. Verify the original udev seat, key and
   input tags and group permissions. Record producer readiness separately
   from compositor readiness. No event reader is added.
3. Start the exact `route.ARGS` from that seat, without a shell, display
   inheritance, deferred backend or child command. Require active session
   and logind authorization, actual DRM backend initialization and selected
   software ICD. Keep the original PID and start ticks. Preserve the first
   failing stage and diagnostic independently of later cleanup. Separate
   Vulkan allocation/export, PRIME, framebuffer, atomic and presentation
   errors. A missing syncobj warning alone does not prove failure.
4. After readiness and at every bracket require identical
   `route.snapshot(pid, start, binding)`, `verify_keys(binding)` and
   `scanout.servers(pid, (x0, x1))` results. Verify the same two managed
   Xwayland processes and no competitors, both X connections and their
   filesystem and abstract listeners. [wlroots double-forks](https://gitlab.freedesktop.org/wlroots/wlroots/-/blob/d783533489e1f75d6886c2ab5c5960090ef268f8/xwayland/server.c#L384-407);
   match socket inodes shared with Gamescope, not its direct children.
   Gamescope's own descriptor checks are required. A system-wide holder
   census is optional and separate. UID 1000 may lack visibility into PID 1,
   logind and other root-owned descriptors. Record the census as incomplete
   in that case without changing permissions or using a privileged helper.
   This does not invalidate independent Gamescope, surface or scanout
   observations. Claim no reader exclusivity, focus, key delivery or volume
   behavior.
5. Start only `idle surface` on `:0`. Keep its PID, start ticks and
   `WINDOW` ID fixed. Require the sole viewable full-size client, attributed
   to that process, with unchanged geometry. Do not change focus. The host
   supplies `scanout.compare(window, scanout.challenge(), draw, observe,
   screendump)` with synchronized, deadline-bounded callbacks:
   - `draw(mask)` sends one hexadecimal line over the private child pipe.
     Read one stripped `DRAW` line, verify the child is live, and allow a
     bounded settle interval before sampling. No repaint command or retry.
   - `observe()` checks the bracket above and runs a separate `idle observe`
     as UID 1000, only while Gamescope owns KMS. Require exit zero and one
     stripped `KMS` line. The observer enables atomic property visibility
     on its own non-master file. It never submits a commit.
   - `screendump()` issues one QMP `screendump` for `screen`, head 0, PPM,
     to a fresh private path. Match the reply ID, read the completed file
     once and remove it. Match all RGB bytes of the challenge and its
     inverse. Require stable connector, encoder, active CRTC and routed
     primary plane, stable nonzero FB within each bracket and a different
     FB between frames. A synthetic vblank, drawable or compositor capture
     cannot pass. A mismatch is incomplete; sampling cannot exclude tearing
     between observations.
6. Bound every operation by a predeclared host deadline with time reserved
   for retirement. On success send `Q` plus newline to the surface, wait
   for exit, stop Gamescope normally, verify both X servers and listeners
   gone, then send `Q` to the producer and require `REMOVED`, exit zero and
   empty event inventories. On failure stop surviving children in the same
   order, closing pipes if necessary. Score service drain, device retirement,
   session exit, single guest-originated QMP shutdown and clean QEMU exit
   independently. A timeout, forced termination or missing observation
   cannot count as a clean result. Never launch a fallback guest.
