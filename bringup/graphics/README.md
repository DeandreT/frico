# PICO panel detection and power in the Frame session

Add `--overlay bringup/graphics/overlay` to the [full-root packer](../full/README.md)
alongside the verified firmware, PICO board and user session inputs. The rule
applies when udev adds `pico4-panel`, including coldplug. Frame's `steamos`
user already belongs to `video`. The rule gives that group write access to
`bl_power` only. It never switches the panel itself.

## Detect the bonded display

The same overlay supplies `frico-pico4-panel.service`. SDDM wants it and
waits for its start job before autologin. On Phoenix the helper looks for
the DSI connector on the `msm_dpu` card regardless of card number. The
SM8250 DPU exposes only the master of the dual DSI pair. For an idle
unknown or connected output missing the native mode, the helper writes
`detect` to `status` and checks for `connected` and `4320x2160` together.
It leaves enabled encoders and disconnected outputs alone.

The [upstream probe](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-base/pico4-panel-probe.service)
addresses an unknown connector or 1024×768 fallback before a DRM master
probes it. Phoenix 7.2-15 selects
[vrconsole](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/clients/drm_vrconsole.c#L728-L766),
but registration requires an enabled simple framebuffer. The packaged
PICO DTB lacks one. A loader may supply one; a populated native mode
needs no further probe.

The helper shares one five-second interval across registration, mode
discovery and backlight access. DRM and backlight add events can arrive
in either order. Once the native mode is present, the helper runs `test -w`
as `steamos` with its supplementary groups. It waits for access without
opening `bl_power` for writing or requesting detection on a native output.
Failure appears in `journalctl -b -u frico-pico4-panel.service` and lets
SDDM proceed (eight-second start timeout). A DRM add event also starts
the same oneshot on coldplug or late registration. Late recovery does
not restart an existing session. The sysfs mode list cannot confirm
refresh rate, display acquisition or scanout.

## Backlight and session

Frame's backlight rule targets `ae94000.dsi.0/brightness`. The
[PICO driver](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L1075-L1086)
silently skips a failed open of `/sys/class/backlight/pico4-panel/bl_power`.
It writes `0` on startup and wake, and `4` on standby. Without access a
previous session can leave both panels blank.

Keep Gamescope on Valve's deferred OpenVR backend. SteamVR's compositor
acquires the bonded display through Turnip's display WSI. The board supplies
the implicit PICO swapchain layer and selects Zink for Gamescope's Xwayland.
The Frame image supplies the Freedreno ICD and DRM node access. This overlay
does not start another compositor or change DRM permissions.

Run `bash bringup/graphics/test.sh` for isolated udev and connector fixtures.
Pass a restored Frame root directory as the sole argument to run the probe
with its ARM64 Bash under `qemu-aarch64`. On a
physical boot, check the session user's write access without changing power.
With the firmware loaded, `pico4-vulkan-test` exercises offscreen rendering
and pixel readback. Only a live session can establish that the compositor
acquires the display, both eyes show the expected image, and standby and
wake restore it. The Phoenix kernel has no virtio GPU driver in QEMU.

## Direct display prerequisites

The backlight rule does not probe the DSI connector. Check the
`bonded_panel` and `msm_render` [root status fields](../root-status/README.md)
before attributing a startup failure to OpenVR.
An unknown status, no modes or a fallback 1024×768 mode leaves this prerequisite
unresolved. A connected bonded DSI output should advertise 4320×2160.

The [graphics checks](../../graphics/README.md) distinguish a cached sysfs
mode from live 72/90 Hz enumeration and Turnip's direct-display extensions.
SteamVR needs access to the matching DRM primary and render nodes and an
available display. Its compositor owns the panel; Gamescope consumes OpenVR.
The PICO swapchain layer handles image usage and pacing. It cannot create a
display or provide a missing Vulkan extension. Keep the virtual
[KMS control](../../xr/driver/FRAME_KMS.md) separate from board readiness.
