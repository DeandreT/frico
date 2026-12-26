# PICO panel power in the Frame session

Add `--overlay bringup/graphics/overlay` to the [full-root packer](../full/README.md)
alongside the verified firmware, PICO board and user session inputs. The rule
applies when udev adds `pico4-panel`, including coldplug. Frame's `steamos`
user already belongs to `video`. The rule gives that group write access to
`bl_power` only. It never switches the panel itself.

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

Run `bash bringup/graphics/test.sh` for the isolated rule fixture. On a
physical boot, check the session user's write access without changing power.
With the firmware loaded, `pico4-vulkan-test` exercises offscreen rendering
and pixel readback. Only a live session can establish that the compositor
acquires the display, both eyes show the expected image, and standby and
wake restore it. The Phoenix kernel has no virtio GPU driver in QEMU.

## Direct display prerequisites

The backlight rule does not probe the DSI connector. Check the
`bonded_panel` and `msm_render` [root status fields](../root-status/README.md)
before attributing a startup failure to OpenVR. On mainline MSM a connector
can remain unprobed until a DRM master queries it. Upstream supplies a
[panel probe unit](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-base/pico4-panel-probe.service)
for systems without a boot splash. Do not assume the Frame image runs it.
An unknown status, no modes or a fallback 1024×768 mode leaves this prerequisite
unresolved. A connected bonded DSI output should advertise 4320×2160.

The [graphics checks](../../graphics/README.md) distinguish a cached sysfs
mode from live 72/90 Hz enumeration and Turnip's direct-display extensions.
SteamVR needs access to the matching DRM primary and render nodes and an
available display. Its compositor owns the panel; Gamescope consumes OpenVR.
The PICO swapchain layer handles image usage and pacing. It cannot create a
display or provide a missing Vulkan extension. Keep the virtual
[KMS control](../../xr/driver/FRAME_KMS.md) separate from board readiness.
