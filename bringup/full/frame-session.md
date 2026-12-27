# Frame startup on Phoenix

The Btrfs packer keeps Valve's login and user targets. It masks the Frame
controller programmer (`steamvr-program-ble.service`) **before the first
boot**. Even its pre-start step can change SPI bindings. Phoenix uses the
PICO controller station and must never program it with Frame firmware.
The Frame FPGA loader and its resume trigger also target unrelated hardware.
The Frame boot artwork generator needs Frame calibration and an EFI partition;
Phoenix uses an Android boot image. None of those jobs supplies the user
compositor.

The stock virtual camera forwarder uses a fixed output number and restarts
even after errors. Its user unit starts only when `v4l2loopback` is loaded
and video99 exists as a virtual device with a device node. The module load
job stays enabled. Its start condition checks for a registered provider,
one known to the running kernel's module index, or a loopback module file
under that release. An old Frame kernel's module alone does not qualify.
If a provider exists, Valve's original `modprobe` runs and reports failures,
including a missing index for a file on disk. PICO tracking and OpenVR
room view use separate camera paths.

The stock GPU capture daemon handles SIGINT by stopping capture and
shutting down its server. Phoenix uses this handler instead of the
`--exit` client: the exit RPC raises `SystemExit` inside Python's XML-RPC
dispatcher, which replies with a fault. During startup a stop can interrupt
the performance probe before the daemon has initialized its capture state.
The probe can treat this as a capability failure and continue starting.
Before systemd sends SIGINT, the stop job waits up to 15 seconds for a
successful tracing status query. Both idle and recording are ready. A
timeout fails the stop job. `KillMode=mixed` lets the daemon stop its own
recording children before systemd enforces the stop timeout.
The daemon's startup and recording policy stay unchanged.

## Where to look when the desktop does not start

1. Check `loginctl show-seat seat0 -p CanGraphical` and the boot journal
   for `systemd-logind` and `sddm`. The system can reach `graphical.target`
   with SDDM running while SDDM waits for a graphical seat. The Phoenix
   kernel under QEMU has neither MSM hardware nor a virtio GPU driver.
2. On a graphical seat, Frame's `/etc/sddm.conf.d/steamos.conf` selects
   `steamos` and `gamescope-wayland.desktop` over the vendor defaults.
   Check SDDM's PAM session, `user@1000.service` and `/run/user/1000/bus`
   before running any diagnostic that starts a login session itself.
3. The desktop entry starts `start-gamescope-session gamescope-session.target`.
   The PICO session overlay seeds OpenVR paths and settings before Gamescope.
   Gamescope uses deferred OpenVR, but still needs a Vulkan device. Its
   `gamescope-onready` helper publishes the display environment and notifies
   the user manager. Inspect the user journal for `gamescope-session.service`
   first, then `steamvr.service`, then `steam.service`.

   Gamescope waits for a PipeWire stream node before invoking its readiness
   helper. SteamVR waits for that notification. The full Btrfs pack shadows
   Frame's `pipewire.service.d/pipewire-steamvr.conf` under `/etc/systemd/user`
   so the core server can answer the socket during startup. WirePlumber
   still waits for SteamVR, and Pulse still follows the session manager.
   Repack the initramfs for this change; the Valve root stream is unchanged.

Use monotonic journal timestamps to distinguish a pending start from a
failed service. The system's kernel-thread tuning and virtual camera module
jobs are wanted by `multi-user.target`; neither is a required dependency
of SDDM. Keep their failures visible. A failed sensor startup can prevent
headset detection later even though SDDM starts.

For an offline test with real virtual DRM scanout, see the
[optional ARM64 seat fixture](virtual-seat.md).
