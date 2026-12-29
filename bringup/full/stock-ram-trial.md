# Stock tracking in a temporary Frame RAM trial

`pack.py --stock-ram-trial` adds a system activation link, two system
service drop-ins, a volatile state owner, a user prerequisite, a SteamVR
drop-in and its unprivileged helper to the in-memory archive. It does not
change the supplied trees or add anything to ordinary packs.

Use the [streamed profile](README.md#streamed-media) with the verified
[CV-selected root](CV.md) and `--cv-kernel`. Keep the original Frame
session layer including its Basalt seed, the approved Frame driver,
providers, controller remapping, compressed home and normal hardware
layers. Add the separately verified inactive tracking overlay with
`--overlay`, the [root status overlay and trial.conf](../root-status/README.md#bootloader-return-for-a-full-root-trial)
and `--stock-ram-trial`. Include the [stream return init](stream-return.md)
for early transfer failure. The init feature and systemd return permission
are separate. Keep the matching stream, boot image and observer private.
No state image, display-test mode or manual mask-only selection applies.

The inactive overlay must already contain the public hosts and launchers,
the verified private runtime and the public Android shim at both expected
paths. The packer checks integration points; it does not authenticate those
inputs again. Never supply the private manifest as an overlay.

## Startup and failure

The system manager wants `pico4-slamd.service` from `multi-user.target`.
The existing CDSP unit starts independently of SLPI. A preparation oneshot
binds to CDSP, same-headset persist and IMU readiness with `After=` so a
skipped prerequisite cannot supply readiness. It checks the read-only
persist mount and waits for the CDSP and DMA nodes. Both launchers depend
on this service; the daemon also binds to the listener. Failure can leave
the trial without tracking. It does not require SDDM or the USB responder
to stop. No new dependencies point from login or early status to tracking.

`pico4-slamd.service` orders itself `Before=user@1000.service`. When both
start jobs are pending, the user manager can wait for tracker prerequisites
and process launch, including the existing IMU wait and up to 15 seconds
of state preparation. It can proceed on failure or a skipped start. The
daemon starts without waiting for a driver or pose. On coordinated shutdown
the order reverses: the user manager stops its session, including SteamVR,
before the tracker, listener and state stop. This ordering neither starts
the user manager nor propagates a tracker restart to Gamescope. A crash
or independent stop can still interrupt tracking during an active session.

The preparation service owns a fresh root-only `/run/frico-stock-trial`
through launcher restarts. Both service namespaces bind it at
`/var/lib/pico4-stock-slam`. Maps, boundary and station state disappear
with the trial. The runtime and persist are read-only in both namespaces.
The packaged launcher still mounts its own transient `/data` and `/tmp`,
binds the state subdirectories and calibration aliases, and shares the
real `/dev/shm` with the session. Keep the existing permissions and group
membership. Neither launcher receives extra grants. Startup bursts are
limited and each launcher's stop is bounded independently of SteamVR.

After Gamescope, the user manager runs `frico-stock-ready.service` as
a prerequisite of SteamVR. It allows 35 seconds (40-second service timeout)
outside SteamVR's own start timer. It opens the feed with ordinary driver
access, checks the tmpfs identity, ownership, mode, size and PCO4FED7 v1
header, and requires two advancing recent monotonic heartbeats on the same
inode. It reads only 48 header bytes per observation. No mapping, write,
creation or payload logging occurs. Waiting for the driver generation,
frames, IMU or poses here would prevent the driver from starting.

Failure blocks the start job without running SteamVR or starting its
restart loop. The prerequisite does not cache success. A later start
request can retry. `90-frico-stock-trial.conf` selects stock and all four
cameras after the normal `60-pico4-env.conf`, clears the Basalt-specific
variables and inherits pacing. A short `ExecCondition` rechecks the
actual service environment, feed access and heartbeat before packaged
pre-start commands. A failed condition skips that attempt. Keep the
packaged startup, cleanup, restart and stop policy intact.

## Qualification limits

The ordinary active-user audit requires Basalt. Preserve that check for
ordinary images. Inspect the effective trial unit separately, including
the base units, later overrides, home settings and Mesa environment file.
The packer can only see supplemental entries. Confirm `/usr/bin/python3`
and the helper are available inside both user units. A readiness sample
cannot prevent a later daemon exit or prove that the listener loaded a DSP
module. After attachment, check for advancing frames, IMU and fresh
confident poses in the new generation. Check RAM pressure, shutdown and
actual return independently. Keep the status channel available on failure.

For generated controls, use the [full packer import paths](README.md#prepare)
and run `python3 -B -m unittest discover -s bringup/full -p test_stock_trial.py`.
