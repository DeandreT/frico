# Displayless test boot control

Use `boot-fixture/` only in the private lower layer of the
[displayless installed guest](DISPLAYLESS.md). Never install these units
on a host or production image. Keep the loader client, observer, pins and
original runtime entry unchanged.

## Activation

Select `systemd.unit=displayless-control.service` instead of the workload
target. Keep the existing login, getty, user manager and graphical masks.
Do not pull in the root-status USB service, a user session or the desktop.
Keep the external placement and system observer scripts at
`/usr/libexec/place1068` and `/usr/libexec/observe1068.py`. Omit the old
shell wrapper, its reboot trap and its serial reader. The supplied
`displayless.service` runs the same bounded placement, creates the marker
only after success, then runs the system observer.

PID 1 starts the control unit without waiting for home, D-Bus, logind or
the runtime directory. The controller opens the console first and requests
the workload in a separate transaction. As root, `systemctl` can use
PID 1's private socket. The controller observes the start job's completion
even when a required unit fails and no workload process starts. The host
reserve command `REBOOT1068` ends the wait. PID 1 owns reboot on success,
failure and job timeout. A reserve or timeout is never a successful test.
Keep a separate host wall deadline for failures before PID 1 or its
controller can run.

The stock runtime directory unit has ordering edges only. Its
[helper](https://github.com/systemd/systemd/blob/v257.7/src/login/user-runtime-dir.c#L28-L61)
fails on system bus connection errors, but can fall back on property
errors. The instance drop-in explicitly starts the system socket, vendor
`dbus.service` provider and `systemd-logind.service`. Check active state
and both actual `login1` limits without auto-activation before allowing
the original helper to run. Require a successful active/exited oneshot
and a private UID/GID 1000 directory before placement. Never create the
directory manually or use a session login to obtain it.

## Verification

Run `python3 -B -m unittest test_boot_checks` here for isolated transaction,
readiness, serial and storage controls. The generated root uses simplified
vendor units. Before boot, run `python3 -B boot_checks.py "$root"` on the
offline merged system tree reconstructed from the actual packed inputs.
Include the vendor alias, drop-ins, wants, masks and scripts. Check that
the real `dbus.socket` listens at `/run/dbus/system_bus_socket`, that the
provider and helper executables exist, and that both controller and
workload units match the fixture. The verifier runs no generators or
guest executables. Check live readiness separately.

At host spawn start the serial reader, monotonic deadline and independent
QMP observer. Record argv and affinity again at first verity activity.
Pass each serial line and elapsed host seconds to `boot_checks.storage_events`
before filtering for workload markers. Retain counts and first/last
timestamp pairs for each event, including errors before measurement.
Missing guest timestamps stay unknown. During the same interval record
host block latency and CPU/I/O pressure separately from guest time.
With `-icount shift=1,sleep=off`, [idle virtual time can jump to the next
timer](https://github.com/qemu/qemu/blob/v11.1.4/accel/tcg/icount-common.c#L345-L368).
Guest timeout messages alone cannot measure host I/O latency.

Score the job, passive drain, unmounts, loop release, QMP guest reset,
host exit and detached state separately. Treat controller resets, I/O
errors and journal aborts as failures regardless of the last console
line. Compare the original internal journal and superblock with a
byte-verified detached copy using read-only checks. Never replay a journal.
