# Two OpenVR server contexts

Run `bash run.sh /absolute/path/to/monado/src /absolute/build/parent`
on Linux with a native C++17 compiler (`CXX`, default `c++`). Use the
[pinned public Monado tree](https://github.com/Nyabsi/monado-starvr/tree/3b450e37b624f5edea366492ee2d267d673a35aa/src).
Only the four files checked by the script are needed. The driver header
is Valve OpenVR 1.16.8 (BSD-3-Clause). The Monado logger, compiler header
and extracted factory body are BSL-1.0. All compilation is temporary.

Each case uses one native process, two ordinary `RTLD_NOW | RTLD_LOCAL`
opens and two closes. Before each `Init`, discovery requests the older
[server interface 003](https://github.com/ValveSoftware/openvr/blob/v1.0.5/headers/openvr_driver.h)
and expects interface-not-found, then requests 004. The SDK documents
[multiple factory queries](https://github.com/ValveSoftware/openvr/blob/master/docs/Driver_API_Documentation.md#hmddriverfactory).
This is a controlled discovery order; the runtime's actual order is unknown.
The [device contract](https://github.com/ValveSoftware/openvr/blob/master/docs/Driver_API_Documentation.md#itrackeddeviceserverdriver)
does not promise another `Activate` on the same wrapper. Each provider
initialization allocates fresh devices. No device call follows deactivation.

The host keeps both contexts, interface objects and log sinks alive.
Each context owns its registrations and counters. Each worker sends one
pose and blocks on a pipe until deactivation. The host deactivates in
reverse order, calls provider cleanup and logically retires the sink at
return. A late call reaches valid storage and counts against its original
owner. Discovery re-resolves the factory through the new handle; no
borrowed plugin pointer is invoked after close.

`retained` mirrors the server's omission of `ovrd_log_cleanup()` in
[Monado's cleanup](https://github.com/Nyabsi/monado-starvr/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp#L1569-L1586).
`clear` calls that helper in the generated provider. Neither case changes
loader policy. If the library disappears, the next open cannot test reuse
of its old static logger. The stand-in uses the pinned factory and logger,
with generated provider methods, devices and pipe transports. It does not
run Monado's device stack, station, SSC, SteamVR or a guest.

Read each case separately. A completed host returns a bit mask:
1 wrong-context or inactive-device callback, 2 strict disappearance
failure, 4 task-count mismatch, 8 pipe descriptor-count mismatch, 16
unbalanced successful closes. The script returns the union. Assertions,
timeouts and incomplete cases are failures. Strict disappearance requires
zero path/inode mappings, device/inode mappings and loader entries
immediately and 250 ms after **each** close. Require a positive loaded
path/inode and loader check, and stable file identity throughout. Report
the device/inode count separately because the maps device field can
differ from `stat` on Btrfs. A zero close result alone cannot satisfy it.
Report task counts during activation, after cleanup, after close and
after settling. A later single-task sample cannot erase an earlier mismatch.
