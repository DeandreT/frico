# Phoenix tracking sensors

Pass `system/sensors/overlay` as a separate `--overlay` to the full Frame
root builder alongside the PICO board layer, private firmware and tracking
overlay. Keep the board layer's `60-persistent-v4l.rules` override and
`50-pico4-no-cameras.conf`: probing a tracking camera with `v4l_id` or a
WirePlumber monitor can interrupt tracking.

`multi-user.target` wants `pico4-imu-ready.service`. The chain pulls in
`frico-pico4-persist.service` and waits for the read-only factory registry.
The board's DSP helper translates Phoenix socinfo and prepares a private
FastRPC root under `/run/frico-slpi`. The starter reuses a running SLPI or
starts the offline sensor processor once. It leaves ADSP and CDSP alone.
`hexagonrpcd` serves the registry and reconnects on a subsystem restart.

The display manager waits for `pico4-imu wait` to discover both accelerometer
and gyroscope via QRTR, so SteamVR does not probe during registry loading.
Discovery is bounded. A failed sensor chain leaves the display manager and
the rest of the system available. Inspect the boot journal for
`pico4-slpi`, `pico4-sensorspd` and `pico4-imu-ready` on the target.

The Frame session's `video` group can use the CAMSS video nodes, media graph
and DMA heaps. The PICO-only OpenVR driver owns the cameras directly. This
layer launches no second camera reader, Monado instance or vendor SLAM engine.
IMU discovery alone does not establish tracking or calibration quality.

Run `bash system/sensors/test-sensors.sh` on Linux with Bubblewrap and
`udevadm` for the isolated remoteproc and unit dependency checks.
