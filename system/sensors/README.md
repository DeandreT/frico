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
and gyroscope via QRTR, then for `pico4-imu list ble_mcu` to find the
controller sensor. The latter has a separate 20-second budget and discards
all attributes. The [PICO driver](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L1899-L1917)
checks `ble_mcu` once at startup. Missing it also skips the headset key
reader even if the IMU and station work. A failed sensor chain leaves the
display manager and the rest of the system available. Inspect the boot journal for
`pico4-slpi`, `pico4-sensorspd` and `pico4-imu-ready` on the target.

The Frame session's `video` group can use the CAMSS video nodes, media graph
and DMA heaps. The PICO-only OpenVR driver owns the cameras directly. This
layer launches no second camera reader, Monado instance or vendor SLAM engine.
IMU discovery alone does not establish tracking or calibration quality.

## Stock Android IMU timing

`android/` is a separate, dependency-free Rust diagnostic. It requests only
the default accelerometer and gyroscope through the public NDK sensor manager
under the caller's ordinary identity. It reports each default handle's
availability and creates a sampling queue only when both are present.
It reports aggregate counts, timing and validity and writes no samples to disk.

From the repository root, use a private existing `OUT` directory and set
`ANDROID_NDK_ROOT` to the Linux Android NDK r29. The build checks the event
layout against API 29 headers and uses nightly Rust with `aarch64-linux-android`.

```bash
cargo +nightly nextest run --locked --offline --target-dir "$OUT/host" \
    --manifest-path system/sensors/android/Cargo.toml
bash system/sensors/android/build.sh "$OUT"
```

An authorized operator can verify the printed SHA-256 before and after
temporary transfer, run `frico-imu` once without arguments under a six-second
timeout, then remove the executable and its private directory. Leave the
headset stationary in its current state. Stop on denial, unavailable sensors
or silence. Exit 0 means pass, 1 unavailable, 2 usage and 3 invalid data.

The two-second window requests 200 Hz (Frico's synthetic VIT cadence).
The [Phoenix driver](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L553-L571)
defaults to 1 kHz. Its pairing rule takes the last acceleration received for
each strictly newer gyro sample. Gyros before the first acceleration do not
pair. Reuse and a newer accelerometer timestamp are possible. `max_skew_us`
measures the largest absolute timestamp difference across those pairs.
More than one second without delivery stops the check.

The diagnostic also requires finite three-component vectors, positive and
strictly increasing timestamps per stream, and at least one second of overlap
between the acceleration and paired gyro time ranges. Rates use event intervals
over elapsed sensor time; zero denotes insufficient or invalid data. The
measurement checks relative Android event timing only. It cannot qualify
Linux SLPI discovery, QTimer conversion, fusion, controllers or motion accuracy.

## Selecting before pairing

With a working station and neither hand connected, point with the headset,
tap **Volume Up** to select and **Volume Down** to toggle the dashboard.
The driver releases volume controls when a hand connects. For a known
missing hand see [optional first use](../../bringup/root-status/README.md#optional-pico-controller-first-use).

On Phoenix the PMIC `pm8941_resin` supplies `KEY_VOLUMEUP` (115).
The `gpio-keys` child labelled `volume_up` supplies **`KEY_VOLUMEDOWN`**
(114). Check the codes, not that label or a fixed event number. The
driver scans `event0` through `event31` once for up to two non-USB,
non-virtual devices with either key. Frame gives these nodes to `input`,
already a supplementary group of `steamos`. The Phoenix power service
watches `pm8941_pwrkey` separately. Leave normal key permissions intact.

If head pointing works but selection fails, check the sensor unit result,
station startup, the live session's input group, the names under
`/sys/class/input/event*/device/name` and driver messages about missing
keys or grab failures. A `power-switch` tag alone does not indicate a grab.
After correcting a startup failure, start a fresh SteamVR session so the
driver repeats discovery. Keep device logs private.

Run `bash system/sensors/test-sensors.sh` on Linux with Bubblewrap and
`udevadm` for the isolated remoteproc and unit dependency checks.
