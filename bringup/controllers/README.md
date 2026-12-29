# Phoenix SteamVR controller access

Pass this directory's `overlay` to the full-root packer with `--overlay`.
It targets the Steam Frame `steamos` account and its private primary group.
Keep the packaged user and group databases available during udev coldplug.
No session helper, extra serial group membership or device-opening service
is required.

Before physical boot, exclude the stock `steamvr-program-ble.service` in
the Phoenix startup layer. Its Frame firmware programmer runs as root;
these device permissions do not restrict it.

The [Phoenix board](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts#L983-L1026)
aliases SPI19 to bus 0. The [station driver](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_station.c#L541-L608)
opens `/dev/spidev0.0` exclusively and needs write access to
`/sys/devices/platform/station-power/state` to initialize the radio and
synchronize the tracking cameras. The regulator driver creates `state`
during probe, so the rule handles bind as well as coldplug. The rule only
changes permissions. It never writes a power value.

The [IPD reader](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_ipd.c#L44-L86)
shares `/dev/ttyHS1` with the root fan service. Both acquire an exclusive
`flock` before changing terminal settings and release it at transaction
close. Keep both on the same device. Access to the raw UART is trusted:
the lock is advisory and does not constrain other programs run as `steamos`.

The driver needs the SLPI `ble_mcu` service for controller input. It reads
per-controller calibration from the station and optical data under
`/usr/share/qcom/pico4/calibration/{pvr,controllers}`. Pairing uses the
driver's private `$XDG_RUNTIME_DIR/pico4-station` socket and the user's
`~/.local/share/pico4/paired-controllers` record. Preserve that home across
boots. This overlay supplies neither calibration nor pairing state.

For the optional local [PICO Controls dashboard tab](controls/README.md),
stage the additional user layer. The rules here supply its device access.

Run `bash bringup/controllers/test.sh "$FRAME_ROOT"` on Linux with
`qemu-aarch64`, bubblewrap and subordinate UID/GID mappings. The test uses
Frame's ARM64 rule engine on a synthetic sysfs tree, then exercises group
access and lock contention on disposable files in a private mount namespace.
