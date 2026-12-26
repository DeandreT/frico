#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run only against an isolated sysfs fixture; never expose host devices.
set -euo pipefail
cd "$(dirname "$0")"
overlay=$PWD/overlay
units=$overlay/usr/lib/systemd/system
ready=pico4-imu-ready.service
[[ $overlay/etc/systemd/system/multi-user.target.wants/$ready -ef $units/$ready ]]
grep -Fxq 'Before=display-manager.service' "$units/$ready"
grep -Fxq 'Requires=pico4-sensorspd.service' "$units/$ready"
grep -Fxq 'After=pico4-sensorspd.service' "$units/$ready"
grep -Fxq 'Requires=pico4-slpi.service' "$units/pico4-sensorspd.service"
grep -Fxq 'After=pico4-slpi.service' "$units/pico4-sensorspd.service"
grep -Fxq 'BindsTo=frico-pico4-persist.service' "$units/pico4-slpi.service"
grep -q '^After=frico-pico4-persist.service ' "$units/pico4-slpi.service"
udevadm verify --resolve-names=never "$overlay"/usr/lib/udev/rules.d/*.rules

bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --ro-bind "$overlay/usr/libexec/frico/pico4-slpi" /start \
    --tmpfs /sys --tmpfs /usr/lib/firmware --dev /dev --chdir / \
    /usr/bin/bash -eu <<'TEST'
platform=/sys/bus/platform/devices
rp=$platform/5c00000.remoteproc/remoteproc/remoteproc3
adsp=$platform/17300000.remoteproc/remoteproc/remoteproc0
mkdir -p "$rp" "$adsp"
echo offline > "$adsp/state"
echo adsp > "$adsp/name"
echo slpi > "$rp/name"
echo enabled > "$rp/recovery"
echo running > "$rp/state"
/start
[[ $(<"$rp/state") == running ]]

refuse() {
    if /start; then echo "unexpected success: $1" >&2; exit 1; fi
    [[ $(<"$rp/state") == "$2" ]]
}
echo crashed > "$rp/state"
refuse crashed crashed
echo offline > "$rp/state"
refuse missing-firmware offline
echo fixture > /usr/lib/firmware/slpi.mdt
echo disabled > "$rp/recovery"
refuse recovery offline
echo enabled > "$rp/recovery"
echo adsp > "$rp/name"
refuse wrong-dsp offline
echo slpi > "$rp/name"
mkdir "${rp%/*}/remoteproc4"
refuse ambiguous offline
rmdir "${rp%/*}/remoteproc4"

# Emulate the kernel acknowledging the one start write, with debugfs recovery.
mkdir -p /sys/kernel/debug/remoteproc/remoteproc3
mv "$rp/recovery" /sys/kernel/debug/remoteproc/remoteproc3/
/start &
pid=$!
for ((i=0; i<100; i++)); do
    [[ $(<"$rp/state") == start ]] && break
    sleep 0.02
done
[[ $(<"$rp/state") == start ]]
echo running > "$rp/state"
wait "$pid"
[[ $(<"$adsp/state") == offline ]]
TEST
