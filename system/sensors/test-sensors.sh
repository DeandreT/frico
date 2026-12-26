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
grep -Fxq 'ExecStartPost=/usr/bin/timeout -k 1 20 /usr/libexec/frico/pico4-wait-ble' "$units/$ready"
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

# No host sensor client. Verify late discovery, bounded absence and silent output.
box=$(mktemp -d)
trap 'rm -rf -- "$box"' EXIT
cat > "$box/pico4-imu" <<'STUB'
#!/usr/bin/bash
[[ $* == 'list ble_mcu' ]] || exit 2
echo private
echo private >&2
echo attempt >>/tmp/count
[[ -f /tmp/ready && $(wc -l </tmp/count) -ge 2 ]]
STUB
chmod +x "$box/pico4-imu"
for tool in bash wc rm touch timeout sleep; do
    cp "/usr/bin/$tool" "$box/"
done
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --ro-bind "$box" /usr/bin --dev /dev --tmpfs /tmp \
    --ro-bind "$overlay/usr/libexec/frico/pico4-wait-ble" /wait-ble \
    /usr/bin/bash -eu <<'TEST'
status=0
timeout -k 1 2 /wait-ble >/tmp/out 2>&1 || status=$?
[[ $status == 124 && -s /tmp/count && ! -s /tmp/out ]]
rm /tmp/count
touch /tmp/ready
timeout -k 1 5 /wait-ble >/tmp/out 2>&1
[[ $(wc -l </tmp/count) == 2 && ! -s /tmp/out ]]
TEST
