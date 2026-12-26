#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Exercise the installed Frame rule engine on synthetic devices only.
set -euo pipefail
frame=$(realpath "${1:?provide the restored ARM64 Steam Frame root}")
here=$(dirname "$(realpath "$0")")
rules=$(mktemp -d)
trap 'rm -rf -- "$rules"' EXIT
cp -a "$frame/usr/lib/udev/rules.d/." "$rules/"
cp "$here"/overlay/usr/lib/udev/rules.d/*.rules "$rules/"
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr /usr --symlink usr/lib /lib64 --symlink usr/lib /lib \
    --ro-bind "$frame/usr" /frame/usr --ro-bind "$frame/etc" /etc \
    --ro-bind "$rules" /usr/lib/udev/rules.d --dev /dev --proc /proc \
    --tmpfs /sys --tmpfs /run --tmpfs /tmp --uid 0 --gid 0 \
    /usr/bin/bash -seu <<'TEST'
# systemd's test mode permits a tmpfs device tree. No host sysfs is mounted.
export SYSTEMD_DEVICE_VERIFY_SYSFS=0
arm=(qemu-aarch64 /frame/usr/lib/ld-linux-aarch64.so.1 --library-path /frame/usr/lib:/frame/usr/lib/systemd)
udev=("${arm[@]}" /frame/usr/bin/udevadm)
"${udev[@]}" verify /usr/lib/udev/rules.d/71-frico-pico4-controllers.rules
[[ $("${arm[@]}" /frame/usr/bin/id -g steamos) == 1000 ]]
node() {
    mkdir -p "$1" "/sys/bus/$2"
    ln -s "/sys/bus/$2" "$1/subsystem"
    touch "$1/uevent"
    if [[ $3 == driver ]]; then
        mkdir -p "/sys/bus/$2/drivers/$4"
        ln -s "/sys/bus/$2/drivers/$4" "$1/driver"
        echo "DRIVER=$4" > "$1/uevent"
    else
        echo "$4:1" > "$1/dev"
        printf 'MAJOR=%s\nMINOR=1\nDEVNAME=%s\n' "$4" "${1##*/}" > "$1/uevent"
    fi
}
resolve() {
    "${udev[@]}" test --action="$1" "$2" >/tmp/result 2>/tmp/diagnostic ||
        { tail /tmp/diagnostic; exit 1; }
}
base=/sys/devices/platform
for bus in 984000.serial 980000.serial 894000.spi 890000.spi; do
    if [[ $bus == *.serial ]]; then
        parent=$base/soc@0/9c0000.geniqup/$bus
        node "$parent" platform driver qcom_geni_serial
        prefix=$parent/$bus:0/$bus:0.0/tty
        names=(ttyHS1 ttyHS2)
        subsystem=tty major=240
    else
        parent=$base/soc@0/8c0000.geniqup/$bus
        node "$parent" platform driver geni_spi
        prefix=$parent/spi_master/spi0/spi0.0/spidev
        names=(spidev0.0 spidev0.2)
        subsystem=spidev major=153
    fi
    for name in "${names[@]}"; do
        node "$prefix/$name" "$subsystem" dev "$major"
        resolve add "$prefix/$name"
        case "$bus/$name" in
            984000.serial/ttyHS1|894000.spi/spidev0.0)
                grep -Fq 'steamos (gid=1000)' /tmp/result
                grep -A1 'Device node permission:' /tmp/result | grep -q '0660' ;;
            *) if grep -Fq 'steamos (gid=1000)' /tmp/result; then exit 1; fi ;;
        esac
    done
done
power=$base/station-power
node "$power" platform driver reg-userspace-consumer
resolve add "$power"
if grep -q 'station-power/state' /tmp/result; then exit 1; fi
echo enabled > "$power/state"
for action in add bind; do
    resolve "$action" "$power"
    grep -Fq "/usr/bin/chgrp steamos $power/state" /tmp/result
    grep -Fq "/usr/bin/chmod g+w $power/state" /tmp/result
done
node "$base/other" platform driver reg-userspace-consumer
touch "$base/other/state"
resolve bind "$base/other"
if grep -q 'other/state' /tmp/result; then exit 1; fi
TEST
bash "$here/test-access.sh" "$frame"
