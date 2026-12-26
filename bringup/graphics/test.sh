#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Check the rule and apply its commands to a fake panel, without host sysfs.
set -euo pipefail
cd "$(dirname "$0")"
rules=$PWD/overlay/usr/lib/udev/rules.d
runner=(/usr/bin/bash)
extra=()
if [[ $# == 1 ]]; then
    # Optional restored Frame root, mounted read-only in this namespace.
    extra=(--ro-bind "$1" /frame)
    runner=(/usr/bin/qemu-aarch64 -L /frame /frame/usr/bin/bash)
    bwrap --unshare-all --die-with-parent --ro-bind /usr /usr \
        --symlink usr/lib /lib64 --symlink usr/lib /lib "${extra[@]}" \
        --ro-bind "$PWD/overlay/usr/lib/systemd/system" /frame/run \
        --ro-bind "$PWD/overlay/usr/libexec" /frame/usr/libexec \
        --tmpfs /frame/tmp --tmpfs /tmp --tmpfs /run --dir /etc --dev /dev \
        --proc /proc --setenv SYSTEMD_UNIT_PATH /run: \
        --dir /empty --setenv SYSTEMD_ENVIRONMENT_GENERATOR_PATH /empty \
        systemd-analyze --root=/frame --generators=no --man=no --recursive-errors=no \
        verify sddm.service frico-pico4-panel.service
fi
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr /usr --symlink usr/lib /lib64 --symlink usr/lib /lib \
    --ro-bind "$rules" /usr/lib/udev/rules.d --dev /dev --proc /proc \
    --tmpfs /sys --dir /etc --dir /run --dir /tmp --uid 0 --gid 0 \
    --ro-bind "$PWD/overlay" /overlay "${extra[@]}" \
    /usr/bin/bash -seu -- "${runner[@]}" <<'EOF'
umask 022
# Only GID 0 is mapped in this isolated namespace.
echo 'video:x:0:' > /etc/group
rule=/usr/lib/udev/rules.d/71-frico-pico4-panel.rules
udevadm verify "$rule"
devpath=/devices/platform/backlight/pico4-panel
path=/sys$devpath
mkdir -p "$path"
echo 4 > "$path/bl_power"
touch "$path/brightness"
# udevadm test rejects tmpfs as sysfs. Check the match predicates separately.
line=$(grep -v '^#' "$rule")
match='ACTION=="add", SUBSYSTEM=="backlight", KERNEL=="pico4-panel", TEST=="bl_power", '
[[ $line == "$match"* ]]
commands=${line#"$match"}
[[ $commands == 'RUN+="/usr/bin/chgrp video /sys%p/bl_power", RUN+="/usr/bin/chmod g+w /sys%p/bl_power"' ]]
while IFS= read -r cmd; do
    read -ra argv <<<"${cmd//%p/$devpath}"
    "${argv[@]}"
done < <(cut -d '"' -f 2,4 --output-delimiter=$'\n' <<<"$commands")
[[ $(stat -c %a "$path/bl_power") == 664 && $(cat "$path/bl_power") == 4 ]]
[[ $(stat -c %a "$path/brightness") == 644 ]]

udevadm verify /usr/lib/udev/rules.d/72-frico-pico4-dsi.rules
probe=/overlay/usr/libexec/frico/pico4-panel-probe
[[ -x $probe ]]
cd /sys
mkdir -p class/drm bus/platform/drivers/{msm_dpu,virtio_gpu}
card() {
    mkdir -p "devices/$1/drm/$1"
    ln -s "/sys/bus/platform/drivers/$2" "devices/$1/driver"
    ln -s ../.. "devices/$1/drm/$1/device"
    ln -s "/sys/devices/$1/drm/$1" "class/drm/$1"
}
connector() {
    local dir="class/drm/${1%%-*}/$1"
    mkdir -p "$dir"
    echo "$2" > "$dir/status"
    echo "$3" > "$dir/enabled"
    printf '%s' "$4" > "$dir/modes"
    ln -s "${1%%-*}/$1" "class/drm/$1"
}
card card0 virtio_gpu
card card12 msm_dpu
connector card0-DSI-1 unknown disabled ''
connector card12-DP-1 unknown disabled ''
panel=class/drm/card12-DSI-2
if "$@" "$probe" >/tmp/log 2>&1; then exit 1; fi
grep -q 'no MSM DSI connector' /tmp/log

# A late add can start the same service after the earlier job failed.
for status in unknown connected; do
    (
        sleep 0.4
        connector card12-DSI-2 "$status" disabled $'1024x768\n'
        for ((i=0; i<100; i++)); do
            if [[ $(<"$panel/status") == detect ]]; then
                echo connected > "$panel/status"
                sleep 0.3
                printf '1024x768\n4320x2160\n' > "$panel/modes"
                exit 0
            fi
            sleep 0.05
        done
        exit 1
    ) &
    responder=$!
    "$@" "$probe"
    wait "$responder"
    "$@" "$probe"
    [[ $(<"$panel/status") == connected ]]
    rm "$panel"
    rm -r class/drm/card12/card12-DSI-2
done
connector card12-DSI-2 connected enabled $'1024x768\n'
if "$@" "$probe" >/tmp/log 2>&1; then exit 1; fi
grep -q 'leaving encoder untouched' /tmp/log
[[ $(<"$panel/status") == connected ]]
[[ $(<class/drm/card0-DSI-1/status) == unknown ]]
[[ $(<class/drm/card12-DP-1/status) == unknown ]]
EOF
