#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Check the rule and apply its commands to a fake panel, without host sysfs.
set -euo pipefail
cd "$(dirname "$0")"
rules=$PWD/overlay/usr/lib/udev/rules.d
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --ro-bind /usr /usr --symlink usr/lib /lib64 --symlink usr/lib /lib \
    --ro-bind "$rules" /usr/lib/udev/rules.d --dev /dev --proc /proc \
    --tmpfs /sys --dir /etc --dir /run --dir /tmp --uid 0 --gid 0 \
    /usr/bin/bash -seu <<'EOF'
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
EOF
