#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Use the Frame userspace, its unit graph and the real board helpers offline.
set -euo pipefail
[[ $# == 4 ]] || { echo "usage: $0 FRAME_ROOT PICO_OVERLAY TRACKING_OVERLAY RADIO_OVERLAY" >&2; exit 2; }
for name in regulatory.db regulatory.db.p7s; do
    cmp "$1/usr/lib/firmware/$name" "$4/usr/lib/firmware/$name"
done
box=(bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin
    --overlay-src "$1" --overlay-src "$2" --overlay-src "$3" --overlay-src "$4"
    --tmp-overlay / --dev /dev --proc /proc --tmpfs /run --tmpfs /var --tmpfs /home
    --tmpfs /etc/NetworkManager/system-connections
    --ro-bind /usr/lib /host/lib --ro-bind /usr/bin/qemu-aarch64 /host/qemu
    /host/lib/ld-linux-x86-64.so.2 --library-path /host/lib /host/qemu)
arm() { "${box[@]}" "$@"; }
config=$(arm /usr/bin/NetworkManager --print-config)
grep -E 'wifi.backend|wifi.cloned-mac-address|dns=|auth-polkit' <<< "$config"
grep -qx 'wifi.cloned-mac-address=preserve' <<< "$config"
arm /usr/bin/wpa_supplicant -v
arm /usr/lib/bluetooth/bluetoothd --version
arm /usr/bin/python3 -B -c '
import runpy
bt = runpy.run_path("/usr/libexec/pico4/bt-address")
assert bt["command"](0, bt["address"]("02:00:00:00:00:01")) == bytes.fromhex("390000000600010000000002")
'
units=(set-wifi-mac-address.service set-bluetooth-mac-address.service NetworkManager.service)
arm /usr/bin/systemd-analyze --man=no --generators=no --recursive-errors=no verify "${units[@]}"
merged=$(arm /usr/bin/systemd-analyze cat-config systemd/system/set-wifi-mac-address.service \
    systemd/system/set-bluetooth-mac-address.service systemd/system/NetworkManager.service)
grep -qx 'Wants=set-wifi-mac-address.service' <<< "$merged"
grep -qx 'Before=NetworkManager.service' <<< "$merged"
grep -qx 'ExecStart=/usr/libexec/pico4/wlan-address /mnt/vendor/persist/wlan_mac.bin wlan0 /dev/null' <<< "$merged"
grep -qx 'ExecStart=/usr/libexec/pico4/bt-address /mnt/vendor/persist/pico_bt_mac' <<< "$merged"
