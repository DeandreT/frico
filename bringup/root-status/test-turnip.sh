#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Authorized extracted Frame tree and trusted overlays only. No GPU or session.
set -euo pipefail
root=${1:?Frame root}
shift
base=(bwrap --unshare-all --die-with-parent --clearenv --uid 1000 --gid 1000
    --ro-bind /usr /host --dev /dev --proc /proc --tmpfs /tmp --dir /run/user/1000
    --ro-bind "$root/etc" /etc --symlink usr/lib /lib --overlay-src "$root/usr")
for layer; do base+=(--overlay-src "$layer/usr"); done
base+=(--ro-overlay /usr --setenv HOME /nonexistent --setenv XDG_RUNTIME_DIR /run/user/1000 --setenv LC_ALL C)
qemu=(/host/lib/ld-linux-x86-64.so.2 --library-path /host/lib /host/bin/qemu-aarch64 -cpu max)
helper=/usr/lib/frico/gfx-check
icd=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json

# Exercise normal discovery including implicit layers before pinning the ICD.
observe() {
    timeout 20 "${base[@]}" "$@" "${qemu[@]}" "$helper" --turnip-status
}
result=$(observe)
echo "$result"
[[ $result == 'enumeration 1111?????????' || $result == 'empty 1111?????????' ]]
[[ $(observe --tmpfs /usr/share/vulkan/icd.d) == 'manifest ?????????????' ]]
[[ $(observe --ro-bind /dev/null /usr/lib/libvulkan_freedreno.so) == 'imports ?????????????' ]]
[[ $(observe --ro-bind /dev/null /usr/lib/libdisplay-info.so.0.1.1) == 'imports ?????????????' ]]
[[ $(observe --ro-bind /dev/null /usr/lib/libvulkan.so.1.4.309) == 'loader ?????????????' ]]

# Reuse the graphics checker's explicit negotiation report on the installed files.
rc=0
json=$(timeout 20 "${base[@]}" "${qemu[@]}" -E "VK_DRIVER_FILES=$icd" "$helper" --mode gpu-only) || rc=$?
[[ $rc == 1 ]]
python3 -IB -c '
import json,sys
r=json.load(sys.stdin)
p=r["icd_probe"]
assert p["manifest_ok"] and p["dlopen_ok"] and p["negotiate_ok"]
assert p["has_create_instance"] and p["negotiated_version"] >= 5
assert r["vulkan_loaded"] and r["vk_create_instance_result"] == 0
assert r["enumerated_device_count"] == 0 and r["vk_enum_devices_result"] in (0,-3)
assert not r["hardware_ready"] and not r["scanout_verified"]
print("ICD interface",p["negotiated_version"],"enumeration",r["vk_enum_devices_result"])
' <<<"$json"
