#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors

B=/usr/bin/busybox
export PATH=/usr/bin:/bin

shutdown() {
    printf 'FRICO_INIT_RESULT=%s\nFRICO_SHUTDOWN=poweroff\n' "$1"
    "$B" poweroff -f
    "$B" sleep 10
    exit 1
}

fail() {
    printf 'FRICO_INIT_ERROR=%s\n' "$1"
    shutdown 1
}

"$B" mount -t devtmpfs devtmpfs /dev || fail devtmpfs
"$B" mkdir -p /dev/shm || fail guest_shm_directory
"$B" mount -t tmpfs -o mode=1777,size=32m tmpfs /dev/shm || fail guest_posix_shm
"$B" mount -t proc proc /proc || fail proc
"$B" mount -t tmpfs -o mode=0755,size=32m tmpfs /run || fail runtime_tmpfs
"$B" mount -t tmpfs -o mode=1777,size=32m tmpfs /tmp || fail temp_tmpfs
"$B" hostname frico-headless || fail hostname
printf 'FRICO_KERNEL=%s\n' "$("$B" uname -r)"
[ ! -e /dev/dri ] && [ ! -e /dev/kvm ] || fail unexpected_gpu_or_kvm
[ "$("$B" wc -l < /proc/swaps)" -eq 1 ] || fail guest_swap
links=$("$B" ip link show) || fail inspect_guest_links
if printf '%s\n' "$links" | "$B" grep -Eq '(<|,)UP(,|>)'; then
    fail active_guest_link
fi
addresses=$("$B" ip addr show) || fail inspect_guest_addresses
if printf '%s\n' "$addresses" | "$B" grep -Eq '^[[:space:]]+inet6? '; then
    fail configured_guest_ip
fi
printf 'FRICO_NO_NETWORK_OR_GPU=yes\n'
[ -c /dev/udmabuf ] || fail missing_guest_udmabuf

# Reproduce stock systemd-udev's group and mode on the guest's devtmpfs node.
"$B" chgrp 992 /dev/udmabuf && "$B" chmod 0660 /dev/udmabuf || fail stock_udmabuf_permissions
node=$("$B" stat -c '%u:%g:%a' /dev/udmabuf)
[ "$node" = 0:992:660 ] || fail incorrect_guest_node_policy
printf 'FRICO_UDMABUF_NODE=%s\n' "$node"

"$B" mkdir -p /run/gfx/home /run/gfx/runtime /run/gfx/xdg-cache /tmp/.X11-unix || fail runtime_dirs
"$B" chmod 1777 /tmp/.X11-unix || fail x11_socket_directory
"$B" chown -R 12345:992 /run/gfx && "$B" chmod 0700 /run/gfx /run/gfx/runtime /run/gfx/home ||
    fail private_runtime_permissions
"$B" chpst -u fricogfx:kvm /guest-run
shutdown "$?"
