#!/usr/bin/busybox sh
# SPDX-License-Identifier: MIT
set -eu
B=/usr/bin/busybox
. /wire
gp=
xp=
gamescope_status=
finish() {
    rc=$?
    trap - EXIT
    for worker in "$xp" "$gp"; do
        [ -n "$worker" ] || continue
        kill -TERM "$worker" 2>/dev/null || :
        n=0
        while kill -0 "$worker" 2>/dev/null && [ "$n" -lt 12 ]; do
            "$B" sleep 1; n=$((n+1))
        done
        if kill -0 "$worker" 2>/dev/null; then
            echo "FRICO_VISIBLE_ERROR=forced_worker_kill"
            kill -KILL "$worker" 2>/dev/null || :
            rc=1
        fi
        wait "$worker" 2>/dev/null || :
    done
    if [ "$rc" = 0 ]; then
        packet CLIENT /xr/run/xr/client.json 524288 || rc=1
    fi
    if [ "$rc" = 0 ]; then
        printf 'FRICO_VISIBLE_CLEAN monado 0 gamescope %s\n' "$gamescope_status"
        echo 'FRICO_VISIBLE_SHUTDOWN poweroff'
    else
        echo 'FRICO_VISIBLE_ERROR=guest_shutdown_failure'
    fi
    "$B" poweroff -f
}
trap finish EXIT
fail() { echo "FRICO_VISIBLE_ERROR=$1"; exit 1; }

"$B" mount -t devtmpfs devtmpfs /dev
"$B" mount -t proc proc /proc
"$B" mount -t sysfs sysfs /sys
"$B" mount -t tmpfs -o mode=0755,nosuid,nodev,size=48m tmpfs /run
"$B" mount -t tmpfs -o mode=1777,nosuid,nodev,size=32m tmpfs /tmp
"$B" mkdir /dev/shm
"$B" mount -t tmpfs -o mode=1777,nosuid,nodev,size=32m tmpfs /dev/shm
[ ! -e /dev/dri ] && [ ! -e /dev/kvm ] && [ -c /dev/udmabuf ] || fail unexpected_device
[ "$("$B" wc -l < /proc/swaps)" -eq 1 ] || fail guest_swap
if "$B" ip link show | "$B" grep -Eq '(<|,)UP(,|>)'; then fail active_guest_link; fi
if "$B" ip addr show | "$B" grep -Eq '^[[:space:]]+inet6? '; then fail configured_guest_ip; fi
[ "$("$B" uname -r)" = 7.2.0-pico4 ] || fail guest_kernel
"$B" chgrp 992 /dev/udmabuf
"$B" chmod 0660 /dev/udmabuf
[ "$("$B" stat -c '%u:%g:%a' /dev/udmabuf)" = 0:992:660 ] || fail udmabuf_policy
"$B" mkdir -p /run/gfx/home /run/gfx/runtime /tmp/.X11-unix /lower /xr
"$B" chmod 1777 /tmp/.X11-unix
"$B" chown -R 12345:992 /run/gfx
"$B" chmod 0700 /run/gfx /run/gfx/home /run/gfx/runtime

for n in 1 2 3 4 5 6 7 8 9 10; do
    [ ! -b /dev/nvme0n1 ] || break
    "$B" sleep 1
done
"$B" mount -t ext4 -o ro,noload,nosuid,nodev /dev/nvme0n1 /lower
"$B" mount -t overlay -o ro,nosuid,nodev,lowerdir=/target:/lower overlay /xr
"$B" mount -t tmpfs -o mode=0755,nosuid,nodev,size=32m tmpfs /xr/run
"$B" mount -t tmpfs -o mode=0755,nosuid,size=4m tmpfs /xr/dev
"$B" mkdir /xr/dev/shm
"$B" mount -t tmpfs -o mode=1777,nosuid,nodev,size=16m tmpfs /xr/dev/shm
"$B" mount -t proc proc /xr/proc
"$B" mount --bind /sys /xr/sys
"$B" mount --bind /tmp/.X11-unix /xr/tmp/.X11-unix
for node in null zero random urandom udmabuf; do
    "$B" touch "/xr/dev/$node"
    "$B" mount --bind "/dev/$node" "/xr/dev/$node"
done
"$B" mkdir -p /xr/run/xr
"$B" chown 12345:992 /xr/run/xr
"$B" chmod 0700 /xr/run/xr

"$B" chpst -u fricogfx:kvm /guest-run &
gp=$!
for n in $("$B" seq 1 125); do
    kill -0 "$gp" || fail gamescope_before_baseline
    [ ! -s /run/gfx/baseline-ready ] || break
    "$B" sleep 1
done
[ -s /run/gfx/baseline-ready ] || fail baseline_timeout
display=$("$B" cat /run/gfx/display)
case "$display" in :[0-9]|:[0-9][0-9]) ;; *) fail unexpected_guest_display;; esac
"$B" chroot /xr /opt/busybox chpst -u fricogfx:kvm /opt/xr-run "$display" &
xp=$!
for n in $("$B" seq 1 65); do
    kill -0 "$xp" || fail xr_exited_before_capture
    [ ! -s /xr/run/xr/inspect-ready ] || break
    "$B" sleep 1
done
[ -s /xr/run/xr/inspect-ready ] || fail initial_projection_timeout
front=$("$B" cat /xr/run/xr/inspect-ready)
kill -0 "$xp" || fail xr_exited_before_capture
before=$("$B" cat /xr/run/xr/count)
[ "$front" -ge 8 ] && [ "$before" -ge "$front" ] || fail window_evidence
printf 'FRICO_VISIBLE_FRONT %s\n' "$front"
printf '%s\n' "$before" >/run/gfx/capture-request
for n in $("$B" seq 1 600); do
    kill -0 "$gp" || fail gamescope_during_capture
    kill -0 "$xp" || fail xr_exited_during_capture
    [ ! -s /run/gfx/capture-complete ] || break
    "$B" sleep .04
done
[ -s /run/gfx/capture-complete ] || fail capture_timeout
complete=$("$B" cat /xr/run/xr/count)
[ "$complete" -ge "$before" ] || fail window_evidence
continued=$(continued_submission "$xp" "$before" "$complete" /xr/run/xr/count) ||
    fail no_post_capture_submission
for n in $("$B" seq 1 120); do
    [ ! -s /run/gfx/visible-ready ] || break
    "$B" sleep .04
done
[ -s /run/gfx/visible-ready ] || fail capture_transfer_timeout
printf 'FRICO_VISIBLE_PROGRESS %s %s %s\n' "$before" "$complete" "$continued"
"$B" touch /xr/run/xr/captured
wait "$xp" || fail xr_teardown
xp=
"$B" touch /run/gfx/stop
wait "$gp" || fail gamescope_teardown
gp=
gamescope_status=$("$B" cat /run/gfx/exit-status)
case "$gamescope_status" in 0|143) ;; *) fail gamescope_teardown ;; esac
for info in /proc/[0-9]*/comm; do
    comm=$("$B" cat "$info" 2>/dev/null) || continue
    case "$comm" in
        gamescope|Xwayland|gamescopereaper|monado-service|xr-client) fail lingering_guest_process ;;
    esac
done
