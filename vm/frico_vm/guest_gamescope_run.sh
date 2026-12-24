#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors

set -u
B=/usr/bin/busybox
base=/run/gfx
game_log=$base/gamescope.log
gp=
export PATH=/usr/bin:/bin HOME=$base/home LANG=C LC_ALL=C
export XDG_RUNTIME_DIR=$base/runtime XDG_CACHE_HOME=$base/xdg-cache
export XDG_CONFIG_HOME=$base/home/.config XDG_DATA_HOME=$base/home/.local/share
export VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json
export VK_ICD_FILENAMES=$VK_DRIVER_FILES LP_NUM_THREADS=2
unset DISPLAY WAYLAND_DISPLAY XR_RUNTIME_JSON LD_PRELOAD LD_LIBRARY_PATH

stop_gamescope() {
    [ -n "$gp" ] || return 0
    kill -TERM "$gp" 2>/dev/null || :
    count=0
    while kill -0 "$gp" 2>/dev/null && [ "$count" -lt 10 ]; do
        "$B" sleep 1
        count=$((count + 1))
    done
    if kill -0 "$gp" 2>/dev/null; then
        kill -KILL "$gp" 2>/dev/null || :
        wait "$gp" 2>/dev/null || :
        gp=
        return 1
    fi
    wait "$gp"
    result=$?
    gp=
    [ "$result" -eq 0 ] || [ "$result" -eq 143 ]
}

fail() {
    printf 'FRICO_GUEST_ERROR=%s\n' "$1"
    exit 1
}

unprivileged() {
    "$B" grep -q '^Uid:[[:space:]]*12345[[:space:]]*12345[[:space:]]*12345[[:space:]]*12345$' "$1" &&
        "$B" grep -q '^CapEff:[[:space:]]*0000000000000000$' "$1" &&
        "$B" grep -q '^CapPrm:[[:space:]]*0000000000000000$' "$1"
}

trap 'stop_gamescope || :' EXIT
uid=$("$B" id -u)
gid=$("$B" id -g)
[ "$uid:$gid" = 12345:992 ] && unprivileged /proc/self/status || fail wrong_identity
printf 'FRICO_IDENTITY=12345:992:0000000000000000\n'
(exec 9<>/dev/udmabuf) || fail udmabuf_open_as_test_user
printf 'FRICO_UDMABUF_RW=yes\n'
"$B" sha256sum -c /check.sha256 >/dev/null 2>&1 || fail stock_member_hash
printf 'FRICO_STOCK_MEMBERS=yes\n'

/usr/bin/gamescope --backend headless -W 320 -H 240 -w 320 -h 240 -r 30 -- \
    /usr/bin/xlogo -geometry 320x240 -fg '#ff0000' -bg '#0000ff' >"$game_log" 2>&1 &
gp=$!

i=0
while [ "$i" -lt 130 ]; do
    if ! kill -0 "$gp" 2>/dev/null; then
        "$B" grep -q 'Missing required extension' "$game_log" && fail gamescope_required_extension
        fail gamescope_exited
    fi
    client=
    xwayland=
    for status in /proc/[0-9]*/status; do
        if "$B" grep -q '^Name:[[:space:]]*xlogo$' "$status" 2>/dev/null; then
            client=$status
        elif "$B" grep -q '^Name:[[:space:]]*Xwayland$' "$status" 2>/dev/null; then
            xwayland=$status
        fi
    done
    if [ -n "$client" ] && [ -n "$xwayland" ] && [ -S "$XDG_RUNTIME_DIR/gamescope-0" ] &&
        "$B" grep -q 'Starting Xwayland' "$game_log"; then
        break
    fi
    "$B" sleep 1
    i=$((i + 1))
done
[ "$i" -lt 130 ] || fail xwayland_or_client_never_ready
unprivileged "/proc/$gp/status" && unprivileged "$client" && unprivileged "$xwayland" ||
    fail wrong_process_identity
client_command=$("$B" tr '\000' ' ' < "${client%/status}/cmdline")
[ "$client_command" = '/usr/bin/xlogo -geometry 320x240 -fg #ff0000 -bg #0000ff ' ] ||
    fail wrong_client_command
"$B" grep -Fq 'gamescope version 3.16.28-43-gea3579ed+' "$game_log" || fail wrong_gamescope_version
"$B" grep -Fq "selecting physical device 'llvmpipe (" "$game_log" || fail non_lavapipe_device
"$B" grep -q ' /usr/lib/libvulkan_lvp.so$' "/proc/$gp/maps" || fail pinned_icd_not_mapped
printf 'FRICO_SOFTWARE_BACKEND=llvmpipe\nFRICO_XWAYLAND_AND_XLOGO=ready\n'
"$B" sleep 4

export GAMESCOPE_WAYLAND_DISPLAY=gamescope-0
image=$base/frame.png
"$B" timeout -s TERM 20 /usr/bin/gamescopectl screenshot "$image" >"$base/capture.log" 2>&1 ||
    fail gamescopectl_failure
i=0
while [ "$i" -lt 45 ]; do
    kill -0 "$gp" 2>/dev/null || fail gamescope_exited_during_capture
    if [ -s "$image" ] && "$B" grep -Fq "Screenshot saved to $image" "$game_log"; then
        break
    fi
    "$B" sleep 1
    i=$((i + 1))
done
[ "$i" -lt 45 ] || fail no_screenshot
bytes=$("$B" stat -c %s "$image") || fail capture_size
[ "$bytes" -le 524288 ] || fail screenshot_too_large
printf 'FRICO_PNG_SIZE=%s\n' "$bytes"
printf 'FRICO_PNG_SHA256=%s\n' "$("$B" sha256sum "$image" | "$B" awk '{print $1}')"
printf 'FRICO_PNG_BEGIN\n'
"$B" base64 "$image" || fail capture_transfer
printf 'FRICO_PNG_END\n'
stop_gamescope || fail compositor_shutdown
printf 'FRICO_GAMESCOPE_REAPED=yes\nFRICO_GUEST_SUCCESS=yes\n'
