#!/usr/bin/sh
# SPDX-License-Identifier: MIT
set -eu
B=/usr/bin/busybox
. /wire
base=/run/gfx
export PATH=/usr/bin:/bin HOME=$base/home XDG_RUNTIME_DIR=$base/runtime
export XDG_CACHE_HOME=$base/home/.cache LC_ALL=C
export VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json
export VK_ICD_FILENAMES=$VK_DRIVER_FILES LP_NUM_THREADS=2
export GAMESCOPE_WAYLAND_DISPLAY=gamescope-0
unset DISPLAY WAYLAND_DISPLAY XR_RUNTIME_JSON LD_PRELOAD LD_LIBRARY_PATH
gp=
cleanup() {
    [ -n "$gp" ] || return 0
    if ! reap_gamescope "$gp"; then
        gp=
        echo FRICO_VISIBLE_ERROR=gamescope_exit
        return 1
    fi
    gp=
    printf '%s\n' "$gamescope_status" >"$base/exit-status"
}
trap cleanup EXIT
trap 'exit 1' TERM
id=$("$B" id -u)
caps=$("$B" awk '/^CapEff:/ {print $2}' /proc/self/status)
gid=$("$B" id -g)
[ "$id:$gid:$caps" = 12345:992:0000000000000000 ]
(exec 9<>/dev/udmabuf)
"$B" sha256sum -c /check.sha256 >/dev/null
echo 'FRICO_VISIBLE_IDENTITY 12345 992 0 0660'
/usr/bin/gamescope --backend headless -W 640 -H 240 -w 640 -h 240 -r 30 -- /guest-display \
    >"$base/gamescope.log" 2>&1 &
gp=$!
for n in $("$B" seq 1 115); do
    kill -0 "$gp"
    if [ -s "$base/neutral-pid" ] && [ -S "$XDG_RUNTIME_DIR/gamescope-0" ]; then break; fi
    "$B" sleep 1
done
[ -s "$base/neutral-pid" ] && [ -S "$XDG_RUNTIME_DIR/gamescope-0" ]
"$B" grep -q '/usr/lib/libvulkan_lvp.so' "/proc/$gp/maps"
"$B" grep 'selecting physical device' "$base/gamescope.log" | "$B" grep -iq llvmpipe
"$B" sleep 3
complete_png() {
    [ -s "$1" ] && [ "$("$B" tail -c 8 "$1" | "$B" od -An -tx1 | "$B" tr -d ' \n')" = 49454e44ae426082 ]
}
capture() {
    kind=$1
    image=$base/$kind.png
    "$B" timeout -s TERM 12 /usr/bin/gamescopectl screenshot "$image" >>"$base/capture.log" 2>&1
    for n in $("$B" seq 1 14); do
        kill -0 "$gp"
        complete_png "$image" && break
        "$B" sleep .4
    done
    complete_png "$image"
    [ "$("$B" stat -c %s "$image")" -le 280000 ]
    if [ "$kind" = visible ]; then
        echo yes >"$base/capture-complete"
    fi
    packet "$2" "$image" 280000
}
capture baseline BASELINE
"$B" touch "$base/baseline-taken"
for n in $("$B" seq 1 450); do
    kill -0 "$gp"
    [ ! -s "$base/capture-request" ] || break
    "$B" sleep .2
done
[ -s "$base/capture-request" ]
capture visible CAPTURE
echo yes >"$base/visible-ready"
for n in $("$B" seq 1 30); do
    [ ! -f "$base/stop" ] || break
    kill -0 "$gp"
    "$B" sleep 1
done
[ -f "$base/stop" ]
cleanup
trap - EXIT
