#!/usr/bin/bash
# SPDX-License-Identifier: MIT
set -eu
B=/opt/busybox
base=/run/xr
pid=
child=
cleanup() {
    if [ -n "$child" ]; then
        kill -TERM "$child" 2>/dev/null || :
        for i in {1..20}; do
            kill -0 "$child" 2>/dev/null || break
            "$B" sleep .1
        done
        if kill -0 "$child" 2>/dev/null; then
            echo FRICO_VISIBLE_ERROR=client_forced_kill
            kill -KILL "$child" 2>/dev/null || :
        fi
        wait "$child" 2>/dev/null || :
    fi
    if [ -n "$pid" ]; then
        kill -TERM "$pid" 2>/dev/null || :
        for i in {1..30}; do
            kill -0 "$pid" 2>/dev/null || break
            "$B" sleep .1
        done
        if kill -0 "$pid" 2>/dev/null; then
            echo FRICO_VISIBLE_ERROR=monado_forced_kill
            kill -KILL "$pid" 2>/dev/null || :
            wait "$pid" || :
            return 1
        fi
        rc=0
        wait "$pid" || rc=$?
        pid=
        [ "$rc" = 0 ] || { echo "FRICO_VISIBLE_ERROR=monado_exit"; return 1; }
    fi
}
trap cleanup EXIT
trap 'exit 1' TERM
uid=$("$B" id -u)
caps=$("$B" awk '/^CapEff:/ {print $2}' /proc/self/status)
gid=$("$B" id -g)
[ "$uid:$gid:$caps" = 12345:992:0000000000000000 ]
[ ! -e /dev/dri ] && [ ! -e /dev/kvm ]
(exec 9<>/dev/udmabuf)
cd "$base"
"$B" mkdir home config cache data layers
export PATH=/usr/bin:/bin HOME=$base/home XDG_RUNTIME_DIR=$base XDG_CONFIG_HOME=$base/config
export XDG_CACHE_HOME=$base/cache XDG_DATA_HOME=$base/data XR_API_LAYER_PATH=$base/layers
export DISPLAY="$1" XRT_COMPOSITOR_FORCE_XCB=1 XRT_COMPOSITOR_NULL=0 SIMULATED_ENABLE=1
export XRT_COMPOSITOR_XCB_FULLSCREEN=1
export SIMULATED_LEFT=simple SIMULATED_RIGHT=simple XR_RUNTIME_JSON=/usr/share/openxr/1/openxr_monado.json
export VK_DRIVER_FILES=/opt/lvp/icd.json VK_ICD_FILENAMES=/opt/lvp/icd.json LD_LIBRARY_PATH=/opt/lvp
export LP_NUM_THREADS=2 MESA_SHADER_CACHE_DISABLE=true DISABLE_GAMESCOPE_WSI=1
export VK_LOADER_LAYERS_DISABLE='~all~' VK_LOADER_DEBUG=error,warn XRT_COMPOSITOR_LOG=debug
unset LD_PRELOAD WAYLAND_DISPLAY
"$B" sha256sum -c /opt/xr-sha256 >/dev/null
"$B" mkfifo -m 600 service.stdin
exec 9<>service.stdin
/usr/bin/monado-service <&9 9>&- >monado.log 2>&1 &
pid=$!
for n in {1..80}; do
    kill -0 "$pid"
    [ ! -S monado_comp_ipc ] || break
    "$B" sleep .1
done
[ -S monado_comp_ipc ]
/opt/xr-client --mode render --allow-software-gpu --frames 96 --max-wait-frames 128 9>&- \
    >client.json 2>client.err &
child=$!
xcb_live=0
for ((n=0; n<150; n++)); do
    kill -0 "$child" || break
    if "$B" grep -q '/opt/lvp/libvulkan_lvp.so' "/proc/$child/maps" &&
       "$B" grep -q '/opt/lvp/libvulkan_lvp.so' "/proc/$pid/maps" &&
       "$B" grep -q '/usr/lib/libopenxr_loader.so.1.1.53' "/proc/$child/maps" &&
       "$B" grep -q '/usr/lib/libopenxr_monado.so' "/proc/$child/maps" &&
       "$B" grep -q '/usr/lib/libvulkan.so.1.4.328' "/proc/$pid/maps" &&
       "$B" grep -q 'Target backend xcb initialized!' monado.log; then
        xcb_live=1
        break
    fi
    "$B" sleep .1
done
[ "$xcb_live" = 1 ]
kill -0 "$child"
kill -0 "$pid"
echo 'FRICO_VISIBLE_XCB verified'
if ! "$B" timeout -s TERM 14 /usr/bin/python3 -I -B /opt/xr-inspect.py; then
    echo FRICO_VISIBLE_ERROR=window_pixels_not_ready
    exit 1
fi
rc=0
wait "$child" || rc=$?
child=
[ "$rc" = 0 ] || exit "$rc"
cleanup
trap - EXIT
