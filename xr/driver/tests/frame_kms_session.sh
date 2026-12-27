#!/bin/bash
# SPDX-License-Identifier: MIT
# Guest-only. This script expects a disposable home and a real modesetting
# X server started by the private initramfs, with no host device passthrough.
set -eu
umask 077
ulimit -c 0
cd "$HOME"
[[ $UID == 1000 && -f /run/frico-display-guest && ( -x /run/probe || -f /run/selection.py ) ]]
[[ ! -e .config/openvr && ! -e .local/share/Steam/config ]]
[[ $(ls /sys/class/net) == lo ]]
plugin=/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so
digest=238192365ff172041fca1edee75612438bef648947ed47a9e55fa816215532e8
if [[ -f /run/selection.py ]]; then
    [[ -f /run/direct-compositor && -f /run/pico-test && -f /run/sensors.so ]]
    digest=77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a
elif [[ -f /run/pico_game_actions.json ]]; then
    [[ -f /run/steamrt && -f /run/server-only && -f /run/pico-test && -f /run/sensors.so ]]
    digest=77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a
elif [[ -f /run/wmr_actions.json ]]; then
    [[ -f /run/steamrt && -f /run/server-only ]]
    digest=fb442973c3c97fa4ac9a7a4aaa781231fd0a18252d0fb0bafdabb0451f6a606a
fi
echo "$digest  $plugin" | sha256sum -c -
export DISPLAY=:0 XAUTHORITY="$XDG_RUNTIME_DIR/auth"
unset WAYLAND_DISPLAY XDG_SESSION_TYPE
if [[ ! -f /run/pico_game_actions.json && ! -f /run/selection.py ]]; then
[[ $(cat /sys/class/drm/card*-Virtual-1/status) == connected ]]
export VK_DRIVER_FILES=/run/lvp.json LP_NUM_THREADS=2 LIBGL_ALWAYS_SOFTWARE=true
export LIBGL_DRIVERS_PATH=/usr/lib/dri
xrandr --query >randr
grep -E ' connected|[*]' randr
grep -q ' connected ' randr
echo FRAME-RANDR
modetest -M virtio_gpu -c -p >kms
grep -E 'connected|[0-9]+x[0-9]+[+]' kms | head -8
grep -q -w connected kms
echo FRAME-KMS
[[ -r /dev/dri/renderD128 && -w /dev/dri/renderD128 ]]
if [[ -f /run/scanout ]]; then
    for color in red blue; do
        xsetroot -solid "$color"
        sleep 1
        echo "FRAME-SCANOUT $color"
        sleep 3
    done
    xsetroot -solid black
fi
for icd in /usr/share/vulkan/icd.d/freedreno_icd.aarch64.json /run/lvp.json; do
    if [[ -f /run/direct-compositor && $icd != /run/lvp.json ]]; then continue; fi
    status=0
    VK_DRIVER_FILES="$icd" timeout 35 vulkaninfo >caps 2>&1 || status=$?
    echo "FRAME-VULKAN $icd status=$status"
    grep -E 'deviceName|VK_LAYER_PICO4|ERROR' caps | head -12 || :
    for ext in VK_KHR_surface VK_KHR_swapchain VK_KHR_display VK_EXT_direct_mode_display \
               VK_EXT_acquire_drm_display VK_EXT_acquire_xlib_display VK_EXT_physical_device_drm; do
        if grep -Eq "^[[:space:]]*$ext[[:space:]]+:" caps; then
            echo "FRAME-EXT $ext advertised"
        elif [[ $status == 0 ]]; then
            echo "FRAME-EXT $ext absent"
        fi
    done
    if [[ $icd == /run/lvp.json ]]; then
        [[ $status == 0 ]]
        grep -q 'deviceName' caps
    fi
done
fi
set -a
. /usr/share/deckard/mesavars.sh
set +a
mkdir -p .config/openvr .local/share/Steam/{config,logs}
cp /usr/share/pico4/openvrpaths.vrpath .config/openvr/
cp /usr/share/pico4/steamvr.vrsettings .local/share/Steam/config/
while IFS= read -r line; do
    [[ $line != Environment=* ]] || export "${line#Environment=}"
done < /usr/lib/systemd/user/steamvr.service.d/60-pico4-env.conf
selector=/usr/share/deckard/select_steamvr.sh
logs=.local/share/Steam/logs
tool=vrstartup
if [[ -f /run/server-only ]]; then
    tool=vrserver
    # The minimal guest has no user service manager for socket activation.
    # Keep the Pulse endpoint alive until the server has restored audio.
    pipewire >pipewire.log 2>&1 &
    pw=$!
    pipewire-pulse >pulse.log 2>&1 &
    pulse=$!
    trap 'kill "$pulse" "$pw" 2>/dev/null || :; wait "$pulse" "$pw" || :' EXIT
    timeout 10 bash -ec '
        until pactl info >/dev/null 2>&1; do
            kill -0 "$1" "$2"
            sleep .1
        done
    ' audio "$pw" "$pulse"
    echo FRAME-AUDIO-READY
    if [[ -f /run/steamrt ]]; then
        # Container setup can exceed vrserver's idle timeout. Wait for
        # the negative control in that container before starting vrserver.
        [[ ! -e local-fex && ! -e control-ready && ! -e server-pid ]]
        timeout -k 5 395 /run/probe &
        probe=$!
        until [[ -f control-ready ]]; do
            kill -0 "$probe" || exit 19
            sleep .5
        done
    fi
fi
echo "FRAME-TOOL $tool"
if [[ -f /run/direct-compositor ]]; then
    export VK_DRIVER_FILES=/run/lvp.json VK_LOADER_DEBUG=error,warn,driver
fi
if [[ -f /run/selection.py ]]; then
    export LP_NUM_THREADS=2 LIBGL_ALWAYS_SOFTWARE=true LIBGL_DRIVERS_PATH=/usr/lib/dri
    xdpyinfo >/dev/null
    exec python3 -IBu /run/selection.py
elif [[ -f /run/pico_game_actions.json ]]; then
    LD_PRELOAD=/run/sensors.so PICO4_SLAM=0 \
        timeout -k 5 110 "$selector" bin/linuxarm64/vrserver >startup.log 2>&1 &
else
    SIMULATED_ENABLE=1 SIMULATED_LEFT=wmr SIMULATED_RIGHT=wmr \
        timeout -k 5 110 "$selector" "bin/linuxarm64/$tool" >startup.log 2>&1 &
fi
launcher=$!
server_running() {
    pgrep -x vrserver >/dev/null || pgrep -fx /opt/steamvr/bin/linuxarm64/vrserver >/dev/null
}
for _ in {1..60}; do
    # Direct vrserver can wait for its first client before loading drivers.
    if [[ $tool == vrserver ]] && server_running; then
        sleep 2
        break
    fi
    if grep -q 'Starting controller pose update thread for WinMR Right' "$logs/vrserver.txt" 2>/dev/null; then
        break
    fi
    kill -0 "$launcher" 2>/dev/null || break
    sleep .5
done
result=1
if server_running; then
    result=0
    if [[ -f /run/steamrt ]]; then
        for exe in /proc/[0-9]*/exe; do
            if [[ $exe -ef /opt/steamvr/bin/linuxarm64/vrserver ]]; then
                pid=${exe%/exe}
                echo "${pid##*/}" >server-pid
                break
            fi
        done
        wait "$probe" || result=$?
        if [[ -f /run/pico_game_actions.json ]]; then
            grep -E 'FIXTURE|PICO 4.*controller|key packets' startup.log | tail -16 || :
            grep -Ei 'pico_controller|pico_game|binding.*failed|action manifest' "$logs/vrserver.txt" | tail -16 || :
        fi
        if [[ -f /run/wmr_actions.json ]]; then
            grep -Ei 'holographic|wmr_bindings|wmr_actions|binding.*failed|action manifest' "$logs/vrserver.txt" | tail -15 || :
        fi
        grep -F 'fex-openvr' "$logs/vrserver.txt" | tail -6 || :
    else
        timeout -k 2 30 /run/probe --ongoing || result=$?
    fi
fi
echo "FRAME-OBSERVER $result"
if [[ $result == 11 ]]; then sleep 2; fi
if [[ $tool == vrserver && -f /run/passive-stop ]]; then
    echo FRAME-PASSIVE-STOP
elif server_running; then
    shutdown=0
    timeout -k 4 40 "$selector" bin/linuxarm64/vrstartup -shutdown >shutdown.log 2>&1 || shutdown=$?
    echo "FRAME-SHUTDOWN $shutdown"
fi
launch=0
wait "$launcher" || launch=$?
echo "FRAME-STARTUP $launch"
if [[ -f /run/pico-haptics ]]; then
    grep '^HAPTIC ' app.log || :
    grep '^INERT-MOTOR ' startup.log || :
fi
if [[ $tool == vrserver ]]; then
    grep -Ei 'assertion|abort|fatal|terminate called|corrupt' startup.log | tail -10 || :
    grep -E 'Pulse context ready|Uninitializing Pulse Audio|Finished cleaning up audio defaults|has initiated a quit all|Shutting down server after' "$logs/vrserver.txt" || :
fi
if [[ -f /run/direct-compositor ]]; then
    grep -Ei 'DIRECT-WSI|Invalid device|assert|abort|fatal|terminate called|exception|LLVM ERROR|malloc|corrupt' startup.log | tail -20 || :
    grep -Ei 'vulkan|libvulkan_lvp|loader|display|failed' startup.log | tail -25 || :
    grep -Ei 'vulkan|direct|display|wsi|connect|failed|error|edid|resolution|mode|1280' "$logs/vrcompositor.txt" | tail -48 || :
    grep -Ei 'window bounds|display frequency' "$logs/vrserver.txt" | head -6 || :
    tail -10 "$logs/vrcompositor.txt" || :
fi
sleep 4
gone=0
if ! server_running && ! pgrep -x 'vrcompositor|vrstartup' >/dev/null; then
    echo FRAME-VR-GONE
    gone=1
fi
for log in "$logs"/{vrserver,vrstartup,vrcompositor}.txt; do
    [[ -f $log ]] || continue
    echo "FRAME-LOG ${log##*/}"
    grep -Ei '(stopping|starting) .*pose|deactivate|graceful exit|direct display|compositor.*(connect|exit)|VR_Init error|VK_KHR_display|direct mode|VK_EXT_acquire|HmdNotFound' "$log" | tail -30 || :
done
echo FRAME-END
if (( result )); then exit "$result"; fi
[[ $gone == 1 && $launch == 0 && ${shutdown:-0} == 0 ]] || exit 12
grep -q 'Graceful exit' "$logs/vrserver.txt" || exit 13
if [[ $tool == vrserver ]]; then
    [[ ! -s $logs/vrcompositor.txt ]] || exit 14
    grep -q 'AUDIO: Pulse context ready' "$logs/vrserver.txt" || exit 15
    grep -q 'Finished cleaning up audio defaults' "$logs/vrserver.txt" || exit 16
    if [[ ! -f /run/passive-stop ]]; then
        [[ ${shutdown:-1} == 0 ]] || exit 17
        grep -q 'vrstartup has initiated a quit all' "$logs/vrserver.txt" || exit 18
    fi
    if [[ -f /run/pico-haptics ]]; then
        [[ -f /run/pico-test && -f /run/pico_game_actions.json && ! -f /run/passive-stop ]]
        grep -q '^HAPTIC unbound result=' app.log
        grep -qx 'HAPTIC left result=0' app.log
        grep -qx 'HAPTIC right result=0' app.log
        # Compare the entire server lifetime, including negative and quit.
        # PICO truncates amplitude * 255 and duration in milliseconds.
        server=$(cat server-pid)
        [[ $(grep '^INERT-MOTOR ' startup.log) == \
            "INERT-MOTOR $server 1 127 125"$'\n'"INERT-MOTOR $server 2 191 62" ]]
        echo FRAME-PICO-HAPTICS-PASS
    fi
    echo FRAME-SERVER-CONTROL-PASS
else
    # A zero launcher status still requires separate compositor evidence.
    echo FRAME-LAUNCH-RETURNED
fi
