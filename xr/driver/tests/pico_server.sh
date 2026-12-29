#!/bin/bash
# SPDX-License-Identifier: MIT
# Run only inside the disposable QEMU virt guest with a new tmpfs home.
set -eu
umask 077
ulimit -c 0
cd "$HOME"
trap 'echo "PICO failed line=$LINENO"' ERR
[[ $UID == 1000 && -f /run/pico-test ]]
for iface in /sys/class/net/*; do
    [[ ${iface##*/} == lo || ( ! -e $iface/device && $(cat "$iface/operstate") == down ) ]]
done
[[ ! -e .config/openvr && ! -e .local/share/Steam ]]
grep -aq linux,dummy-virt /sys/firmware/devicetree/base/compatible
if [[ -f /run/hand_recovery.py ]]; then
    # A valid subset is insufficient: require all staged executables and helpers.
    required=(/run/{session,sensors.so,native_pose.py,hand_guest.py,hand_score.py,pose_support.py,raw_hands,raw_clock,hand_recovery.py}
        /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so
        /opt/steamvr/bin/linuxarm64/{vrserver,libopenvr_api.so,vrclient.so})
    if [[ -f /run/aim_score.py || -f /run/first_use.json ]]; then
        [[ -f /run/aim_score.py && -f /run/hand-early-background ]]
        required+=(/run/{aim_score.py,first_use.json,first_hmd.json,first_controller.json})
    fi
    mapfile -t manifest </run/driver.sha256
    for file in "${required[@]}"; do
        found=0
        for line in "${manifest[@]}"; do
            if [[ ${line:0:64} =~ ^[0123456789abcdefABCDEF]{64}$ && ${line:64} == "  $file" ]]; then
                found=1
                break
            fi
        done
        [[ $found == 1 ]] || exit 1
    done
    sha256sum --strict -c /run/driver.sha256
    mkdir "$XDG_RUNTIME_DIR/hand-manifest-verified"
    /run/raw_clock
else
    sha256sum -c /run/driver.sha256
fi
export DISPLAY=:0 XAUTHORITY="$XDG_RUNTIME_DIR/auth"
touch "$XAUTHORITY"
xauth add :0 . "$(mcookie)"
Xvfb :0 -auth "$XAUTHORITY" -nolisten tcp -screen 0 1280x800x24 >xlog 2>&1 &
for _ in {1..40}; do xdpyinfo >/dev/null 2>&1 && break; sleep .2; done
xdpyinfo >/dev/null || { tail -12 xlog; exit 1; }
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
if [[ -f /run/native_pose.py ]]; then
    [[ -f /run/sensors.so && ! -e /run/request-shutdown && ! -e /run/waiter ]]
    if [[ -f /run/measurement_vit.so ]]; then
        exec timeout -k 2 95 python3 -IBu /run/native_pose.py --measurement-input
    fi
    if [[ -f /run/hand_recovery.py ]]; then
        read -r uptime _ </proc/uptime
        echo "HANDS pre-timeout-exec uptime-s $uptime"
    fi
    exec timeout -k 2 95 python3 -IBu /run/native_pose.py
fi
if [[ -f /run/request-shutdown ]]; then [[ -f /run/sensors.so ]]; fi
if [[ -f /run/hold-client || -f /run/waiter ]]; then
    [[ -f /run/request-shutdown && -f /run/sensors.so ]]
fi
if [[ -f /run/waiter ]]; then [[ -f /run/hold-client ]]; fi
if [[ -f /run/audio ]]; then
    pipewire >pw.log 2>&1 &
    pipewire-pulse >pulse.log 2>&1 &
    for _ in {1..40}; do pactl info >/dev/null 2>&1 && break; sleep .2; done
    pactl info >audio.log
    echo 'PICO pulse connected'
fi
if [[ -f /run/aim_guest.py ]]; then
    [[ -f /run/audio && -f /run/first_use.json && -f /run/sensors.so ]]
    [[ ! -e /run/request-shutdown && ! -e /run/waiter && ! -e /run/overlay_guest.py ]]
    exec timeout -k 2 95 python3 -IBu /run/aim_guest.py
fi
if [[ -f /run/overlay_guest.py ]]; then
    [[ -f /run/audio && -f /run/request-shutdown && -f /run/sensors.so ]]
    [[ ! -e /run/hold-client && ! -e /run/waiter ]]
    # Keep Xvfb and the audio servers outside the VR child reaper.
    python3 -IB /run/overlay_guest.py
    exit 0
fi
if [[ -f /run/split-buttons ]]; then
    [[ -f /run/first_use.json && -f /run/audio && -f /run/sensors.so ]]
    [[ ! -e /run/first-use-pose && ! -e /run/request-shutdown && ! -e /run/waiter ]]
    timeout -k 2 65 /run/observer > >(tee observer.log) &
    client=$!
    for _ in {1..50}; do
        [[ ! -e "$XDG_RUNTIME_DIR/checked" ]] || break
        kill -0 "$client" 2>/dev/null || break
        sleep .2
    done
    [[ -e "$XDG_RUNTIME_DIR/checked" ]] || exit 16
else
    timeout -k 2 65 /run/observer >observer.log &
    client=$!
    for _ in {1..50}; do [[ -e /run/keys ]] && break; sleep .2; done
    [[ -e /run/keys ]]
fi
if [[ -f /run/request-shutdown && -f /run/sensors.so ]]; then
    python3 -IB /run/process.py &
    server=$!
else
    options=()
    if [[ -f /run/sensors.so ]]; then
        options=(LD_PRELOAD=/run/sensors.so PICO4_SLAM=0)
    fi
    timeout -k 4 95 env "${options[@]}" "$selector" bin/linuxarm64/vrserver >server.log 2>&1 &
    server=$!
    for _ in {1..50}; do pgrep -x vrserver >/dev/null && break; sleep .2; done
    sleep 2
    touch "$XDG_RUNTIME_DIR/start"
fi
result=0
if [[ -f /run/split-buttons ]]; then
    launch=0
    wait "$server" || launch=$?
    touch "$XDG_RUNTIME_DIR/server-ended"
fi
wait "$client" || result=$?
if [[ ! -f /run/split-buttons ]]; then cat observer.log; fi
echo "PICO client=$result"
touch "$XDG_RUNTIME_DIR/done"
if [[ ! -f /run/split-buttons ]]; then
    launch=0
    wait "$server" || launch=$?
fi
echo "PICO lifecycle=$launch"
if [[ -f /run/first_use.json ]]; then
    read -r pid <"$XDG_RUNTIME_DIR/first-client"
    [[ $pid =~ ^[1-9][0-9]*$ ]]
    if grep -Fq "VRMsg_StartVRCompositor from $pid: observer " "$logs/vrserver.txt"; then
        echo FIRST-CLIENT-REQUEST
    fi
fi
grep -E 'VRMsg_StartVRCompositor|Compositor exited unexpectedly|AUDIO: Pulse context ready|Sending Quit event|Args: -shutdown|Shutting down server after' "$logs/vrserver.txt" || :
sleep 2
for log in server.log "$logs"/vr{server,client*,compositor}.txt; do
    [[ -f $log ]] || continue
    grep -Ei 'FIXTURE |PICO 4|pico4|sensor service|IMU stream|headset control|SNS client|monado:|HmdNotFound|108|Graceful exit|binding|manifest|action set|abort|fault|assert|free\(|terminat|signal|shutting|cleanup' "$log" | tail -85 || :
done
if [[ -f /run/waiter ]]; then
    grep -q 'Args: --background --waitforquit' "$logs/vrserver.txt"
    if grep -q 'Compositor exited unexpectedly' "$logs/vrserver.txt"; then exit 14; fi
else
    [[ ! -s "$logs/vrcompositor.txt" ]]
fi
if pgrep -x 'vrserver|vrcompositor|vrstartup|vrcmd' >/dev/null; then exit 12; fi
echo PICO-VR-GONE
[[ $launch == 0 ]] || exit 13
if [[ -f /run/hold-client ]]; then grep -qx 'PICO quit acknowledged' observer.log; fi
if [[ -f /run/request-shutdown && -f /run/sensors.so ]]; then
    awk '/Args: -shutdown/ { requested=1 }
         /Shutting down server after/ { bad=1 }
         /Sending Quit event/ { if (!requested) bad=1; quit=1 }
         END { exit bad || !quit }' "$logs/vrserver.txt"
fi
if [[ -f /run/audio ]]; then grep -q 'AUDIO: Pulse context ready' "$logs/vrserver.txt"; fi
grep -q 'Graceful exit' "$logs/vrserver.txt"
if [[ ! -e /run/sensors.so ]]; then
    [[ $result == 7 ]]
    grep -qx 'PICO init=108' observer.log
    grep -q 'No SNS client service' server.log
    echo PICO-ABSENT-PASS
    exit 0
fi
if [[ -f /run/first_use.json ]]; then
    [[ -f /run/audio && ! -e /run/request-shutdown && ! -e /run/waiter ]]
    grep -q 'Stopping HMD pose update thread' "$logs/vrserver.txt"
    if grep -Eq 'VRMsg_StartVRCompositor|Args: -shutdown' "$logs/vrserver.txt"; then exit 15; fi
    echo FIRST-DRAIN-PASS
    if [[ -f /run/split-buttons ]]; then
        grep -qx 'SPLIT post=1' observer.log
        if grep -Ei 'Headset control: (no volume keys|volume keys (grab|release):)' server.log "$logs/vrserver.txt"; then exit 17; fi
    fi
    [[ $result == 0 ]]
    grep -qx 'FIRST stopped digital=1' observer.log
    echo FIRST-DIGITAL-PASS
    exit 0
fi
[[ $result == 0 ]]
grep -qx 'PICO class=1 modelMatch=1 typeMatch=1 binding=0' observer.log
grep -q 'Stopping HMD pose update thread' "$logs/vrserver.txt"
if [[ -f /run/request-shutdown ]]; then
    awk '/^PICO warm / && /connected=60 valid=[3-6][0-9] ok=[3-6][0-9]/ &&
         /hands=0 active=7 bits=1 error=0$/ { good=1 } END { exit !good }' observer.log
    echo PICO-STOP-PASS
    exit 0
fi
grep -q 'IMU stream lost' server.log
grep -q 'IMU stream back' server.log
awk '
BEGIN { split("warm up released down released hand suppressed away again loss recovery",phase)
        split("1 3 1 5 1 0 0 1 3 1 1",want) }
/^PICO .* n=/ {
    ++i
    for (j=3;j<=NF;j++) { split($j,p,"="); v[p[1]]=p[2]+0 }
    if ($2!=phase[i] || v["active"]!=7 || v["bits"]!=want[i] || v["error"] ||
        v["connected"]!=v["n"] || (v["hands"]>0)!=($2=="hand" || $2=="suppressed")) bad=1
    if ($2=="loss") {
        if (v["valid"]>v["n"]/4 || v["ok"]>v["n"]/4) bad=1
    } else if (v["valid"]<v["n"]/2 || v["ok"]<v["n"]/2 || v["yawSpan"]<0.02) bad=1
}
END { exit bad || i!=11 }' observer.log
echo PICO-ROUTING-PASS
