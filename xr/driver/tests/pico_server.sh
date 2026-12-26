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
sha256sum -c /run/driver.sha256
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
timeout -k 2 65 /run/observer >observer.log &
client=$!
for _ in {1..50}; do [[ -e /run/keys ]] && break; sleep .2; done
[[ -e /run/keys ]]
options=()
if [[ -f /run/sensors.so ]]; then
    options=(LD_PRELOAD=/run/sensors.so PICO4_SLAM=0)
fi
timeout -k 4 95 env "${options[@]}" "$selector" bin/linuxarm64/vrserver >server.log 2>&1 &
server=$!
for _ in {1..50}; do pgrep -x vrserver >/dev/null && break; sleep .2; done
sleep 2
touch "$XDG_RUNTIME_DIR/start"
result=0
wait "$client" || result=$?
cat observer.log
echo "PICO client=$result"
if [[ -f /run/request-shutdown && $result == 0 ]] && pgrep -x vrserver >/dev/null; then
    shutdown=0
    timeout -k 4 30 "$selector" bin/linuxarm64/vrstartup -shutdown >shutdown.log 2>&1 || shutdown=$?
    echo "PICO shutdown=$shutdown"
fi
launch=0
wait "$server" || launch=$?
echo "PICO server=$launch"
sleep 2
for log in server.log "$logs"/vr{server,client*,compositor}.txt; do
    [[ -f $log ]] || continue
    grep -Ei 'FIXTURE |PICO 4|pico4|sensor service|IMU stream|headset control|SNS client|monado:|HmdNotFound|108|Graceful exit|binding|manifest|action set|abort|fault|assert|free\(|terminat|signal|shutting|cleanup' "$log" | tail -85 || :
done
[[ ! -s "$logs/vrcompositor.txt" ]]
if pgrep -x 'vrserver|vrcompositor|vrstartup' >/dev/null; then exit 12; fi
echo PICO-VR-GONE
[[ $launch == 0 && ${shutdown:-0} == 0 ]] || exit 13
grep -q 'Graceful exit' "$logs/vrserver.txt"
if [[ ! -e /run/sensors.so ]]; then
    [[ $result == 7 ]]
    grep -qx 'PICO init=108' observer.log
    grep -q 'No SNS client service' server.log
    echo PICO-ABSENT-PASS
    exit 0
fi
[[ $result == 0 ]]
grep -qx 'PICO class=1 modelMatch=1 typeMatch=1 binding=0' observer.log
grep -q 'IMU stream lost' server.log
grep -q 'IMU stream back' server.log
grep -q 'Stopping HMD pose update thread' "$logs/vrserver.txt"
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
