#!/bin/bash
# SPDX-License-Identifier: MIT
# /run/probe only in the disposable SteamRT guest.
set -eu
[[ $UID == 1000 && -f /run/frico-display-guest && -f /run/server-only && -f /run/steamrt ]]
[[ $(ls /sys/class/net) == lo && $HOME == /home/steamos ]]
cd "$HOME"
unset LD_PRELOAD LD_LIBRARY_PATH VR_OVERRIDE VR_PATHREG_OVERRIDE VK_DRIVER_FILES
root=/usr/share/guestos/fex-mesa
export STEAM_COMPAT_EMULATOR="$HOME/local-fex/emulator.json"
export STEAM_COMPAT_MACHINE_ARCHITECTURE=aarch64-linux-gnu
export STEAM_COMPAT_GRAPHICS_PROVIDER="$root/graphics_provider.json"
export PRESSURE_VESSEL_FILESYSTEMS_RO=/opt/steamvr:/run/frico-display-guest
if [[ -f /run/pico-haptics ]]; then
    [[ -f /run/pico-test && -f /run/pico_game_actions.json && ! -e motor-ready ]]
    PRESSURE_VESSEL_FILESYSTEMS_RO+=:/run/pico-haptics
fi
mkdir -m 700 local-fex
cp /run/emulator.json "$STEAM_COMPAT_EMULATOR"
cp /run/fex-openvr .
if [[ -f /run/wmr_actions.json ]]; then
    # The container and outer vrserver must resolve the same absolute path.
    cp /run/wmr_actions.json /run/wmr_bindings.json .
elif [[ -f /run/pico_game_actions.json ]]; then
    cp /run/pico_game_actions.json /run/pico_game_bindings.json .
fi
cd SteamLinuxRuntime_4
pressure-vessel-arm64/bin/pv-verify
expected=$(sha256sum steamrt4_platform_*/files/bin/bash)
outer=$(readlink /proc/self/ns/mnt)
echo "OUTER $outer"
FEX_ROOTFS="$root" FEXServer --foreground --persistent 420 &
translator=$!
trap 'kill "$translator" 2>/dev/null || :; wait "$translator" || :' EXIT
FEX_ROOTFS="$root" FEX /usr/bin/bash -c 'echo PROVIDER="$HOSTTYPE"'
kill -0 "$translator"
status=0
timeout 350 ./_v2-entry-point --verb=waitforexitandrun -- /usr/bin/bash -ec '
    . /usr/lib/os-release
    ns=$(readlink /proc/self/ns/mnt)
    echo "INNER $HOSTTYPE $EUID $ID $VERSION_ID $VARIANT_ID $BUILD_ID $ns"
    [[ $HOSTTYPE:$EUID:$ID:$VERSION_ID == x86_64:1000:steamrt:4 ]]
    [[ $VARIANT_ID == com.valvesoftware.steamruntime.platform-amd64_i386-steamrt4 ]]
    actual=$(sha256sum /usr/bin/bash)
    [[ ${actual%% *} == "$2" && -n $ns && $ns != "$1" && -r /run/host/usr/lib/os-release ]]
    [[ -f /run/frico-display-guest ]]
    cd "$HOME"
    result=0
    "$HOME/fex-openvr" >control.log || result=$?
    cat control.log
    echo "CONTROL_EXIT=$result"
    [[ $result == 3 ]]
    grep -Fx "APP init=121" control.log
    touch control-ready
    until [[ -s server-pid ]]; do sleep .2; done
    "$HOME/fex-openvr" >app.log &
    app=$!
    echo "APP_PROCESS=$app"
    wait "$app" && result=0 || result=$?
    cat app.log
    echo "INNER_EXIT=$result"
    exit "$result"
' probe "$outer" "${expected%% *}" >"$HOME/runtime.log" 2>&1 &
runtime=$!
cd "$HOME"
matched=0
# OverlayFS maps can report the backing device. Check the path in the
# process's own root and compare the resolved file with the outer guest.
mapped() {
    local path=${3:-$2}
    [[ $1/root$path -ef $2 ]] &&
        awk -v path="$path" '$6 == path {found=1; exit} END {exit !found}' "$1/maps"
}
while kill -0 "$runtime" 2>/dev/null; do
    if [[ -s app.log ]]; then
        read -r _ pid _ <app.log || break
        [[ $pid =~ ^pid=[0-9]+$ ]] || break
        app=/proc/${pid#pid=}
        server=/proc/$(cat server-pid)
        [[ -e $app/maps ]] || break
        if grep -q '^APP init=0' app.log &&
            mapped "$app" "$HOME/fex-openvr" &&
            mapped "$app" /usr/bin/FEX /run/host/usr/bin/FEX &&
            mapped "$app" /opt/steamvr/bin/linux64/libopenvr_api.so &&
            mapped "$app" /opt/steamvr/bin/linux64/vrclient.so &&
            mapped "$server" /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so; then
            ns=$(readlink "$app/ns/mnt")
            [[ $ns != "$outer" && $(readlink "$server/ns/mnt") == "$outer" &&
               $server/exe -ef /opt/steamvr/bin/linuxarm64/vrserver ]]
            if [[ -f /run/pico_game_actions.json ]]; then
                mapped "$server" /run/sensors.so
                grep -Fq '/run/sensors.so' "$app/maps" && exit 1
                echo PICO-SERVER-SENSORS
                if [[ -f /run/pico-haptics ]]; then
                    grep -Fq '/run/sensors.so' "$server/maps"
                    echo "${app##*/}" >motor-ready
                fi
            fi
            echo "LIVE app=$app $ns server=$server"
            awk '/\/(FEX|fex-openvr|vrclient.so|libopenvr_api.so)$/ && !seen[$6]++ {print "MAP", $6}' "$app/maps"
            matched=1
            break
        fi
    fi
    sleep .25
done
wait "$runtime" || status=$?
tail -40 runtime.log
echo "RUNTIME_EXIT=$status"
[[ $status == 0 && $matched == 1 && ! -e $app && -e $server ]]
grep -Fx 'INNER_EXIT=0' runtime.log
grep -Fx "APP_PROCESS=${app##*/}" runtime.log
grep -F " $ns" runtime.log
grep -Fx 'APP shutdown' app.log
if [[ -f /run/pico_game_actions.json ]]; then
    grep -Fx 'ACTION PICO roles connected' app.log
    grep -Fx 'ACTION PASS idle left right release origins' app.log
    echo FRAME-PICO-ACTIONS-PASS
else
    grep -Fx 'APP stereo=1 tracked=1' app.log
fi
if [[ -f /run/wmr_actions.json ]]; then
    grep -Fx 'ACTION PASS idle left right release origins' app.log
    echo FRAME-ACTIONS-PASS
fi
