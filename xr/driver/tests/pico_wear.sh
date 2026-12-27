#!/bin/bash
# SPDX-License-Identifier: MIT
# Disposable Frame guest only. Query mute state without opening an audio stream.
set -euo pipefail
[[ $UID == 1000 && $XDG_RUNTIME_DIR == /run/user/1000 && -f /run/pico-test ]]
grep -qx linux,dummy-virt < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible)
[[ ! -e /dev/snd ]]
cd "$XDG_RUNTIME_DIR"
if [[ ${1:-} == prepare ]]; then
    pw-cli create-node adapter \
    '{ factory.name = support.null-audio-sink node.name = wear-test media.class = Audio/Source/Virtual object.linger = true audio.position = [ MONO ] }'
    for n in {1..25}; do
        [[ $(pactl get-default-source) == wear-test ]] && break
        sleep .1
    done
    [[ $(pactl get-default-source) == wear-test ]]
    pactl set-source-mute wear-test 1
    [[ $(LC_ALL=C pactl get-source-mute wear-test) == 'Mute: yes' ]]
    exit 0
fi
unit=frico-pico4-micmute.service
user() { systemctl --user "$@"; }
user is-active --quiet "$unit"
pid=$(user show "$unit" -p MainPID --value)
grep -Fqx /usr/libexec/frico/pico4-micmute < <(tr '\0' '\n' <"/proc/$pid/cmdline")
[[ ! -e pico4-worn ]]
[[ $(pactl get-default-source) == wear-test ]]
empty() {
    local inputs outputs
    inputs=$(pactl list short sink-inputs)
    outputs=$(pactl list short source-outputs)
    [[ -z $inputs && -z $outputs ]]
}
sample() {
    printf %s "$1" >proximity-input
    for n in {1..60}; do
        [[ -f proximity-ack && $(<proximity-ack) == "$1" ]] && break
        sleep .05
    done
    [[ $(<proximity-ack) == "$1" ]]
    if [[ $2 == unknown ]]; then
        [[ ! -e pico4-worn ]]
    else
        [[ -O pico4-worn && ! -L pico4-worn && $(<pico4-worn) == "$2" ]]
    fi
    echo "WEAR sample=$1 driver=$2"
}
expect() {
    local state
    sleep .65
    for n in {1..12}; do
        state=$(LC_ALL=C pactl get-source-mute wear-test)
        [[ $state == "Mute: $1" ]] && break
        sleep .1
    done
    echo "WEAR $2 $state"
    [[ $state == "Mute: $1" ]]
    kill -0 "$pid"
}
empty
expect yes unknown
sample L unknown
expect yes unreliable
sample F 0
expect yes prior-off
sample N 1
expect yes prior-worn
pactl set-source-mute wear-test 0
sample L 1
expect no unreliable-far
sample F 0
expect yes automatic
sample N 1
expect no restored
sample F 0
expect yes before-stop
user stop "$unit"
[[ $(user show "$unit" -p Result --value) == success ]]
[[ $(LC_ALL=C pactl get-source-mute wear-test) == 'Mute: no' ]]
empty
echo WEAR-PASS
