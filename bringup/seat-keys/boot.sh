#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Only PID 1 in the marked RAM overlay invokes these phases.
set -eu
shopt -s nullglob
source_unit=seat-keys-source.service
reader=seat-keys.service

worker() {
    local record
    record=$(systemctl show "$1" -p Result -p ConditionResult -p ExecMainStatus \
        -p ExecMainCode -p ExecMainStartTimestampMonotonic -p SubState) || return 1
    printf 'KEYS unit=%s %s\n' "$1" "${record//$'\n'/ }"
    [[ $'\n'$record$'\n' == *$'\nResult=success\n'* &&
       $'\n'$record$'\n' == *$'\nConditionResult=yes\n'* &&
       $'\n'$record$'\n' == *$'\nExecMainStatus=0\n'* &&
       $'\n'$record$'\n' == *$'\nExecMainCode=1\n'* &&
       $'\n'$record$'\n' == *$'\nSubState='"$2"$'\n'* &&
       $'\n'$record$'\n' =~ $'\n'ExecMainStartTimestampMonotonic=[1-9][0-9]*$'\n' ]]
}

run() {
    local result=0
    # Synchronous oneshot start. A skipped condition can still return zero.
    systemctl start "$reader" || result=1
    worker "$reader" exited || result=1
    # The last socket acknowledgement can precede producer exit.
    if (( result == 0 )); then
        while [[ $(systemctl show "$source_unit" -p SubState --value) == running ]]; do
            sleep .1
        done
    fi
    worker "$source_unit" exited || result=1
    (( result == 0 )) || return 1
    echo 'KEYS workers=ok'
}

empty() {
    local remaining=(/sys/class/input/event* /dev/input/event* /run/systemd/sessions/*)
    [[ ! -e /run/seat-keys.sock && ! -L /run/seat-keys.sock &&
       ${#remaining[@]} == 0 ]]
}

retire() {
    local result=0
    # Cancel pending starts as well as running jobs. PAM may move the
    # reader to a session scope outside the service cgroup.
    timeout -k 1 8 systemctl stop "$reader" "$source_unit" user-1000.slice || result=1
    rm -f -- /run/seat-keys.sock || result=1
    timeout -k 1 2 udevadm settle --timeout=1 || result=1
    for _ in {1..10}; do empty && break; sleep .1; done
    empty || result=1
    local unit state
    for unit in "$reader" "$source_unit" user-1000.slice user@1000.service; do
        state=$(systemctl show "$unit" -p ActiveState --value) || result=1
        [[ $state == inactive || $state == failed ]] || result=1
    done
    printf 'KEYS retire=%d service=%s\n' "$result" "$SERVICE_RESULT"
    return "$result"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    [[ $PPID == 1 && -f /run/seat-keys-virt ]]
    IFS= read -r -d '' compat </sys/firmware/devicetree/base/compatible
    [[ $compat == linux,dummy-virt ]]
    case $1 in
        run) run ;;
        retire) retire ;;
        *) exit 1 ;;
    esac
fi
