#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Generated unit states only. No system manager, bus or host input.
source ./boot.sh
empty() { [[ $case != leaked ]]; }
sleep() { :; }
timeout() { echo "timeout $*"; [[ $case != stop-failed ]]; }
rm() { echo "unlink $*"; }
systemctl() {
    if [[ $1 == start ]]; then
        [[ $case != dependency ]]
    elif [[ $3 == -p && $4 == ActiveState ]]; then
        echo inactive
    elif [[ $4 == SubState ]]; then
        echo exited
    else
        local condition=yes status=0 stamp=12
        [[ $case != skip || $2 != "$source_unit" ]] || condition=no
        [[ $case != lost || $2 != "$reader" ]] || status=1
        [[ $case != producer || $2 != "$source_unit" ]] || status=1
        [[ $case != never ]] || stamp=0
        printf '%s\n' Result=success ConditionResult=$condition ExecMainStatus=$status \
            ExecMainCode=1 SubState=exited ExecMainStartTimestampMonotonic=$stamp
    fi
}
for case in ok dependency skip lost producer never timeout leaked stop-failed; do
    SERVICE_RESULT=exit-code
    if [[ $case == timeout ]]; then
        SERVICE_RESULT=timeout
    elif output=$(run); then
        [[ $case == ok || $case == leaked || $case == stop-failed ]]
        [[ $output == *'KEYS workers=ok' ]]
        SERVICE_RESULT=success
    else
        [[ $case != ok && $output != *'KEYS workers=ok' ]]
    fi
    if output=$(retire); then
        [[ $case != leaked && $case != stop-failed ]]
        [[ $output == *"KEYS retire=0 service=$SERVICE_RESULT" ]]
    else
        [[ $case == leaked || $case == stop-failed ]]
    fi
    [[ $output == *'systemctl stop seat-keys.service seat-keys-source.service user-1000.slice'* &&
       $output == *'unlink -f -- /run/seat-keys.sock'* ]]
done
echo 'generated supervision and retirement controls passed'
