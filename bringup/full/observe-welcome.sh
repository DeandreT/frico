#!/bin/bash
# SPDX-License-Identifier: MIT
set -uo pipefail
grep -qxF linux,dummy-virt < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible) &&
    grep -qw frico.welcome=once /proc/cmdline || exit 1
if [[ ${1:-} == fresh ]]; then
    shopt -s nullglob dotglob
    items=(/home/*)
    (( ${#items[@]} == 0 )) && [[ $(stat -fc %t /home) == 9123683e ]] || exit 1
    (set -C; cut -d' ' -f1 /proc/uptime >/run/welcome-empty)
    exit $?
fi
source /usr/libexec/seat-login-gate
trap 'echo SEAT_FINISH' EXIT
timeout -k 5 2050 python3 -Bu /usr/libexec/welcome_observer.py
echo "WELCOME-EXIT $?"
