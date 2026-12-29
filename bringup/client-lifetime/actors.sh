#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Generated units only, inside the disposable user manager.
set -eu
cd /run/user/1000/lifetime
event() { echo "$1 $INVOCATION_ID $$ ${2:--}" >events; }
case "$1" in
    display)
        echo "$INVOCATION_ID" >display
        event display
        read -r _ <notify
        systemd-notify --ready
        exec sleep infinity ;;
    pre)
        if [[ -e reject ]]; then
            rm reject
            exit 23
        fi ;;
    waiter)
        sleep infinity &
        child=$!
        event usable "$child"
        wait "$child" || :
        # A lost child can still give a successful waiter (#710).
        exit 0 ;;
    shutdown)
        event shutdown "${EXIT_STATUS:-live}"
        if [[ -e missing ]]; then exit 255; fi ;;
    account)
        event account "$SERVICE_RESULT:${EXIT_STATUS:-unknown}" ;;
    health)
        event health ;;
    prepare)
        event prepare
        if [[ -e blocked ]]; then read -r _ <commit; fi
        event committed ;;
    client)
        sleep infinity &
        echo "$!" >helper
        event client "$(<display)"
        wait ;;
    *) exit 2 ;;
esac
