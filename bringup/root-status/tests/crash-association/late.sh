#!/usr/bin/sh
# SPDX-License-Identifier: MIT
set -eu
cd /home/test
case "$2" in
    pre)
        if [ "$1" = pre ]; then exit 23; fi ;;
    main)
        while [ ! -f "$1.$INVOCATION_ID.quit" ]; do busybox sleep 0.05; done
        if [ "$1" = main ]; then exit 37; fi ;;
    stop)
        if [ -n "${MAINPID:-}" ]; then
            : >"$1.$INVOCATION_ID.quit"
            while kill -0 "$MAINPID" 2>/dev/null; do busybox sleep 0.05; done
        fi
        if [ "$1" = stop ] || { [ "$1" = clean ] && [ ! -f previous ]; }; then exit 255; fi ;;
    post)
        echo "${SERVICE_RESULT:-unknown} ${EXIT_CODE:-none} ${EXIT_STATUS:-none}" >"$1.$INVOCATION_ID.post"
        if [ "$1" = post ]; then exit 21; fi ;;
esac
exit 0
