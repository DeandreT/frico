#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
umask 077
ulimit -c 0
work=$(mktemp -d "${TMPDIR:?set TMPDIR to private scratch}/tail.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
sh "$here/prepare.sh" "$1" > "$work/layer.c"
cd "$work"
set -- -I"$here" -I. -D_GNU_SOURCE -std=c11 -O2 -Wall -Wextra -Werror \
    -fvisibility=hidden -pthread -DFRICO_PRESENT_POLL_V2
cc "$@" "$here/tail_cost.c" -o capped
set -- "$@" -DFRICO_PRESENT_POLL_TAIL
cc "$@" -fPIC -shared layer.c -o layer.so
cc "$@" -DTEST_CROSSING "$here/tail_control.c" -o crossing
timeout 10 ./crossing
cc "$@" "$here/tail_control.c" -o control
cc "$@" "$here/tail_cost.c" -o extended
timeout 10 ./control
for pair in 'capped extended' 'extended capped' 'capped extended'; do
    for version in $pair; do
        timeout 10 "./$version"
    done
done
