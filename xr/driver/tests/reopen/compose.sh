#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Compose only the public observation host and synthetic transport in fresh scratch.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
host=ab91135ddcecd1ed672677d2876ab9f7f56f3805
radio=824812caa1412901c7e0a05cbb4292859b8fdf38
mkdir "$1"
cd "$1"
git -C "$repo" archive "$host:xr/driver" src/frico_openvr_lifecycle.cpp \
    tests/{driver_callbacks.cpp,driver_unload.cpp,pico_sensors.c} | tar -x
git -C "$repo" show "$radio:xr/driver/tests/hand_transport.c" >tests/hand_transport.c
cp "$here/reopen.cpp" tests/
# Every SDK override is a method on a Context or one of its embedded objects.
# Attribute even calls to otherwise silent interfaces. Never edit the originals.
sed -i 's/override {/override { note(this);/g' src/frico_openvr_lifecycle.cpp
sed -i 's/void frico_lifecycle_log(const void \*, const char \*) {}/void frico_lifecycle_log(const void *s, const char *text) { log_event(s, text); }/' tests/driver_callbacks.cpp
# Separate the task verdict from disappearance; keep the full maps read,
# pinned descriptor, exact path and loader identity checks.
sed '/^static void briefly/,$d
     s/snapshot(const char \*stage, bool loaded)/snapshot(const char *stage, bool loaded, bool \&workers)/
     /int threads = tasks();/a\    score_tasks(workers, stage, threads);
     s/printf("UNLOAD /dprintf(report, "REOPEN /
     s/ || threads < 1//
     s/ \&\& threads == 1;$/;/' tests/driver_unload.cpp >tests/inventory.inc
grep -q 'log_event(s, text)' tests/driver_callbacks.cpp
grep -q 'score_tasks(workers, stage, threads);' tests/inventory.inc
[[ $(grep -Fc 'tasks();' tests/inventory.inc) == 1 ]]
grep -q 'return !files .* !list.names;' tests/inventory.inc
