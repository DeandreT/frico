#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
bin=${1:?expected static ARM64 binary}
root=${2:?expected new overlay directory}
units=$root/etc/systemd/system
mkdir "$root"
install -Dm755 "$bin" "$root/usr/lib/frico/root-status"
if [ "$#" -eq 3 ]; then
    install -Dm755 "$3" "$root/usr/lib/frico/pico-station"
fi
install -Dm644 "$(dirname "$0")/frico-root-status.service" "$units/frico-root-status.service"
mkdir "$units/sysinit.target.wants"
ln -s ../frico-root-status.service "$units/sysinit.target.wants/frico-root-status.service"
