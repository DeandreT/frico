#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Stage beside the other private inputs for bringup/full/pack.py.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 FRAME_ROOT NEW_OVERLAY" >&2; exit 2; }
fw=$1/usr/lib/firmware
out=$2
umask 077
mkdir -- "$out"
cp -R -- "$(dirname "$0")/overlay/." "$out/"
# The built-in cfg80211 requests these before the USB root has arrived.
mkdir -p -- "$out/usr/lib/firmware"
for name in regulatory.db regulatory.db.p7s; do
    [[ -s $fw/$name && -f $fw/$name ]] || { echo "missing $name" >&2; exit 1; }
    cp -- "$fw/$name" "$out/usr/lib/firmware/"
done
