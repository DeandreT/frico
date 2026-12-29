#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
test "$#" = 3 || exit 2
root=$1
here=$(dirname "$0")
unit=frico-pico-controls.service
bin=$root/usr/libexec/frico/controls
wants=$root/etc/systemd/user/steamvr.service.wants
mkdir "$root"
mkdir -p "$bin" "$wants"
install -m644 "$here/dashboard.py" "$here/panel.py" "$bin/"
install -m644 "$2" "$bin/libpico_panel.so"
install -m755 "$3" "$bin/pico-station"
install -Dm644 "$here/$unit" "$root/usr/lib/systemd/user/$unit"
ln -s "/usr/lib/systemd/user/$unit" "$wants/$unit"
