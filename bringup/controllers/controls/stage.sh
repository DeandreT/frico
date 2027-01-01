#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" != 3 ]; then
    [ "$#" = 4 ] && { [ "$4" = --permanent-maintenance ] || [ "$4" = --observe-init ]; } || exit 2
fi
root=$1
here=$(dirname "$0")
unit=frico-pico-controls.service
bin=$root/usr/libexec/frico/controls
wants=$root/etc/systemd/user/steamvr.service.wants
mkdir "$root"
mkdir -p "$bin" "$wants"
install -m644 "$here/dashboard.py" "$here/panel.py" "$here/model_check.py" "$bin/"
if [ "${4-}" = --observe-init ]; then
    sed -i 's/^OBSERVE_INIT = False$/OBSERVE_INIT = True/' "$bin/dashboard.py"
    grep -qx 'OBSERVE_INIT = True' "$bin/dashboard.py"
elif [ "$#" = 4 ]; then
    install -m644 "$here/maintenance.py" "$here/maintenance_panel.py" "$here/steam_update.py" "$here/setup_report.py" "$bin/"
    sed -i 's/^from panel import Panel$/from maintenance_panel import MaintenancePanel as Panel/' "$bin/dashboard.py"
    grep -qx 'from maintenance_panel import MaintenancePanel as Panel' "$bin/dashboard.py"
fi
install -m644 "$2" "$bin/libpico_panel.so"
install -m755 "$3" "$bin/pico-station"
install -Dm644 "$here/$unit" "$root/usr/lib/systemd/user/$unit"
ln -s "/usr/lib/systemd/user/$unit" "$wants/$unit"
