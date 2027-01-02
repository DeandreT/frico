#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" != 3 ]; then
    [ "$#" = 4 ] || exit 2
    case "$4" in
        --permanent-maintenance|--observe-init|--observe-startup-cpu|--observe-rtc) ;;
        *) exit 2 ;;
    esac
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
    install -m644 "$here/maintenance.py" "$here/maintenance_panel.py" "$here/steam_update.py" "$here/setup_report.py" "$here/wifi.py" "$here/wifi_panel.py" "$bin/"
    sed -i 's/^from panel import Panel$/from wifi_panel import WifiPanel as Panel/' "$bin/dashboard.py"
    grep -qx 'from wifi_panel import WifiPanel as Panel' "$bin/dashboard.py"
    if [ "$4" = --observe-rtc ]; then
        install -m644 "$here/rtc_panel.py" "$bin/"
        sed -i 's/^from wifi_panel import WifiPanel as Panel$/from rtc_panel import RtcPanel as Panel/' "$bin/dashboard.py"
        grep -qx 'from rtc_panel import RtcPanel as Panel' "$bin/dashboard.py"
    elif [ "$4" = --observe-startup-cpu ]; then
        observer=$here/../../xcpu-observer
        install -m644 "$observer/startup_cpu.py" "$here/startup_panel.py" "$bin/"
        sed -i 's/^from wifi_panel import WifiPanel as Panel$/from startup_panel import StartupPanel as Panel/' "$bin/dashboard.py"
        grep -qx 'from startup_panel import StartupPanel as Panel' "$bin/dashboard.py"
        name=frico-startup-cpu.service
        install -Dm644 "$observer/$name" "$root/usr/lib/systemd/user/$name"
        ln -s "/usr/lib/systemd/user/$name" "$wants/$name"
    fi
fi
install -m644 "$2" "$bin/libpico_panel.so"
install -m755 "$3" "$bin/pico-station"
install -Dm644 "$here/$unit" "$root/usr/lib/systemd/user/$unit"
ln -s "/usr/lib/systemd/user/$unit" "$wants/$unit"
