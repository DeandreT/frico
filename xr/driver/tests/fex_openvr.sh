#!/bin/bash
# SPDX-License-Identifier: MIT
# Use as /run/probe only in a new server-only frame_kms_guest.py boot.
set -eu
[[ $UID == 1000 && -f /run/frico-display-guest && -f /run/server-only ]]
[[ ${1:-} == --ongoing && $(ls /sys/class/net) == lo ]]
server=
for exe in /proc/[0-9]*/exe; do
    if [[ $exe -ef /opt/steamvr/bin/linuxarm64/vrserver ]]; then
        server=${exe%/exe}
        server=${server##*/}
        break
    fi
done
[[ -n $server ]]
echo "APP server=$server"
unset LD_PRELOAD LD_LIBRARY_PATH VR_OVERRIDE VR_PATHREG_OVERRIDE
# Same registry and loader, but without the x86 graphics and UUID providers.
status=0
# A running FEXServer retains its root across client launches.
FEX_ROOTFS=/without-gl /usr/bin/FEX /run/fex-openvr >control.log || status=$?
echo "APP control=$status"
[[ $status == 3 ]]
grep -Fx 'APP init=102' control.log
for _ in {1..60}; do
    pgrep -x FEXServer >/dev/null || break
    sleep .2
done
if pgrep -x FEXServer >/dev/null; then exit 5; fi
echo "APP control drained"
/usr/local/bin/frico-fex /run/fex-openvr &
app=$!
matched=0
for _ in {1..100}; do
    kill -0 "$app" 2>/dev/null || break
    maps=/proc/$app/maps
    if grep -q ' /run/fex-openvr$' "$maps" &&
        grep -q ' /opt/steamvr/bin/linux64/vrclient\.so$' "$maps" &&
        grep -q ' /opt/steamvr/bin/linux64/libopenvr_api\.so$' "$maps" &&
        grep -q ' /usr/bin/FEX$' "$maps" &&
        grep -q ' /usr/share/steamvr-monado/bin/linuxarm64/driver_monado\.so$' "/proc/$server/maps"; then
        echo "APP live FEX=$app server=$server"
        matched=1
        break
    fi
    sleep .2
done
wait "$app"
[[ $matched == 1 && ! -e /proc/$app && -e /proc/$server ]]
