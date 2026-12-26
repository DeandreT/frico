#!/bin/bash
# SPDX-License-Identifier: MIT
# Disposable offline QEMU guest only. Start after SDDM, with output to ttyAMA0.
set -uo pipefail
export SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat LC_ALL=C
[[ -r /sys/firmware/devicetree/base/compatible ]] &&
    grep -qxF 'linux,dummy-virt' < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible) ||
    exit 1
home=/home/steamos
runtime=/run/user/1000
as_user() {
    [[ -S $runtime/systemd/private ]] &&
        systemctl is-active --quiet user@1000.service || return 1
    timeout 8 setpriv --reuid=1000 --regid=1000 --clear-groups \
        env -i PATH=/usr/bin HOME="$home" XDG_RUNTIME_DIR="$runtime" "$@"
}
echo SEAT_OBSERVE
loginctl show-seat seat0 -p CanGraphical -p ActiveSession
cat /sys/class/drm/card*-*/status
# The host samples login twice before requesting services or audio.
sleep 45
deadline=$((SECONDS + 240))
ready=0
while (( SECONDS < deadline )); do
    echo "SEAT_SAMPLE $SECONDS"
    cat /proc/uptime
    loginctl show-seat seat0 -p CanGraphical -p ActiveSession
    units=$(as_user systemctl --user show gamescope-session.service steamvr-logs.service \
        steamvr.service steam.service -p Id -p ActiveState -p SubState -p Result \
        -p Type -p MainPID -p ExecMainStatus -p ExecMainStartTimestampMonotonic \
        -p ActiveEnterTimestampMonotonic -p NRestarts) || units=
    echo "$units"
    first=${units%%$'\n\n'*}
    pid=$(sed -n 's/^MainPID=//p' <<<"$first")
    if [[ $pid =~ ^[1-9][0-9]*$ && $(readlink "/proc/$pid/exe") == /usr/bin/gamescope ]] &&
        grep -qx 'Type=notify' <<<"$first" && grep -qx 'ActiveState=active' <<<"$first" &&
        grep -qx 'SubState=running' <<<"$first"; then
        if (( !ready )); then
            ready=1
            deadline=$((SECONDS + 480))
            echo "SEAT_READY $SECONDS"
        fi
        for display in :0 :1; do
            # Rootless Xwayland can reject GetImage on the root window.
            window=$(as_user xwininfo -display "$display" -root -tree |
                awk '$1 ~ /^0x/ && match($0, /[0-9]+x[0-9]+[+-]/) {
                    split(substr($0,RSTART,RLENGTH-1), size, "x")
                    if (size[1]*size[2] > best) { best=size[1]*size[2]; id=$1 }
                } END {if (best>=640*360) print id}')
            [[ -n $window ]] || continue
            as_user xwininfo -display "$display" -id "$window" | grep -q 'Map State: IsViewable' || continue
            if pixels=$(as_user xwd -display "$display" -id "$window" -silent | python3 -c '
import hashlib, struct, sys
data = sys.stdin.buffer.read(64 << 20)
if len(data) < 100:
    sys.exit(1)
header = struct.unpack(">25I", data[:100])
pixels = data[header[0] + 12 * header[19]:]
if not pixels or len(pixels) != header[12] * header[5]:
    sys.exit(1)
print(header[4], header[5], hashlib.sha256(pixels).hexdigest(), len(set(pixels)))
'); then
                echo "XWD $display $pixels"
            fi
        done
    fi
    as_user systemctl --user list-jobs --no-legend
    ps -U 1000 -o pid,ppid,stat,etimes,time,comm |
        grep -Ei 'gamescope|xwayland|steam|vrserver|vrstartup|vrcompositor|vrcmd|pressure|reaper|xrdb|xhost|tar$|zstd|pipewire'
    for process in $(pgrep -u 1000 -x 'tar|zstd'); do
        grep -E '^(rchar|wchar):' "/proc/$process/io" 2>/dev/null
    done
    df -k /home | tail -1
    stat -c '%n %s %Y' "$home"/.config/{openvr/openvrpaths.vrpath,openxr/1/active_runtime.json} \
        "$home"/.local/share/Steam/.install-complete \
        "$home"/.local/share/Steam/{RUNSTEAM.sh,config/steamvr.vrsettings,logs/*.txt} 2>/dev/null
    echo SEAT_CAPTURE
    sleep 15
done
journalctl -b -o short-monotonic -u sddm -u systemd-logind -n 90
for unit in gamescope-session steamvr-logs steamvr steam; do
    journalctl -b -o short-monotonic "_SYSTEMD_USER_UNIT=$unit.service" |
        grep -vE 'VRApplication_Background|ConnectPipe|Unable to connect to pipe|background app \(121\)' |
        awk 'NR<=100 {print} {last[NR%60]=$0} END {for(i=NR-59;i<=NR;i++)if(i>100)print last[i%60]}'
done
journalctl -b -o short-monotonic _COMM=systemd |
    grep -Ei 'fail|timed out|gamescope|steam|session|dependency' | tail -120
for log in vrserver vrcompositor vrstartup bootstrap_log; do
    file="$home/.local/share/Steam/logs/$log.txt"
    if [[ -f $file ]]; then tail -25 "$file"; fi
done
echo SEAT_FINISH
