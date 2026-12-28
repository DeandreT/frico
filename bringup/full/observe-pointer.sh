#!/bin/bash
# SPDX-License-Identifier: MIT
# Only inside the isolated graphical seat with the two client units masked.
set -uo pipefail
export SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat LC_ALL=C
grep -qxF linux,dummy-virt < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible) || exit 1
selection=false
if [[ $* == --selection ]]; then
  grep -qw frico.selection=once /proc/cmdline && [[ ! -d /sys/module/mac80211_hwsim ]] || exit 1
  selection=true
else
  [[ -d /sys/module/mac80211_hwsim ]] && grep -qw wifi.phase=seat /proc/cmdline || exit 1
fi
source /usr/libexec/seat-login-gate
rt=/run/user/1000
usr() { setpriv --reuid=1000 --regid=1000 --clear-groups env -i HOME=/home/steamos PATH=/usr/bin XDG_RUNTIME_DIR="$rt" DBUS_SESSION_BUS_ADDRESS=unix:path="$rt/bus" LC_ALL=C "$@"; }
ctl() { usr timeout 10 systemctl --user "$@"; }
owner() {
 busctl --system --auto-start=no call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetNameOwner s "$1" 2>/dev/null
}
radio() {
 $selection && return 0
 echo "RADIO $1 $(cut -d' ' -f1 /proc/uptime)"
 systemctl show -p Id -p ActiveState -p Result -p ExecMainCode -p ExecMainStatus -p ActiveEnterTimestampMonotonic -p InactiveEnterTimestampMonotonic -p ExecMainExitTimestampMonotonic wifi-ap.service NetworkManager.service wpa_supplicant.service
 echo "station-ifindex $(cat /sys/class/net/wlan0/ifindex 2>/dev/null || echo absent)"
 for rf in /sys/class/rfkill/rfkill*; do
  [[ -r $rf/type && $(cat "$rf/type") == wlan ]] || continue
  echo "${rf##*/} soft=$(cat "$rf/soft") hard=$(cat "$rf/hard")"
 done
 live=0
 for ap in $(ip netns pids lab); do
  if [[ $(readlink "/proc/$ap/exe") == /run/lab-ap ]] && kill -0 "$ap" 2>/dev/null; then live=$ap; fi
 done
 echo "lab-ap pid=$live"
 echo "supplicant owner $(owner fi.w1.wpa_supplicant1 || echo unavailable)"
 if owner org.freedesktop.NetworkManager >/dev/null; then
  nmcli -t -f GENERAL.STATE,GENERAL.REASON device show wlan0
  nmcli -t -f SSID,SECURITY device wifi list ifname wlan0 --rescan no | grep '^FricoLab:' || echo AP-NOT-CACHED
 else echo NM-NO-OWNER; fi
 iw dev wlan0 link | grep -E 'SSID: FricoLab|Not connected'
 if [[ -s /run/lab.leases ]]; then echo LEASE; else echo NO-LEASE; fi
}
radio login
end=$((SECONDS+600))
while ((SECONDS<end)); do
 if ctl is-active --quiet gamescope-session.service; then break; fi
 sleep 5
done
ctl show gamescope-session steam steamvr -p Id -p LoadState -p Type -p ActiveState -p SubState -p MainPID -p Result -p NRestarts
pid=$(ctl show gamescope-session -p MainPID --value)
readlink /proc/"$pid"/exe
cat /proc/"$pid"/comm
session=$(loginctl show-seat seat0 -p ActiveSession --value)
loginctl show-session "$session" -p Name -p Seat -p Active -p Remote -p Type
radio ready
marker=/run/frico-pointer-only
invocation=$(ctl show gamescope-session.service -p InvocationID --value)
valid() {
  local state
  state=$(ctl show gamescope-session.service -p Type -p ActiveState -p SubState -p MainPID -p NRestarts -p InvocationID) || return 1
  [[ $pid =~ ^[1-9][0-9]+$ && $invocation =~ ^[0-9a-f]{32}$ ]] || return 1
  for line in Type=notify ActiveState=active SubState=running MainPID="$pid" NRestarts=0 InvocationID="$invocation"; do
    grep -Fxq "$line" <<<"$state" || return 1
  done
  [[ $(readlink "/proc/$pid/exe") == /usr/bin/gamescope ]] || return 1
  [[ $(loginctl show-session "$session" -p Name --value) == steamos && $(loginctl show-session "$session" -p Active --value) == yes && $(loginctl show-session "$session" -p Remote --value) == no ]] || return 1
  pgrep -u 1000 -x 'steam|steamwebhelper|vrserver|vrcompositor' >/dev/null
  [[ $? == 1 ]]
}
if valid && [[ ! -e $marker && ! -L $marker ]] && (set -C; umask 0222; printf '%s %s\n' "$pid" "$invocation" >"$marker"); then
  stamp=$(stat -c '%u:%a:%i' "$marker")
  echo "IDENTITY start $pid $stamp"
  if $selection; then
    if systemctl start seat-h4.service; then
      usr timeout -k 3 480 python3 -Bu /usr/libexec/seat_selection.py user
      echo "OBSERVE-EXIT $?"
    else
      echo ATTACH-FAILED
    fi
    if systemctl stop seat-h4.service && udevadm settle --timeout=15 &&
       ! compgen -G '/sys/class/bluetooth/hci*' >/dev/null; then
      echo TRANSPORT-REMOVED
    else
      echo TRANSPORT-CLEANUP-FAILED
    fi
  else
    usr timeout -k 3 280 python3 -Bu /usr/libexec/seat_pointer.py "$@" || echo "OBSERVE-EXIT $?"
  fi
  if valid && [[ $stamp == 0:444:* && ! -L $marker && $(stat -c '%u:%a:%i' "$marker") == "$stamp" && $(cat "$marker") == "$pid $invocation" ]]; then
    echo "IDENTITY verified $pid /usr/bin/gamescope restarts=0"
  else echo IDENTITY-FAILED; fi
  rm "$marker"
else
  echo IDENTITY-FAILED
fi
ctl show gamescope-session -p MainPID -p Result -p ActiveState -p NRestarts
radio pre-teardown
if $selection; then
  echo "TEARDOWN $(cut -d' ' -f1 /proc/uptime)"
  echo SEAT_FINISH
  exit 0
fi
journalctl -b -o short-monotonic --no-pager -u wpa_supplicant.service -u NetworkManager.service -u dbus.service | grep -Ei 'start.*supplicant|stopp.*supplicant|deactivated|wlan0.*(state change|supplicant interface state)|supplicant.*(owner|lost|disappear|exit|fail|available)|fi\.w1\.wpa_supplicant1' | tail -32
journalctl -b -o short-monotonic --no-pager _SYSTEMD_USER_UNIT=gamescope-session.service | grep -Ei 'libei|XTEST|libinput|Xwayland.*display' | tail -16
echo "TEARDOWN $(cut -d' ' -f1 /proc/uptime)"
echo SEAT_FINISH
