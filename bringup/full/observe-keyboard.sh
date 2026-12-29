#!/bin/bash
# SPDX-License-Identifier: MIT
# Root side, only in the disposable headless seat. Never change system units.
set -uo pipefail
export LC_ALL=C SYSTEMD_COLORS=0 SYSTEMD_PAGER=cat
grep -qxF linux,dummy-virt < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible) || exit 1
grep -qw frico.keyboard=once /proc/cmdline || exit 1
source /usr/libexec/seat-login-gate
rt=/run/user/1000
marker=/run/frico-keyboard-only
usr() {
    setpriv --reuid=1000 --regid=1000 --clear-groups env -i HOME=/home/steamos \
        PATH=/usr/bin XDG_RUNTIME_DIR="$rt" DBUS_SESSION_BUS_ADDRESS="unix:path=$rt/bus" \
        LC_ALL=C "$@"
}
ctl() { usr timeout 10 systemctl --user "$@"; }

identity() {
    local session pid unit state x display inode start listener path listeners=
    stage=seat
    [[ $(ls /sys/class/net) == lo ]] || return 1
    session=$(loginctl show-seat seat0 -p ActiveSession --value) || return 1
    [[ -n $session ]] || return 1
    state=$(loginctl show-session "$session" -p Name -p Active -p Remote) || return 1
    for unit in Name=steamos Active=yes Remote=no; do grep -Fxq "$unit" <<<"$state" || return 1; done
    stage=manager
    for unit in steam steamvr steamvr-logs steamvr-proxmicmute steamvr-v4l2cam steam-notif-daemon; do
        state=$(ctl show "$unit.service" -p LoadState -p ActiveState) || return 1
        grep -Fxq LoadState=masked <<<"$state" && grep -Fxq ActiveState=inactive <<<"$state" || return 1
    done
    pgrep -u 1000 -x 'steam|steamwebhelper|vrserver|vrcompositor' >/dev/null
    [[ $? == 1 ]] || return 1
    pid=$(ctl show gamescope-session.service -p MainPID --value) || return 1
    [[ $pid =~ ^[1-9][0-9]+$ && $(readlink "/proc/$pid/exe") == /usr/bin/gamescope ]] || return 1
    state=$(ctl show gamescope-session.service -p Type -p ActiveState -p SubState -p MainPID \
        -p NRestarts -p InvocationID) || return 1
    for unit in Type=notify ActiveState=active SubState=running MainPID="$pid" NRestarts=0; do
        grep -Fxq "$unit" <<<"$state" || return 1
    done
    grep -Eq '^InvocationID=[0-9a-f]{32}$' <<<"$state" || return 1
    grep -zFxq headless "/proc/$pid/cmdline" || return 1
    display=$(ctl show-environment | sed -n 's/^GAMESCOPE_WAYLAND_DISPLAY=//p') || return 1
    stage=display
    [[ $display =~ ^gamescope-[0-9]+$ ]] || return 1
    stage=eis-listener
    [[ -S $rt/$display-ei ]] || return 1
    inode=$(awk -v path="$rt/$display-ei" '$4=="00010000" && $8==path {print $7}' /proc/net/unix)
    [[ $inode =~ ^[0-9]+$ ]] || return 1
    # Gamescope must own the listening socket, even if a stale pathname exists.
    readlink /proc/"$pid"/fd/* | grep -Fx "socket:[$inode]" >/dev/null || return 1
    stage=xwayland
    x=$(pgrep -u 1000 -x Xwayland | while read -r candidate; do
        if grep -zFxq :0 "/proc/$candidate/cmdline"; then echo "$candidate"; fi
    done) || return 1
    [[ $x =~ ^[1-9][0-9]+$ && $(readlink "/proc/$x/exe") == /usr/bin/Xwayland ]] || return 1
    local group
    group=$(<"/proc/$x/cgroup") || return 1
    [[ -n $group && $group == "$(<"/proc/$pid/cgroup")" ]] || return 1
    stage=x-listener
    # wlroots passes both sockets to Xwayland. The creator can be Gamescope.
    for path in /tmp/.X11-unix/X0 @/tmp/.X11-unix/X0; do
        listener=$(awk -v path="$path" '$4=="00010000" && $8==path {print $7}' /proc/net/unix)
        [[ $listener =~ ^[0-9]+$ ]] || return 1
        readlink /proc/"$x"/fd/* | grep -Fx "socket:[$listener]" >/dev/null || return 1
        listeners+=" $listener"
    done
    stage=xwayland
    start=$(awk '{print $22}' "/proc/$x/stat") || return 1
    [[ $start =~ ^[0-9]+$ ]] || return 1
    printf -v snapshot '%s-ei\n%s\n%s %s %s %s%s' "$display" "$state" "$session" "$x" "$start" "$inode" "$listeners"
    stage=marker
}

end=$((SECONDS+600))
while ((SECONDS < end)); do
    ctl is-active --quiet gamescope-session.service 2>/dev/null && break
    sleep 5
done
if identity 2>/dev/null && [[ ! -e $marker && ! -L $marker ]] &&
    (set -C; umask 0222; echo keyboard >"$marker"); then
    before=$snapshot
    echo "KEYBOARD identity start stage=x-client"
    usr timeout -k 3 45 /usr/libexec/seat-keyboard "${before%%$'\n'*}" 2>/dev/null
    result=$?
    echo "KEYBOARD x-client exit=$result"
    if identity 2>/dev/null && [[ $before == "$snapshot" ]]; then
        echo "KEYBOARD identity verified exit=$result"
    else
        echo "KEYBOARD identity lost"
    fi
    rm -- "$marker"
else
    echo "KEYBOARD preflight failed stage=$stage"
fi
echo "TEARDOWN $(cut -d' ' -f1 /proc/uptime)"
echo SEAT_FINISH
