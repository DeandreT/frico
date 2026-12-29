#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# PID 1 inside the private QEMU virt initramfs only.
[ "$$" = 1 ] && [ -f /add/run/pico-test ] || exit 1
export PATH=/bin
busybox mount -t proc proc /proc || exit 1
busybox --install -s /bin
mount -t sysfs sysfs /sys
tr '\000' '\n' </sys/firmware/devicetree/base/compatible | grep -qx linux,dummy-virt || exit 1
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1 </dev/null
trap 'echo "FINISH $?"; poweroff -f' EXIT
set -e
date -s "@$(cat /epoch)"
ip link set lo up
sleep 1
mount -t btrfs -o ro,rescue=nologreplay /dev/nvme0n1 /base
mkdir /rw
mount -t tmpfs tmpfs /rw
mkdir /rw/upper /rw/work
mount -t overlay overlay -o lowerdir=/base,upperdir=/rw/upper,workdir=/rw/work /guest
cd /guest
mount -o bind /proc proc
mount -o bind /sys sys
mount -o bind /dev dev
mount -t tmpfs tmpfs sys/class/remoteproc
mkdir sys/class/remoteproc/remoteproc0
echo slpi >sys/class/remoteproc/remoteproc0/name
ln -sf /proc/self/fd dev/fd
mkdir -p dev/shm dev/pts run/user/1000 tmp/.X11-unix home/steamos
mount -t tmpfs tmpfs dev/shm
mount -t tmpfs tmpfs home/steamos
mount -t devpts devpts dev/pts
chmod 1777 tmp tmp/.X11-unix dev/shm
cp -a /add/* .
chroot . /usr/bin/chown 1000:1000 /home/steamos /run/user/1000 /dev/uinput
chmod 700 run/user/1000
verified=run/user/1000/hand-manifest-verified
if [ -f run/hand_recovery.py ]; then
    [ ! -e "$verified" ] && [ ! -L "$verified" ] || exit 1
fi
chroot . /usr/bin/dbus-uuidgen >etc/machine-id
mkdir -p run/dbus
chroot . /usr/bin/dbus-daemon --system --fork --nopidfile
chroot . /usr/bin/env -i PATH=/usr/bin:/bin HOME=/home/steamos USER=steamos LOGNAME=steamos \
    LANG=C.UTF-8 XDG_RUNTIME_DIR=/run/user/1000 /usr/bin/setpriv --reuid=steamos \
    --regid=steamos --init-groups /usr/bin/dbus-run-session -- /run/session &
pid=$!
for i in $(seq 1 120); do
    kill -0 "$pid" 2>/dev/null || break
    if [ -e run/user/1000/ready ]; then
        if [ -f run/split-buttons ]; then
            for name in pm8941_resin gpio-keys; do
                count=0
                for node in /dev/input/event*; do
                    [ -c "$node" ] || continue
                    grep -qx "$name" "/sys/class/input/${node##*/}/device/name" || continue
                    chown 0:994 "$node"
                    chmod 660 "$node"
                    count=$((count+1))
                done
                [ "$count" = 1 ] || exit 1
            done
            touch run/split-ready
            break
        fi
        for node in /dev/input/event*; do
            if [ -c "$node" ] && grep -qx 'Fixture headset keys' "/sys/class/input/${node##*/}/device/name"; then
                chown 0:994 "$node"
                chmod 660 "$node"
                touch run/keys
            fi
        done
        break
    fi
    sleep .2
done
status=0
wait "$pid" || status=$?
if [ -f run/hand_recovery.py ]; then
    read -r elapsed rest </proc/uptime
    echo "HANDS session-status $status uptime-s $elapsed"
    if [ "$status" != 0 ] && [ -d "$verified" ] && [ ! -L "$verified" ]; then
        diagnostic=0
        chroot . /usr/bin/env -i PATH=/usr/bin:/bin HOME=/home/steamos \
            /usr/bin/setpriv --reuid=steamos --regid=steamos --init-groups \
            /usr/bin/timeout -k 2 90 python3 -IBu /run/hand_recovery.py \
            || diagnostic=$?
        echo "HANDS provisional-status $diagnostic"
    elif [ "$status" != 0 ]; then
        echo "HANDS provisional unavailable: unverified manifest"
    fi
fi
exit "$status"
