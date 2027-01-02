#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# PID 1 for the disposable QEMU guest only. The recovery stays read-only.
[ "$$" = 1 ] && [ -f /frico-virt-initrd ] || exit 1
export PATH=/bin
busybox mount -t proc proc /proc || exit 1
busybox --install -s /bin
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1 </dev/null
trap 'echo "FRAME finish $?"; poweroff -f' EXIT
set -e
date -s "@$(cat /epoch)"
ip link set lo up
for m in /modules/*; do insmod "$m"; done
sleep 1
echo "FRAME-NVME-RO $(cat /sys/block/nvme0n1/ro)"
if [ -f /pico_game_actions.json ] || [ -f /selection.py ]; then
    tr '\000' '\n' </sys/firmware/devicetree/base/compatible | grep -qx linux,dummy-virt
else
    grep -qx connected /sys/class/drm/card0-Virtual-1/status
fi
# QEMU enforces readonly=on on the backing file. NVMe namespace flags
# need not mirror that host setting. Check the guest mount independently.
mount -t btrfs -o ro,rescue=nologreplay /dev/nvme0n1 /base
grep -q ' /base btrfs ro,' /proc/mounts
mkdir /rw
mount -t tmpfs tmpfs /rw
mkdir /rw/upper /rw/work
mount -t overlay overlay -o lowerdir=/base,upperdir=/rw/upper,workdir=/rw/work /guest
cd /guest
mount -o bind /proc proc
mount -o bind /sys sys
mount -o bind /dev dev
ln -sf /proc/self/fd dev/fd
ln -sf /proc/self/fd/0 dev/stdin
ln -sf /proc/self/fd/1 dev/stdout
ln -sf /proc/self/fd/2 dev/stderr
mkdir -p dev/shm dev/pts run/user/1000 tmp/.X11-unix home/steamos
mount -t tmpfs tmpfs dev/shm
if [ -f /steamrt ]; then
    mount -t ext4 -o nosuid,nodev /dev/vda home/steamos
    touch run/steamrt
    if [ -f /wmr_actions.json ]; then cp /wmr_actions.json /wmr_bindings.json run/; fi
else
    mount -t tmpfs tmpfs home/steamos
fi
mount -t devpts devpts dev/pts
chmod 1777 tmp tmp/.X11-unix dev/shm
if [ ! -f /multi-client ]; then
    cp /session /reap run/
    if [ ! -f /selection.py ]; then cp /probe run/; fi
fi
touch run/frico-display-guest
if [ -f /pico_game_actions.json ] || [ -f /selection.py ]; then
    # Same synthetic sensor discovery boundary as pico_server_init.sh.
    mkdir -p run/remoteproc/remoteproc0
    echo slpi >run/remoteproc/remoteproc0/name
    mount -o bind run/remoteproc sys/class/remoteproc
    touch run/pico-test
fi
if [ -f /pico_game_actions.json ]; then
    cp /pico_game_actions.json /pico_game_bindings.json run/
    if [ -f /pico-haptics ]; then touch run/pico-haptics; fi
else
    cp /lvp.json run/
    cp /extra/* usr/lib/
    if [ ! -f /multi-client ]; then
        mv usr/lib/swrast_dri.so usr/lib/dri/
        ln -sfn swrast_dri.so usr/lib/dri/zink_dri.so
    fi
    chroot . /usr/bin/chown 1000:1000 /dev/dri/card0 /dev/dri/renderD128
fi
if [ ! -f /multi-client ]; then cp -a /board/* ./; fi
if [ -f /cache-arm ]; then
    arm=$(cat /cache-arm)
    mkdir /carry
    mount -t ext4 -o nosuid,nodev,noexec /dev/vda /carry
    # Both arms use tmpfs while the compositor runs. Only the shader directory
    # crosses boots; the second set of links identifies surviving cold files.
    case "$arm" in
        cold) mkdir run/frame-cache ;;
        warm)
            cp -a /carry/cache run/frame-cache
            chroot . /usr/bin/cp -al /run/frame-cache /run/frame-seed
            ;;
        *) exit 1 ;;
    esac
    chroot . /usr/bin/chown 1000:1000 /run/frame-cache
    echo "FRAME-CACHE begin $arm"
fi
chroot . /usr/bin/chown 1000:1000 /home/steamos /run/user/1000
if [ -f /server-only ]; then touch run/server-only; else touch run/scanout; fi
chroot . /usr/bin/chmod 700 /run/user/1000
if [ -f /selection.py ]; then
    cp /selection.py run/
    if [ -f /trace-display ]; then
        cp /bootstrap.py run/
        touch run/trace-display
    fi
    rm -f run/scanout
    touch run/direct-compositor
elif [ -x /direct ]; then
    cp /direct run/direct
    set --
    if [ -f /multi-client ]; then set -- --multi-client; fi
    chroot . /usr/bin/env -i PATH=/usr/bin:/bin HOME=/home/steamos XDG_RUNTIME_DIR=/run/user/1000 \
        VK_DRIVER_FILES=/run/lvp.json LP_NUM_THREADS=2 \
        /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups \
        /usr/bin/timeout -k 2 75 /run/direct "$@"
    if [ -f /direct-only ] || [ -f /multi-client ]; then exit 0; fi
    rm -f run/scanout
    touch run/direct-compositor
fi
chroot . /usr/bin/dbus-uuidgen >etc/machine-id
mkdir -p run/dbus
chroot . /usr/bin/dbus-daemon --system --fork --nopidfile
cat >etc/X11/frico.conf <<'EOF'
Section "ServerFlags"
    Option "AutoAddDevices" "false"
    Option "AutoAddGPU" "false"
    Option "AllowMouseOpenFail" "true"
EndSection
Section "Device"
    Identifier "virtio"
    Driver "modesetting"
    Option "kmsdev" "/dev/dri/card0"
    Option "AccelMethod" "none"
    Option "ShadowFB" "true"
EndSection
EOF
chroot . /bin/bash -ec '
export XAUTHORITY=/run/user/1000/auth
touch "$XAUTHORITY"
xauth add :0 . "$(mcookie)"
chown 1000:1000 "$XAUTHORITY"
chmod 600 "$XAUTHORITY"
if [[ -f /run/direct-compositor || -f /run/pico_game_actions.json ]]; then
    exec /usr/bin/Xvfb :0 -auth "$XAUTHORITY" -nolisten tcp -noreset -screen 0 1280x800x24
fi
exec /usr/lib/Xorg :0 -config /etc/X11/frico.conf -auth "$XAUTHORITY" -nolisten tcp -noreset -novtswitch -sharevts vt7 -logfile /run/xorg.log
' >run/xout 2>&1 &
xp=$!
for n in $(seq 1 25); do
    if chroot . /usr/bin/env DISPLAY=:0 XAUTHORITY=/run/user/1000/auth /usr/bin/xdpyinfo >/dev/null 2>&1; then break; fi
    kill -0 "$xp" 2>/dev/null || break
    sleep 1
done
cat >run/start-session <<'EOF'
#!/bin/bash
set -e
if [[ $$ == 1 ]]; then
    trap 'rc=$?; sync; echo "FRAME finish $rc"; /usr/bin/busybox poweroff -f' EXIT
fi
/usr/bin/env -i PATH=/usr/bin:/bin HOME=/home/steamos USER=steamos LOGNAME=steamos LANG=C.UTF-8 \
    XDG_RUNTIME_DIR=/run/user/1000 /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups \
    /usr/bin/dbus-run-session -- /run/reap
EOF
chmod 755 run/start-session
# Pressure-vessel creates a user namespace, which Linux disallows in a chroot.
if [ -f /steamrt ]; then
    exec busybox switch_root /guest /run/start-session
fi
chroot . /run/start-session
if [ -f /cache-arm ]; then
    if [ "$arm" = cold ]; then
        test -d run/frame-cache/mesa_shader_cache
        cp -a run/frame-cache /carry/cache
    fi
    umount /carry
    echo "FRAME-CACHE end $arm"
fi
