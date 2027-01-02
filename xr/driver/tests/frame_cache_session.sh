# SPDX-License-Identifier: MIT
# Sourced by the virtual guest's PID 1 with errexit enabled.
cache_prepare() {
    mkdir run/frame-transfer
    mount -t ext4 -o nosuid,nodev,noexec /dev/vda run/frame-transfer
    chmod 700 run/frame-transfer
    chroot . /usr/bin/python3 -IB /run/frame_cache_guest.py restore "$arm" "$expected"
    echo "FRAME-CACHE begin $arm $expected"
}

cache_session() {
    session=0
    chroot . /run/start-session || session=$?
    echo "FRAME-CACHE session $arm $session"
    # Only normal completion or the selector's ordinary failure can come
    # from a drained session. Reject launcher/reaper errors and signals.
    cleanup=1
    case "$session" in
        0|1)
            cleanup=0
            chroot . /usr/bin/python3 -IB /run/frame_cache_guest.py finish "$arm" "$expected" || cleanup=$?
            ;;
    esac
    unmount=0
    umount run/frame-transfer || unmount=$?
    echo "FRAME-CACHE cleanup $arm $cleanup $unmount"
    if [ "$cleanup" = 0 ] && [ "$unmount" = 0 ]; then
        echo "FRAME-CACHE end $arm"
    fi
    if [ "$session" != 0 ]; then exit "$session"; fi
    if [ "$cleanup" != 0 ]; then exit "$cleanup"; fi
    exit "$unmount"
}
