#!/usr/bin/busybox sh
# SPDX-License-Identifier: MIT
# Runs as PID 1 in the trusted initramfs. Neither layer supplies commands.
export PATH=/usr/bin LC_ALL=C
BB=/usr/bin/busybox
lower=/work/system
target=/work/target
merged=/work/merged
lower_mounted=0
target_mounted=0
merged_mounted=0
leaves=0
shared=0
IFS=' ' read -r nonce fixture < /compose-options

finish() {
    result=$1
    if [ "$merged_mounted" = 1 ]; then
        "$BB" umount "$merged" 2>/dev/null || result=unmount
    fi
    if [ "$target_mounted" = 1 ]; then
        "$BB" umount "$target" 2>/dev/null || result=unmount
    fi
    if [ "$lower_mounted" = 1 ]; then
        "$BB" umount "$lower" 2>/dev/null || result=unmount
    fi
    if [ "$result" = pass ]; then
        echo "FRICO_COMPOSE $nonce pass $leaves $shared $fixture"
    else
        echo "FRICO_COMPOSE $nonce fail $result"
    fi
    echo "FRICO_COMPOSE $nonce shutdown"
    "$BB" poweroff -f -n
    # If poweroff fails, the host must time out rather than mistake PID 1 exiting for success.
    while :; do "$BB" sleep 60; done
}

"$BB" mount -t devtmpfs devtmpfs /dev 2>/dev/null || finish setup
"$BB" mount -t proc proc /proc 2>/dev/null || finish setup
"$BB" mount -t sysfs sysfs /sys 2>/dev/null || finish setup
"$BB" mount -t tmpfs -o size=4m,nosuid,nodev,noexec tmpfs /work 2>/dev/null || finish setup
"$BB" mkdir "$lower" "$target" "$merged" || finish setup

tries=0
while [ ! -b /dev/nvme0n1 ] && [ "$tries" -lt 80 ]; do
    "$BB" usleep 100000
    tries=$((tries + 1))
done
[ -b /dev/nvme0n1 ] || finish disk
# A read-only QEMU block backend need not advertise the Linux block RO bit over
# NVMe. Set it on the emulated guest namespace as an additional restriction.
"$BB" blockdev --setro /dev/nvme0n1 2>/dev/null || finish guest_block_read_only
IFS= read -r disk_ro < /sys/block/nvme0n1/ro || finish guest_block_read_only
[ "$disk_ro" = 1 ] || finish guest_block_read_only
"$BB" mount -t ext4 -o ro,noload,nosuid,nodev,noexec /dev/nvme0n1 "$lower" 2>/dev/null ||
    finish lower_mount
lower_mounted=1
"$BB" mount --bind /target "$target" 2>/dev/null || finish setup
target_mounted=1
"$BB" mount -o remount,bind,ro,nosuid,nodev,noexec /target "$target" 2>/dev/null || finish setup

tab=$(printf '\t')
# The trusted index lists all parents in ancestor-first order. A symlink or
# non-directory parent must fail before any descendant lookup can follow it.
while IFS="$tab" read -r kind mode expected relative; do
    item=$lower/$relative
    if [ "$kind" = dir ]; then
        [ ! -L "$item" ] || finish symlink_ancestor
        if [ -e "$item" ] && [ ! -d "$item" ]; then
            finish structure
        fi
    elif [ -L "$item" ] || [ -e "$item" ]; then
        finish leaf_overlap
    fi
done < /target-index

# Overlay interprets some lower objects as whiteouts, redirects or opaque dirs.
# Refuse control xattrs and special inodes anywhere on this system-only lower.
"$BB" find "$lower" -xdev ! -type d ! -type f ! -type l -print -quit \
    > /work/unsupported 2>/dev/null || finish unsupported_lower
[ ! -s /work/unsupported ] || finish unsupported_lower
/usr/bin/getfattr -h -R -P -m '^(trusted|user)\.overlay\.' -- "$lower" \
    > /work/unsupported 2>/dev/null || finish unsupported_lower
[ ! -s /work/unsupported ] || finish unsupported_lower

"$BB" mount -t overlay -o "ro,nosuid,nodev,noexec,lowerdir=$lower:$target" overlay "$merged" 2>/dev/null ||
    finish overlay_mount
merged_mounted=1

# Validate both VFS restrictions and the kernel's recorded lower-only topology.
"$BB" awk -v system_mount="$lower" -v target="$target" -v merged="$merged" '
    $5 == system_mount || $5 == target || $5 == merged {
        vfs="," $6 ","
        if (vfs !~ /,ro,/ || vfs !~ /,nodev,/ || vfs !~ /,nosuid,/ || vfs !~ /,noexec,/) exit 1
        for (i=7; i<=NF && $i!="-"; i++) {}
        opts="," $(i+3) ","
        if ($5==system_mount && $(i+1)=="ext4" && $(i+2)=="/dev/nvme0n1" &&
            opts ~ /,(norecovery|noload),/) a++
        if ($5==target) b++
        if ($5==merged && $(i+1)=="overlay" &&
            index(opts, ",lowerdir=" system_mount ":" target ",") &&
            opts !~ /,(upperdir|workdir)=/) c++
    }
    END { if (a!=1 || b!=1 || c!=1) exit 1 }
' /proc/self/mountinfo || finish mount_contract

same_directory() {
    left=$("$BB" stat -c '%a:%u:%g' "$1" 2>/dev/null) || return 1
    right=$("$BB" stat -c '%a:%u:%g' "$2" 2>/dev/null) || return 1
    [ "$left" = "$right" ]
}

same_directory "$lower" "$merged" || finish system_metadata
shared=1
while IFS="$tab" read -r kind mode expected relative; do
    item=$merged/$relative
    case "$kind" in
        dir)
            [ ! -L "$item" ] && [ -d "$item" ] || finish target_mismatch
            if [ -d "$lower/$relative" ]; then
                same_directory "$lower/$relative" "$item" || finish system_metadata
                shared=$((shared + 1))
                continue
            fi
            ;;
        file)
            [ ! -L "$item" ] && [ -f "$item" ] || finish target_mismatch
            actual=$("$BB" sha256sum < "$item" 2>/dev/null) || finish target_mismatch
            [ "${actual%% *}" = "$expected" ] || finish target_mismatch
            leaves=$((leaves + 1))
            ;;
        symlink)
            [ -L "$item" ] || finish target_mismatch
            actual=$("$BB" readlink "$item" 2>/dev/null) || finish target_mismatch
            [ "$actual" = "$expected" ] || finish target_mismatch
            leaves=$((leaves + 1))
            ;;
        *) finish target_mismatch ;;
    esac
    actual_mode=$("$BB" stat -c '%a' "$item" 2>/dev/null) || finish target_mismatch
    [ "$actual_mode" = "$mode" ] || finish target_mismatch
done < /target-index

for tree in "$lower" "$merged"; do
    probe=$tree/.frico-compose-write-check
    [ ! -e "$probe" ] && [ ! -L "$probe" ] || finish write_probe
    if error=$("$BB" mkdir "$probe" 2>&1); then
        finish write_probe
    fi
    case "$error" in
        *"Read-only file system") ;;
        *) finish write_probe ;;
    esac
done

fixture_attrs() (
    cd "$1" || exit 1
    /usr/bin/getfattr -h -d -m - -e hex -- usr usr/frico-fixture/data 2>/dev/null
)

fixture_structure() (
    cd "$1" || exit 1
    for dir in usr usr/frico-fixture; do
        [ ! -L "$dir" ] && [ -d "$dir" ] || exit 1
    done
    cd usr/frico-fixture || exit 1
    for file in data hard; do
        [ ! -L "$file" ] && [ -f "$file" ] || exit 1
    done
    [ -L link ] && [ "$("$BB" readlink link)" = data ] &&
        [ "$("$BB" stat -c '%a' link)" = 777 ] || exit 1
    [ "$("$BB" stat -c '%a:%u:%g' ..)" = 751:123:456 ] || exit 1
    [ "$("$BB" stat -c '%a:%u:%g:%h' data)" = 640:123:456:2 ] || exit 1
    first=$("$BB" stat -c '%d:%i' data) && second=$("$BB" stat -c '%d:%i' hard) &&
        [ "$first" = "$second" ]
)

if [ "$fixture" = 1 ]; then
    fixture_structure "$lower" && fixture_structure "$merged" || finish fixture_metadata
    fixture_attrs "$lower" > /work/lower.attrs || finish fixture_metadata
    fixture_attrs "$merged" > /work/merged.attrs || finish fixture_metadata
    "$BB" cmp -s /work/lower.attrs /work/merged.attrs || finish fixture_metadata
    "$BB" awk '
        /^# file: usr$/ { directory=1; next }
        /^# file: usr\/frico-fixture\/data$/ { directory=0; next }
        directory && /^system\.posix_acl_access=0x0200000001000700ffffffff020005002909000004000400ffffffff080001002a09000010000500ffffffff20000100ffffffff$/ { access=1 }
        directory && /^system\.posix_acl_default=0x0200000001000700ffffffff020005002909000004000400ffffffff080004002a09000010000500ffffffff20000000ffffffff$/ { default_acl=1 }
        directory && /^user\.frico=0x667269636f2d666978747572653a7573720001$/ { dx=1 }
        !directory && /^user\.frico=0x667269636f2d666978747572653a646174610002$/ { fx=1 }
        !directory && /^security\.capability=0x0000000200000000000000000000000000000000$/ { cap=1 }
        END { if (!(access && default_acl && dx && fx && cap)) exit 1 }
    ' /work/lower.attrs || finish fixture_metadata
    printf '%s\n' 'Frico guest compose synthetic fixture' |
        "$BB" cmp -s "$lower/usr/frico-fixture/data" - || finish fixture_metadata
    "$BB" cmp -s "$lower/usr/frico-fixture/data" "$merged/usr/frico-fixture/data" || finish fixture_metadata
fi

finish pass
