#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Exercise the installed script in an empty namespace. No host /dev or /sys.
set -euo pipefail
cd "$(dirname "$0")"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cp -a overlay/. "$root"
cd "$root"
unit=frico-pico4-persist.service
[[ etc/systemd/system/multi-user.target.wants/$unit -ef usr/lib/systemd/system/$unit ]]
grep -qx 'ExecStart=/usr/libexec/frico/pico4-persist' "usr/lib/systemd/system/$unit"
mkdir -p dev var/mnt/vendor/persist sys/class/block sys/bus/platform/devices usr/{bin,libexec/sm8250}
ln -s var/mnt mnt
dt=sys/firmware/devicetree/base
host=sys/devices/platform/soc@0/1d84000.ufshc
mkdir -p "$dt/soc@0/ufshc@1d84000" "$host"
printf 'pico,phoenix\0qcom,sm8250\0' > "$dt/compatible"
ln -s "/$host" sys/bus/platform/devices/1d84000.ufshc
ln -s "/$dt/soc@0/ufshc@1d84000" "$host/of_node"
partition() {
    local path=$1/block/$2
    mkdir -p "$path"
    echo 1 > "$path/partition"
    echo "PARTNAME=$3" > "$path/uevent"
    echo 8:1 > "$path/dev"
    ln -s "/$path" "sys/class/block/$2"
    touch "dev/$2"
}
partition sys/devices/external sdb1 persist
partition "$host" sda2 userdata
partition "$host" sda1 persist
cat > usr/bin/stat <<'EOF'
#!/usr/bin/bash
[[ $* == '-c %F %Hr:%Lr /dev/sda1' ]] || exit 1
echo 'block special file 8:1'
EOF
cat > usr/libexec/sm8250/persist <<'EOF'
#!/usr/bin/bash
[[ $(readlink /dev/block/by-name/persist) == /dev/sda1 ]] || exit 1
echo called > /called
EOF
cat > usr/bin/findmnt <<'EOF'
#!/usr/bin/bash
[[ -e /called ]] && echo "8:1 ext4 $FLAGS"
EOF
printf '#!/usr/bin/bash\nexit 1\n' > usr/bin/mountpoint
printf '#!/usr/bin/bash\nexit 0\n' > usr/bin/sleep
chmod +x usr/bin/* usr/libexec/sm8250/persist
box=(bwrap --unshare-all --die-with-parent --clearenv --bind "$root" /
     --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib64 --symlink usr/lib /lib)
for tool in bash mkdir ln readlink; do
    box+=(--ro-bind "/usr/bin/$tool" "/usr/bin/$tool")
done
run() {
    "${box[@]}" --setenv FLAGS "${1-ro,nodev,nosuid,noexec}" /usr/libexec/frico/pico4-persist
}
refuse() {
    rm -f called
    if run "$@"; then echo 'unexpected acceptance' >&2; exit 1; fi
    [[ ! -e called ]]
}
run
[[ -f called ]]
if run rw,nodev,noexec,nosuid; then exit 1; fi
ln -sfn /dev/sdb1 dev/block/by-name/persist
refuse
rm dev/block/by-name/persist
partition "$host" sda3 persist
refuse
rm sys/class/block/sda3
echo 8:2 > "$host/block/sda1/dev"
refuse
rm sys/class/block/sda1
refuse

base=usr/share/qcom/pico4
persist=var/mnt/vendor/persist
for i in 0 1 2 3; do
    camera=pvr/mav0/cam$i
    mkdir -p "$persist/$camera"
    echo synthetic > "$persist/$camera/sensor.yaml"
    [[ $base/calibration/$camera/sensor.yaml -ef $persist/$camera/sensor.yaml ]]
done
mkdir -p "$persist/sensors/registry/registry"
echo synthetic > "$persist/sensors/registry/sns_reg_version"
for name in registry sns_reg_version; do
    [[ $base/sensors/$name -ef $persist/sensors/registry/$name ]]
done

# Optionally exercise the production ARM64 sensor-root builder with this layout.
if [[ -n ${FRICO_DSP_RUNTIME_BIN:-} ]]; then
    soc=sys/kernel/debug/qcom_socinfo
    mkdir -p proc/device-tree "$soc" sys/devices/soc0 "$base/sensors/config" run
    cp "$dt/compatible" proc/device-tree/
    echo 8 > "$soc/hardware_platform"
    echo 0 > "$soc/hardware_platform_subtype"
    echo 65536 > "$soc/platform_version"
    echo 356 > sys/devices/soc0/soc_id
    echo 2.1 > sys/devices/soc0/revision
    echo '{}' > "$base/sensors/config/test.json"
    echo version=1 > "$base/sensors/sns_reg.conf"
    echo '{}' > "$persist/sensors/registry/registry/test.json"
    out=$root/run/pico4/sensors-root
    runner=()
    if [[ $(uname -m) == x86_64 ]]; then runner=(qemu-aarch64); fi
    "${runner[@]}" "$FRICO_DSP_RUNTIME_BIN" prepare-sensors-root --root "$root" --output "$out"
    for name in registry sns_reg_version config sns_reg.conf; do
        [[ -L $out/sensors/$name && $out/sensors/$name -ef $base/sensors/$name ]]
    done
fi
