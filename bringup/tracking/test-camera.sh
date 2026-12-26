#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Argument: overpressure/packages@a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "${1:?provide the pinned pico4-monado source directory}"/pico4_tcam.{c,h} "$work/"
cd "$work"
sha256sum -c <<'PINS'
723538607265c89266e50d5a301aabfcdf80b695088f0b73256364638bb83330  pico4_tcam.c
46147c0c7d2013e76e4168479651813f462a9ee89e0ba3606427576b24099443  pico4_tcam.h
PINS
cc -static -O2 -Wall -Wextra -Werror -I. "$here/test-camera.c" pico4_tcam.c -lm -o check

# The chroot contains only the production link, the probe and synthetic data.
# Subordinate IDs exercise traversal and read permissions without host accounts.
unshare --user --map-auto --map-root-user --mount --fork bash -eu -s "$here" <<'TEST'
umask 022
mkdir root
cp check root/
cp -a "$1/overlay/usr" root/
ln -s var/mnt root/mnt
base=root/var/mnt/vendor/persist/pvr/mav0
for i in 0 1 2 3; do
    mkdir -p "$base/cam$i"
    cat > "$base/cam$i/sensor.yaml" <<EOF
camera_model: omni
distortion_model: radtan
resolution: [640,480]
intrinsics: [1,400,400,320,240]
distortion_coefficients: [0,0,0,0]
T_BS:
  data: [1,0,0,0.0$i, 0,1,0,0, 0,0,1,0, 0,0,0,1]
EOF
done
check() {
    local result=0
    chroot --userspec=+1000:+1000 --groups=+1000 root /check || result=$?
    [[ $result == "$1" ]] || { echo "expected $1, got $result" >&2; exit 1; }
}
check 0
file=$base/cam3/sensor.yaml
chmod 0600 "$file"
check 10
chmod 0644 "$file"
chmod 0700 "$base"
check 10
chmod 0755 "$base"
mv "$file" original
check 11
sed '/data:/d' original > "$file"
check 12
sed 's/400,400/1000000,1000000/' original > "$file"
check 13
mv original "$file"
check 0
TEST
