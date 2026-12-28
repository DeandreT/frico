#!/usr/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
umask 077
ulimit -c 0
here=$(dirname "$(realpath "$0")")
kernel=${1:?kernel}
models=${2:?private family models}
sets=${3:?25 for acquisition or 350 for measurement}
[[ $sets == 25 || $sets == 350 ]]
[[ ! -e result.$sets ]]
if [[ $sets == 350 ]]; then test -f acquired; fi
python3 -IB "$here/score.py"
cal=tree/usr/share/qcom/pico4/calibration
mkdir -p "$cal/controllers"
install -m644 "$models"/{led-models,lever-arm}.json "$cal/controllers"
./native "$models" "$sets"
cp -r pvr "$cal/"
cp imu led tree/
chmod -R a+rX tree
(cd tree && find . -print0 | cpio -0 -o -H newc --owner=0:0) >initrd
timeout 200 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=multi -smp 4 -m 1536 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -kernel "$kernel" -initrd initrd \
    -append 'rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 quiet' >"result.$sets" 2>&1
python3 -IBu "$here/score.py" "result.$sets" "$models"
if [[ $sets == 25 ]]; then touch acquired; fi
