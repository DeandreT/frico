#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Separate from --mode full: stock SIMULATED activation remains unsafe.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../..")
kernel=$(realpath "${1:?Phoenix Image}")
packages=$(realpath "${2:?31 FOSS package archives}")
sdk=$(realpath "${3:?public openvr/openvr_driver.h and pico4_ssc.h, pico4_station.h}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
sha256sum -c <<EOF
0a8024d8bec4719f307618d3ea1e2e97e5c6ff01734499c12abc1b87320175dc  $kernel
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  $sdk/openvr/openvr_driver.h
95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  $sdk/pico4_ssc.h
57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  $sdk/pico4_station.h
EOF
PYTHONPATH="$repo/xr/driver:$repo/src:$repo/system/src:$repo/vm" python3 -B - "$packages" <<'PY'
from pathlib import Path
import sys
from frico_xr_driver.smoke import load_manifest, stage_verified_sysroot

manifest = load_manifest()
assert len(manifest.packages) == 31
report = stage_verified_sysroot(manifest, Path(sys.argv[1]), Path("tree"))
assert report["verified_elf_members_count"] == 51
PY
echo '7087f20389855e2d1f7cefde119acef7c74ea3f0389f3a9c61a9076248029906  tree/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so' | sha256sum -c -
ln -s usr/lib tree/lib
mkdir -p tree/{proc,home,dev/input,run,sys/class/remoteproc/remoteproc0}
touch tree/run/pico-test
echo slpi >tree/sys/class/remoteproc/remoteproc0/name
target=aarch64-linux-gnu.2.34
zig cc -target "$target" -O2 -I"$sdk" -c "$here/pico_sensors.c" -o sensors.o
zig c++ -target "$target" -O2 -std=c++17 -fno-exceptions -fno-rtti \
    -isystem "$sdk" -c "$here/stock_pico.cpp" -o host.o
zig cc -target "$target" host.o sensors.o -ldl -lm -lpthread -rdynamic -o tree/init
chmod -R a+rX tree
(cd tree && find . -print0 | cpio -0 -o -H newc --owner=0:0) >initrd
timeout 75 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=multi -smp 2 -m 1024 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -kernel "$kernel" -initrd initrd \
    -append 'rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 quiet' | tee result
for marker in 'Init=105 registrations=0' 'END missing-settings status=0' \
    'FIXTURE SSC found ble_mcu' 'FIXTURE station open' 'Init=0 registrations=3' \
    'FIXTURE SSC close' 'FIXTURE station close' 'END stock-pico status=0' 'STOCK PICO PASS'; do
    grep -Fq "$marker" result
done
