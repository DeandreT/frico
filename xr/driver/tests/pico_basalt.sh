#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run from an empty private scratch directory. No host device passthrough.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
kernel=$(realpath "${1:?Phoenix Image}")
frame=$(realpath "${2:?restored Frame root}")
providers=$(realpath "${3:?Frame providers}")
plugin=$(realpath "${4:?guarded frame-pico driver}")
sdk=$(realpath "${5:?OpenVR and PICO headers}")
board=$(realpath "${6:?board overlay}")
envfile=$(realpath "${7:?60-pico4-env.conf}")
mkdir tree
mkdir -p tree/{usr/lib,proc,run,dev/input,home,sys/class/remoteproc/remoteproc0,var/mnt/vendor/persist}
ln -s usr/lib tree/lib
ln -s var/mnt tree/mnt
touch tree/run/pico-test
echo slpi >tree/sys/class/remoteproc/remoteproc0/name
cp -a "$here/../../../bringup/tracking/overlay/usr/share" tree/usr/
install -Dm644 "$board/usr/lib/libbasalt.so" tree/lib/libbasalt.so
config=usr/share/pico4-basalt/pico4-vio.json
install -Dm644 "$board/$config" "tree/$config"
install -m644 "$plugin" tree/driver_monado.so
sha256sum -c <<EOF
77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a  tree/driver_monado.so
939dfe25991dbdc99bbe3e89a407452f0eb8c12c322e49978e037285268d0e3c  tree/lib/libbasalt.so
b3ede56a7d3e83a2e32734753eaeddba1deeceb0c2f0f8c5c84d829ffee64ae1  tree/$config
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  $sdk/openvr/openvr_driver.h
95e61d76603cb61e40f6ce73fb1fff716aa5dc0d8bbd586d849339e4913c2afc  $sdk/pico4-monado/pico4_ssc.h
57c1085d120c69b379f37a9ee56929ebee76091d03317aab21de740e0758ecab  $sdk/pico4-monado/pico4_station.h
EOF
grep '^Environment=' "$envfile" >tree/session.conf
diff -u - tree/session.conf <<EOF
Environment=XRT_COMPOSITOR_SCALE_PERCENTAGE=100
Environment=PICO4_FRAMES_AHEAD=1
Environment=PICO4_VSYNC_LEAD_US=5000
Environment=PICO4_LAZY_DEPTH_CLEAR=1
Environment=SDL_VIDEO_ALLOW_SCREENSAVER=1
Environment=PICO4_SLAM=1
Environment=PICO4_SLAM_BACKEND=basalt
Environment=PICO4_SLAM_VIO_CONFIG=/$config
Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so
EOF
# Same invented rig as bringup/tracking/test-camera.sh.
for i in 0 1 2 3; do
    dir=tree/invented/mav0/cam$i
    mkdir -p "$dir"
    cat >"$dir/sensor.yaml" <<EOF
camera_model: omni
distortion_model: radtan
resolution: [640,480]
intrinsics: [1,400,400,320,240]
distortion_coefficients: [0,0,0,0]
T_BS:
  data: [1,0,0,0.0$i, 0,1,0,0, 0,0,1,0, 0,0,0,1]
EOF
done
target=aarch64-linux-gnu.2.39
capture=()
sensor_flags=()
if [[ ${8:-} == motion || ${8:-} == aligned ]]; then
    echo "787136e02024254b355d1aae427799c206456307040ecc29d543962179364a96  $sdk/pico4-monado/pico4_cam.h" | sha256sum -c -
    rustc +nightly -Zthreads=4 -C link-arg=-fuse-ld=mold --edition=2024 -O "$here/camera_scene.rs" -o scene
    ./scene "$8"
    capture_flags=()
    if [[ $8 == aligned ]]; then capture_flags=(-DALIGNED); fi
    zig cc -target "$target" -O2 "${capture_flags[@]}" -I"$sdk/pico4-monado" -c "$here/camera_capture.c" -o capture.o
    capture=(capture.o)
    sensor_flags=(-Dpico4_ssc_read=unused_rotation_read)
fi
zig cc -target "$target" -O2 -I"$sdk/pico4-monado" "${sensor_flags[@]}" -c "$here/pico_sensors.c" -o sensors.o
zig c++ -target "$target" -O2 -std=c++17 -fno-exceptions -fno-rtti \
    -isystem "$sdk" -c "$here/pico_basalt.cpp" -o host.o
zig cc -target "$target" host.o sensors.o "${capture[@]}" -ldl -lm -lpthread -rdynamic -o tree/init
loader=$PWD/tree/lib/ld-linux-aarch64.so.1
install -m755 "$frame/usr/lib/ld-linux-aarch64.so.1" "$loader"
for elf in tree/init tree/driver_monado.so tree/lib/libbasalt.so; do
    qemu-aarch64 "$loader" --library-path "$frame/usr/lib:$providers/usr/lib" --list "$elf" >deps || {
        cat deps >&2
        exit 1
    }
    while read -r name arrow path rest; do
        if [[ $arrow == '=>' && $path == /* && $name != */* ]]; then cp -L "$path" "tree/lib/$name"; fi
    done <deps
done
chmod -R a+rX tree
(cd tree && find . -print0 | cpio -0 -o -H newc --owner=0:0) >initrd
timeout 100 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 \
    -accel tcg,thread=multi -smp 2 -m 1536 -nodefaults -no-user-config -no-reboot \
    -display none -monitor none -serial stdio -nic none -kernel "$kernel" -initrd initrd \
    -append 'rdinit=/init rootfstype=tmpfs console=ttyAMA0 panic=-1 quiet' >result
grep -E 'CASE |calibration in|Using VIO config|cameras failed|CLEANUP|END |HOST PASS' result
if [[ ${8:-} == aligned ]]; then
    exec python3 -IB "$here/camera_time.py"
fi
grep -q '^BASALT HOST PASS' result
if [[ ${8:-} == motion ]]; then
    exec python3 -IB "$here/camera_motion.py"
fi
python3 -IB - <<'PY'
from pathlib import Path

log = Path("result").read_text(errors="replace")
for name in ("no-calibration", "no-tuning", "no-camera"):
    case, end, _ = log.split(f"CASE {name}\n", 1)[1].partition(f"END {name} status=0\n")
    assert end and "CASE " not in case
    assert ("No usable camera calibration in " in case) == (name == "no-calibration")
    assert ("Using VIO config /usr/share/pico4-basalt/pico4-vio.json" in case) == (name == "no-camera")
    stages = [
        "VIT_SYSTEM_LIBRARY_PATH='/usr/lib/libbasalt.so'",
        "Basalt with cam_count=4",
        "SqrtKeypointVioEstimator initialized",
        "Tracking cameras failed to start:",
        "Finished VIOFilter",
        "SLAM: 0 frame sets",
    ]
    if name == "no-calibration":
        assert not any(marker in case for marker in stages)
    else:
        assert all(f"cam{i}: KB4 refit" in case for i in range(4))
        positions = [case.index(marker) for marker in stages]
        assert positions == sorted(positions)
    assert "Could not start the SLAM tracker" not in case
    assert "Stopping HMD pose update thread" in case
    assert "FIXTURE station close" in case and "FIXTURE SSC close" in case
    assert "CLEANUP valid=" in case
PY
