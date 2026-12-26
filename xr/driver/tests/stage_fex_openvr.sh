#!/bin/bash
# SPDX-License-Identifier: MIT
# Stage only in a fresh, private server-only fixture, never a mounted system.
set -euo pipefail
[[ $# == 3 && $EUID != 0 ]] || exit 2
here=$(dirname "$(realpath "$0")")
inputs=$(realpath "$1")
tools=$(realpath "$2")
app=$(realpath "$3")
board=$inputs/board
[[ -f $inputs/rootfs-A && -d $board && ! -L $board ]]
[[ ! -e $inputs/probe && ! -e $board/run/fex-openvr && ! -e $board/usr/bin/FEX ]]
[[ ! -e $board/usr/bin/FEXServer && ! -e $board/usr/local/bin/frico-fex ]]
echo "238192365ff172041fca1edee75612438bef648947ed47a9e55fa816215532e8  $board/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so" | sha256sum -c -
(
    cd "$tools"
    sha256sum -c - <<'EOF'
5893ce10b9c0ef3cb5eed08ad6066fa329df4c70624c248435a7ec6e9edabfac  FEX
19037cb0e98f26db4870cb0bb8304465ca3bc307e93b56d0432f3c4194238ed1  FEXServer
EOF
)
# Use the local Arch x86-64 libraries after package verification. Only the
# positive root supplies libglvnd and libuuid for the runtime-loaded client.
cd /usr/lib
base=(ld-linux-x86-64.so.2 libc.so.6 libm.so.6 librt.so.1 libdl.so.2 libpthread.so.0
      libX11.so.6 libxcb.so.1 libXau.so.6 libXdmcp.so.6 libgcc_s.so.1 libstdc++.so.6)
mkdir -m755 "$board"/{rootfs,without-gl}
for root in "$board"/{rootfs,without-gl}; do
    install -d -m755 "$root/usr/lib"
    install -m755 "${base[@]}" "$root/usr/lib/"
    ln -s usr/lib "$root/lib"
    ln -s usr/lib "$root/lib64"
done
install -m755 libGL.so.1 libEGL.so.1 libGLX.so.0 libGLdispatch.so.0 libuuid.so.1 "$board/rootfs/usr/lib/"
install -Dm755 "$tools/FEX" "$board/usr/bin/FEX"
install -Dm755 "$tools/FEXServer" "$board/usr/bin/FEXServer"
install -d -m755 "$board/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks"
install -Dm755 "$here/../../../bringup/steam-play/overlay/usr/local/bin/frico-fex" "$board/usr/local/bin/frico-fex"
install -Dm755 "$app" "$board/run/fex-openvr"
install -m755 "$here/fex_openvr.sh" "$inputs/probe"
# Specialize private copies only. SteamVR can rename its main thread
# before the first pgrep, while argv[0] stays the selected executable.
mkdir -m700 "$inputs/transport"
cp "$here/frame_kms_init.sh" "$inputs/transport/"
sed 's/"max",/"cortex-a76",/' "$here/frame_kms_guest.py" > "$inputs/transport/guest.py"
sed 's@pgrep -x vrserver@pgrep -fx /opt/steamvr/bin/linuxarm64/vrserver@g' \
    "$here/frame_kms_session.sh" > "$inputs/transport/frame_kms_session.sh"
