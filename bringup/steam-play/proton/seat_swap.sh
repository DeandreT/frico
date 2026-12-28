#!/bin/bash
# SPDX-License-Identifier: MIT
# Existing installed session only. Do not create an X server or a new login.
set -eu
umask 077
ulimit -c 0
cd "$HOME"
[[ $UID == 1000 && $HOME == /home/steamos && -f .swap730 && $DISPLAY == :1 ]]
[[ ! -v SteamGameId && ! -v SteamAppId && ! -v UMU_ID && ! -v WINEDLLOVERRIDES ]]
[[ ! -v PROTON_USE_WINED3D && ! -v FRICO_LOAD_ONLY ]]
if [[ ${1:-} != inner ]]; then
    grep -qxF linux,dummy-virt < <(tr '\0' '\n' </sys/firmware/devicetree/base/compatible)
    socket=${GAMESCOPE_WAYLAND_DISPLAY:?}
    [[ $socket == /* ]] || socket=$XDG_RUNTIME_DIR/$socket
    [[ -f /run/frico-proton-guest && ! -e compat && -S $socket ]]
    mkdir compat
    export STEAM_COMPAT_DATA_PATH=$HOME/compat STEAM_COMPAT_INSTALL_PATH=$HOME
    export STEAM_COMPAT_CLIENT_INSTALL_PATH=$HOME/.local/share/Steam
    export PROTONFIXES_DISABLE=1 PROTON_NO_FSYNC=1 PROTON_USE_XALIA=0
    export LIBGL_ALWAYS_SOFTWARE=true
    export WINEDEBUG=-all,err+all,+timestamp,+loaddll
    exec python3 -Bu seat_swap.py
fi
event() {
    python3 -B -c 'import sys,time; print(round(time.monotonic(), 3), *sys.argv[1:])' "$@" >&2
}
stage() {
    local name=$1 status=0
    shift
    event "$name-START"
    "$@" || status=$?
    event "$name-RETURN" "$status"
    return "$status"
}
trap 'event INNER-RETURN "$?"' EXIT
. /usr/lib/os-release
[[ $ID:$VERSION_ID:$EUID == steamrt:4:1000 && $VARIANT_ID == com.valvesoftware.steamruntime.platform-arm64-steamrt4 ]]
[[ $BUILD_ID == 4.0.20261110.268882 && $(readlink /proc/self/ns/mnt) != "$2" ]]
event CONTAINER "$VARIANT_ID" "$BUILD_ID"
timeout -k 5 12 python3 - <<'PY'
import ctypes as c
x = c.CDLL("libX11.so.6")
x.XOpenDisplay.restype = c.c_void_p
d = c.c_void_p(x.XOpenDisplay(None))
if not d or (x.XDisplayWidth(d, 0), x.XDisplayHeight(d, 0)) != (800, 600):
    raise SystemExit("SteamRT game display unavailable or wrong size")
print("SteamRT game display 800x600")
PY
p=$HOME/UMU-Proton-11.0-2e-aarch64
echo "196712088843f8b29e8d5c73f68df509aa414213d5cc030590613ba1b381674e  $p/proton" | sha256sum -c -
for dep in libedit.so.0 libSPIRV-Tools.so libxcb-keysyms.so.1; do
    if [[ -f /run/host/usr/lib/$dep ]]; then ln -s "/run/host/usr/lib/$dep" sw/; fi
done
export LD_LIBRARY_PATH="$HOME/sw${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LIBGL_DRIVERS_PATH="$HOME/sw" LP_NUM_THREADS=2
sed "s|/usr/lib/libvulkan_lvp.so|$HOME/sw/libvulkan_lvp.so|" sw/lvp_icd.aarch64.json >lvp.json
export VK_DRIVER_FILES="$HOME/lvp.json" VK_ICD_FILENAMES="$HOME/lvp.json"
env | grep -E '^(ENABLE_GAMESCOPE_WSI|DISABLE_GAMESCOPE_WSI|DXVK_HDR|ENABLE_HDR_WSI|GAMESCOPE_WAYLAND_DISPLAY|DISPLAY)=' || :
[[ -d compat && ! -L compat ]]
contents=$(ls -A compat)
[[ -z $contents ]]
bootstrap() {
    timeout --verbose -k 5 300 "$p/proton" getcompatpath "$HOME/swap12.exe" 2>bootstrap.log
}
path=$(stage BOOTSTRAP bootstrap)
[[ ${path%$'\r'} == 'Z:\home\steamos\swap12.exe' ]]
export WINEPREFIX="$HOME/compat/pfx"
stage BOOTSTRAP-DRAIN timeout --verbose -k 5 75 "$p/files/bin-arm64/wineserver" -w
echo BOOTSTRAP-DRAINED
export VKD3D_DEBUG=info WINEDEBUG="$WINEDEBUG,+explorer,+steam,+process"
rc=0
stage APPLICATION timeout --verbose -k 5 1010 python3 -Bu seat_swap.py "$p" "${path%$'\r'}" || rc=$?
if stage APPLICATION-DRAIN timeout --verbose -k 5 120 "$p/files/bin-arm64/wineserver" -w; then
    echo D3D12-DRAINED
else
    drain=$?
    echo D3D12-DRAIN-FAILED
    if (( ! rc )); then rc=$drain; fi
fi
grep -Ei 'Loaded .*\\(steam|swap12)\.exe|exit_code .*process_exiting 1|PRESENT fence|desktop message loop' readback.log || :
grep -Ei 'llvmpipe|vkd3d-proton - build|swapchain.*(format|color|present)|gamescope.wsi|err:|failed:' readback.log | tail -60 || :
if (( ! rc )); then touch .inner-ok; fi
exit "$rc"
