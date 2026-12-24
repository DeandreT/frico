#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Runs only inside the private QEMU guest as the service's DynamicUser.
set -eu
export PATH=/usr/bin:/bin
run=/run/frico-native-xr

pid=
reap_service() {
    local status=0 i forced=0
    if [[ -z "$pid" ]]; then
        return
    fi
    kill -TERM "$pid" 2>/dev/null || :
    for i in {1..20}; do
        kill -0 "$pid" 2>/dev/null || break
        sleep .1
    done
    if kill -0 "$pid" 2>/dev/null; then
        forced=1
        kill -KILL "$pid" 2>/dev/null || :
    fi
    wait "$pid" || status=$?
    pid=
    if [[ "$forced" != 0 || ( "$status" != 0 && "$status" != 143 ) ]]; then
        echo "FRICO_GUEST_XR_SERVICE_EXIT status=$status forced=$forced" >&2
        return 1
    fi
}

prove_runtime_maps() {
    local address access offset dev inode path line
    local -A service_paths=() client_paths=()
    while read -r address access offset dev inode path; do
        if [[ "$access" == *x* && "$path" == /* ]]; then
            service_paths["$path"]=1
        fi
    done <"/proc/$pid/maps"
    while IFS= read -r line; do
        case "$line" in
            *'calling init: '*libopenxr_loader.so.1|*'calling init: '*libopenxr_monado.so|\
            *'calling init: '*libvulkan.so.1|*'calling init: '*libvulkan_lvp.so)
                path="$(readlink -e "${line##*calling init: }")"
                client_paths["$path"]=1
                ;;
        esac
    done <client.stderr
    for path in /usr/lib/libvulkan.so.1.4.328 "$run/lib/libvulkan_lvp.so" "$run/lib/libLLVM.so.21.1"; do
        [[ "${service_paths[$path]:-0}" == 1 ]] || return 1
    done
    for path in /usr/lib/libopenxr_loader.so.1.1.53 /usr/lib/libopenxr_monado.so \
        /usr/lib/libvulkan.so.1.4.328 "$run/lib/libvulkan_lvp.so"; do
        [[ "${client_paths[$path]:-0}" == 1 ]] || return 1
    done
    echo FRICO_GUEST_XR_MAPPED_RUNTIME_OK
}

run_case() (
    name="$1"
    # A fresh mode-0700 XDG directory and FIFO for every case; no system socket activation.
    cd -P "$(mktemp -d "$RUNTIME_DIRECTORY/case.XXXXXXXX")"
    test "$(stat -c '%u:%a' "$PWD")" = "$uid:700"
    mkdir data config cache layers
    : >service.log
    : >client.stderr
    : >client.json
    trap 'reap_service; if [[ -s service.log ]]; then head -c 12000 service.log; fi' EXIT
    icd="$run/lvp_icd.aarch64.json"
    if [[ "$name" == stereo_negative_no_icd ]]; then
        # Do not unset the driver override: that would rediscover disk Turnip.
        icd="$run/absent-icd.json"
        test ! -e "$icd"
    fi
    common=(/usr/bin/env -i "PATH=$PATH" "HOME=$PWD" "XDG_RUNTIME_DIR=$PWD"
        "XDG_CACHE_HOME=$PWD/cache" "XDG_CONFIG_HOME=$PWD/config"
        "XDG_CONFIG_DIRS=$PWD/config" "XDG_DATA_HOME=$PWD/data" "XDG_DATA_DIRS=$PWD/data"
        "XR_API_LAYER_PATH=$PWD/layers" XR_RUNTIME_JSON=/usr/share/openxr/1/openxr_monado.json
        "LD_LIBRARY_PATH=$run/lib" "VK_DRIVER_FILES=$icd" "VK_ICD_FILENAMES=$icd"
        'VK_LOADER_LAYERS_DISABLE=~all~' DISABLE_GAMESCOPE_WSI=1
        VK_LOADER_DEBUG=error,warn MESA_SHADER_CACHE_DISABLE=true LP_NUM_THREADS=2
        SIMULATED_ENABLE=1 SIMULATED_LEFT=simple SIMULATED_RIGHT=simple XRT_COMPOSITOR_NULL=1)
    ready=0
    test ! -e monado_comp_ipc
    if [[ "$name" != stereo_negative_no_service ]]; then
        # Native Monado registers stdin with epoll. Keep an idle pipe open;
        # /dev/null fails startup with XRT_ERROR_IPC_MAINLOOP_FAILED_TO_INIT.
        mkfifo -m 0600 service.stdin
        exec 9<>service.stdin
        "${common[@]}" /usr/bin/monado-service <&9 9>&- >service.log 2>&1 &
        pid=$!
        for i in {1..100}; do
            kill -0 "$pid"
            [[ ! -S monado_comp_ipc ]] || break
            sleep .1
        done
        test -S monado_comp_ipc
        test "$(stat -c %u monado_comp_ipc)" = "$uid"
        test "$(readlink "/proc/$pid/exe")" = /usr/bin/monado-service
        ready=1
        sleep .1
    fi
    client=( "$run/bin/frico-xr-stereo-frame" --mode render --frames 2 )
    if [[ "$name" != stereo_negative_software_gpu_rejected ]]; then
        client+=(--allow-software-gpu)
    fi
    debug=()
    if [[ "$name" == stereo_vulkan_render ]]; then
        debug=(LD_DEBUG=libs,files)
    fi
    rc=0
    timeout --kill-after=2s 15s "${common[@]}" "${debug[@]}" "${client[@]}" \
        9>&- >client.json 2>client.stderr || rc=$?
    if [[ "$name" == stereo_vulkan_render && "$rc" == 0 ]]; then
        prove_runtime_maps
    fi
    reap_service
    trap - EXIT
    printf 'FRICO_GUEST_XR_BEGIN %s %s %s\n' "$name" "$ready" "$rc"
    head -c 32000 client.json
    printf '\nFRICO_GUEST_XR_STDERR\n'
    if [[ "$name" != stereo_vulkan_render || "$rc" != 0 ]]; then
        head -c 8000 client.stderr
    fi
    printf '\nFRICO_GUEST_XR_SERVICE\n'
    head -c 12000 service.log
    printf '\nFRICO_GUEST_XR_END\n'
)

prove_zink_maps() {
    local line raw path
    local -A zink_paths=()
    while IFS= read -r line; do
        case "$line" in
            *'calling init: '/*)
                raw="${line##*calling init: }"
                path="$(readlink -e "$raw" 2>/dev/null || :)"
                if [[ -n "$path" ]]; then
                    zink_paths["$path"]=1
                fi
                ;;
        esac
    done <client.stderr
    for path in \
        /usr/lib/libEGL.so.1.1.0 \
        /usr/lib/libGLESv2.so.2.1.0 \
        /usr/lib/libGLdispatch.so.0.0.0 \
        /usr/lib/libEGL_mesa.so.0.0.0 \
        /usr/lib/libgallium-26.3.0-devel.so \
        /usr/lib/libsensors.so.5.0.0 \
        /usr/lib/libvulkan.so.1.4.328 \
        "$run/lib/libvulkan_lvp.so" \
        "$run/lib/libLLVM.so.21.1"; do
        [[ "${zink_paths[$path]:-0}" == 1 ]] || return 1
    done
    [[ "${zink_paths[/usr/lib/libvulkan_lvp.so]:-0}" == 0 ]] || return 1
    echo FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK
}

run_zink_case() (
    name="$1"
    cd -P "$(mktemp -d "$RUNTIME_DIRECTORY/zink.XXXXXXXX")"
    test "$(stat -c '%u:%a' "$PWD")" = "$uid:700"
    mkdir data config cache tmp
    : >client.stderr
    : >client.json
    icd="$run/lvp_icd.aarch64.json"
    extra_env=()
    probe_args=()
    debug=()
    case "$name" in
        zink_egl_surfaceless_fbo)
            extra_env=(LIBGL_ALWAYS_SOFTWARE=1)
            debug=(LD_DEBUG=libs,files)
            ;;
        zink_egl_pbuffer)
            extra_env=(LIBGL_ALWAYS_SOFTWARE=1)
            probe_args=(--pbuffer)
            ;;
        zink_negative_software_disallowed)
            ;;
        zink_negative_turnip_no_gpu)
            icd=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json
            test -f "$icd"
            ;;
        zink_negative_missing_icd)
            icd="$run/absent-icd.json"
            test ! -e "$icd"
            ;;
        *)
            return 2
            ;;
    esac
    zink_env=(/usr/bin/env -i "PATH=$PATH" "HOME=$PWD" "TMPDIR=$PWD/tmp"
        "XDG_RUNTIME_DIR=$PWD" "XDG_CACHE_HOME=$PWD/cache"
        "XDG_CONFIG_HOME=$PWD/config" "XDG_CONFIG_DIRS=$PWD/config"
        "XDG_DATA_HOME=$PWD/data" "XDG_DATA_DIRS=$PWD/data"
        "LD_LIBRARY_PATH=$run/lib" "VK_DRIVER_FILES=$icd" "VK_ICD_FILENAMES=$icd"
        'VK_LOADER_LAYERS_DISABLE=~all~' DISABLE_GAMESCOPE_WSI=1
        MESA_SHADER_CACHE_DISABLE=true LP_NUM_THREADS=1
        MESA_LOADER_DRIVER_OVERRIDE=zink GALLIUM_DRIVER=zink)
    rc=0
    timeout --kill-after=2s 35s "${zink_env[@]}" "${extra_env[@]}" "${debug[@]}" \
        "$run/bin/frico-zink-probe" "${probe_args[@]}" \
        >client.json 2>client.stderr || rc=$?
    if [[ "$name" == zink_egl_surfaceless_fbo && "$rc" == 0 ]]; then
        prove_zink_maps
    fi
    printf 'FRICO_GUEST_ZINK_BEGIN %s %s\n' "$name" "$rc"
    head -c 32000 client.json
    printf '\nFRICO_GUEST_ZINK_STDERR\n'
    if [[ "$name" != zink_egl_surfaceless_fbo || "$rc" != 0 ]]; then
        tail -c 8000 client.stderr
    fi
    printf '\nFRICO_GUEST_ZINK_END\n'
)

test "$(cat /proc/1/comm)" = systemd
test "$(uname -m)" = aarch64
test "$(uname -r)" = 7.2.0-pico4
root_ro=0
xr_tmpfs=0
while read -r device mount fs options _; do
    if [[ "$device $mount $fs" == '/dev/nvme0n1 / ext4' && ",$options," == *,ro,* ]]; then
        root_ro=1
    fi
    if [[ "$mount $fs" == "$run tmpfs" && ",$options," == *,size=229376k,* ]]; then
        xr_tmpfs=1
    fi
done </proc/mounts
test "$root_ro:$xr_tmpfs" = 1:1
sha256sum --strict --check "$run/SHA256SUMS"
echo FRICO_GUEST_XR_DISK_AND_RAM_OK
uid="$(id -u)"
test "$uid" -gt 0
test "$(stat -Lc '%u:%a' "$RUNTIME_DIRECTORY")" = "$uid:700"
printf 'FRICO_GUEST_XR_UNPRIVILEGED %s 700\n' "$uid"

run_case stereo_vulkan_render
run_case stereo_negative_no_service
run_case stereo_negative_no_icd
run_case stereo_negative_software_gpu_rejected

if [[ "${FRICO_GUEST_XR_CHECK_ZINK:-0}" == 1 ]]; then
    test -x "$run/bin/frico-zink-probe"
    test ! -e /usr/lib/libvulkan_lvp.so
    test ! -e /usr/share/vulkan/icd.d/lvp_icd.aarch64.json
    run_zink_case zink_egl_surfaceless_fbo
    run_zink_case zink_egl_pbuffer
    run_zink_case zink_negative_software_disallowed
    run_zink_case zink_negative_turnip_no_gpu
    run_zink_case zink_negative_missing_icd
fi
echo FRICO_GUEST_XR_DONE
