# SPDX-License-Identifier: MIT
"""Render the non-deployment Steam Frame guest probe and systemd entries."""

from __future__ import annotations

import stat

from ._ext4_root_contract import (
    FORBIDDEN_UNCROPPED_TARGET_PATHS,
    JOINT_TARGET_KEY_CHECKS,
)
from .initramfs import CpioEntry

# Original MIT-licensed non-deployment systemd service running before frico-steamframe-report.service.
# Future ARM64 Monado client verification services attach cleanly with:
#   After=frico-vm-joint-probe.service
#   Before=frico-steamframe-report.service
#   symlinked under etc/systemd/system/frico-steamframe-smoke.target.wants/
FRICO_JOINT_PROBE_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU joint ext4 + curated target + XR probe.
[Unit]
Description=Frico Joint Ext4 + Curated PICO 4 Target + OpenXR Probe
After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service
Before=frico-steamframe-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/libexec/frico/frico-vm-joint-probe.sh
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""


def render_steamframe_joint_probe_script(
    *,
    enable_xr: bool,
    mock_profile: str = "steam_frame_ref",
    enable_driver_smoke: bool = False,
) -> str:
    """Render the MIT-licensed systemd guest probe script (never forces poweroff or remounts /run)."""
    target_hash_lines: list[str] = []
    for rel_path, field_name, _ in JOINT_TARGET_KEY_CHECKS:
        abs_path = "/" + rel_path.lstrip("/")
        var_name = field_name.lower()
        target_hash_lines.append(
            f'{var_name}=$("$BB" sha256sum {abs_path} 2>/dev/null || true)\n'
            f'echo "{field_name}=${{{var_name}%% *}}"'
        )
    target_hash_block = "\n".join(target_hash_lines)

    omitted_paths_expr = " \\\n    ".join("/" + p.lstrip("/") for p in FORBIDDEN_UNCROPPED_TARGET_PATHS)

    xr_block = ""
    xr_pass_cond = ""
    if enable_xr:
        xr_block = f"""
# Isolated Holo Core OpenXR loader + Frico probe simulation (preserves target Monado configs)
echo "FRICO_VM_XR_ENABLED=1"
echo "FRICO_VM_XR_SIMULATION_MODE=mock_openxr_runtime"
xr_loader_sha=$("$BB" sha256sum /usr/lib/libopenxr_loader.so.1 2>/dev/null || true)
xr_jsoncpp_sha=$("$BB" sha256sum /usr/lib/libjsoncpp.so.26 2>/dev/null || true)
xr_stdcxx_sha=$("$BB" sha256sum /usr/lib/libstdc++.so.6 2>/dev/null || true)
xr_gccs_sha=$("$BB" sha256sum /usr/lib/libgcc_s.so.1 2>/dev/null || true)
xr_probe_sha=$("$BB" sha256sum /usr/bin/frico-xr-probe 2>/dev/null || true)
xr_mock_sha=$("$BB" sha256sum /usr/lib/libfrico_mock_openxr_runtime.so 2>/dev/null || true)
echo "FRICO_VM_XR_LOADER_SHA256=${{xr_loader_sha%% *}}"
echo "FRICO_VM_XR_JSONCPP_SHA256=${{xr_jsoncpp_sha%% *}}"
echo "FRICO_VM_XR_LIBSTDCXX_SHA256=${{xr_stdcxx_sha%% *}}"
echo "FRICO_VM_XR_LIBGCC_SHA256=${{xr_gccs_sha%% *}}"
echo "FRICO_VM_XR_LIBM_SHA256=${{libm_sha%% *}}"
echo "FRICO_VM_XR_LIBDL_SHA256=${{libdl_sha%% *}}"
echo "FRICO_VM_XR_PROBE_SHA256=${{xr_probe_sha%% *}}"
echo "FRICO_VM_XR_MOCK_SHA256=${{xr_mock_sha%% *}}"

echo "FRICO_VM_XR_LDD_LOADER_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_loader.so.1
echo "FRICO_VM_XR_LDD_LOADER_END"

echo "FRICO_VM_XR_LDD_PROBE_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/frico-xr-probe
echo "FRICO_VM_XR_LDD_PROBE_END"

# Use systemd-managed /run tmpfs (never mount over /run and never write to RO /)
"$BB" mkdir -p /run/frico-vm-xr-empty /run/frico-vm-xr-empty-run

echo "FRICO_VM_XR_POS_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
XR_RUNTIME_JSON=/etc/openxr/frico_mock_runtime.json \\
FRICO_MOCK_PROFILE={mock_profile} \\
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_pos_rc=$?
echo ""
echo "FRICO_VM_XR_POS_JSON_END"
echo "FRICO_VM_XR_POS_RC=$xr_pos_rc"

echo "FRICO_VM_XR_NEG_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
XR_RUNTIME_JSON=/etc/openxr/does_not_exist_runtime.json \\
/usr/bin/frico-xr-probe --format json 2>/dev/null
xr_neg_rc=$?
echo ""
echo "FRICO_VM_XR_NEG_JSON_END"
echo "FRICO_VM_XR_NEG_RC=$xr_neg_rc"

# Real PICO 4 Monado OpenXR client-ABI check via active_runtime.json (independent of mock;
# no monado-service, devices, GPU/DRM, or firmware; expects 46 extensions + XR_ERROR_RUNTIME_FAILURE).
unset XR_RUNTIME_JSON 2>/dev/null || true
echo "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware"
active_rt_link=$("$BB" readlink /etc/openxr/1/active_runtime.json 2>/dev/null || true)
echo "FRICO_VM_XR_MONADO_ACTIVE_LINK=$active_rt_link"
xr_libvulkan_sha=$("$BB" sha256sum /usr/lib/libvulkan.so.1 2>/dev/null || true)
echo "FRICO_VM_XR_LIBVULKAN_SHA256=${{xr_libvulkan_sha%% *}}"

echo "FRICO_VM_XR_LDD_MONADO_BEGIN"
/usr/lib/ld-linux-aarch64.so.1 --list /usr/lib/libopenxr_monado.so
echo "FRICO_VM_XR_LDD_MONADO_END"

echo "FRICO_VM_XR_MONADO_JSON_BEGIN"
HOME=/run/frico-vm-xr-empty \\
XDG_RUNTIME_DIR=/run/frico-vm-xr-empty-run \\
XDG_CONFIG_HOME=/run/frico-vm-xr-empty \\
XDG_CONFIG_DIRS=/run/frico-vm-xr-empty \\
XDG_DATA_HOME=/run/frico-vm-xr-empty \\
XDG_DATA_DIRS=/run/frico-vm-xr-empty \\
XR_API_LAYER_PATH=/run/frico-vm-xr-empty \\
/usr/bin/frico-xr-probe --format json 2>/run/frico-vm-monado.stderr
xr_monado_rc=$?
echo ""
echo "FRICO_VM_XR_MONADO_JSON_END"
echo "FRICO_VM_XR_MONADO_RC=$xr_monado_rc"

echo "FRICO_VM_XR_MONADO_STDERR_BEGIN"
"$BB" head -c 4096 /run/frico-vm-monado.stderr 2>/dev/null || true
echo ""
echo "FRICO_VM_XR_MONADO_STDERR_END"

# Verify target Monado active_runtime.json remained untouched after isolated XR probes
post_active_rt=$("$BB" sha256sum /etc/openxr/1/active_runtime.json 2>/dev/null || true)
echo "FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256=${{post_active_rt%% *}}"
"""
        xr_pass_cond = ' && [ "$xr_pos_rc" -eq 0 ] && [ "$xr_neg_rc" -eq 1 ] && [ "$xr_monado_rc" -eq 1 ]'

        if enable_driver_smoke:
            xr_block += """
# Opt-in OpenVR driver_monado.so ABI + Basalt VIT 2.0.1 + monado-service ld.so --list checks
# (no driver Init(), no Basalt tracking API calls, no monado-service daemon activation)
echo "FRICO_VM_XR_DRIVER_ENABLED=1"
drv_probe_sha=$("$BB" sha256sum /usr/bin/frico-driver-smoke 2>/dev/null || true)
monado_svc_sha=$("$BB" sha256sum /usr/bin/monado-service 2>/dev/null || true)
basalt_sha=$("$BB" sha256sum /usr/lib/libbasalt.so.2.0.1 2>/dev/null || true)
echo "FRICO_VM_XR_DRIVER_PROBE_SHA256=${drv_probe_sha%% *}"
echo "FRICO_VM_XR_MONADO_SERVICE_SHA256=${monado_svc_sha%% *}"
echo "FRICO_VM_XR_BASALT_SHA256=${basalt_sha%% *}"

"$BB" mkdir -p /run/frico-vm-driver-home

echo "FRICO_VM_XR_DRIVER_JSON_BEGIN"
HOME=/run/frico-vm-driver-home \\
XDG_CONFIG_HOME=/run/frico-vm-driver-home \\
XDG_DATA_HOME=/run/frico-vm-driver-home \\
LC_ALL=C \\
/usr/bin/frico-driver-smoke /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so 2>/run/frico-vm-driver.stderr
xr_driver_rc=$?
echo ""
echo "FRICO_VM_XR_DRIVER_JSON_END"
echo "FRICO_VM_XR_DRIVER_RC=$xr_driver_rc"

echo "FRICO_VM_XR_VIT_JSON_BEGIN"
HOME=/run/frico-vm-driver-home \\
XDG_CONFIG_HOME=/run/frico-vm-driver-home \\
XDG_DATA_HOME=/run/frico-vm-driver-home \\
LC_ALL=C \\
/usr/bin/frico-driver-smoke --vit /usr/lib/libbasalt.so.2.0.1 2>/run/frico-vm-vit.stderr
xr_vit_rc=$?
echo ""
echo "FRICO_VM_XR_VIT_JSON_END"
echo "FRICO_VM_XR_VIT_RC=$xr_vit_rc"

echo "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN"
LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list /usr/bin/monado-service 2>/run/frico-vm-monado-svc-ldd.stderr
xr_monado_svc_ldd_rc=$?
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_END"
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_RC=$xr_monado_svc_ldd_rc"

echo "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN"
"$BB" head -c 4096 /run/frico-vm-monado-svc-ldd.stderr 2>/dev/null || true
echo ""
echo "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END"
"""
            xr_pass_cond += ' && [ "$xr_driver_rc" -eq 0 ] && [ "$xr_vit_rc" -eq 0 ] && [ "$xr_monado_svc_ldd_rc" -eq 0 ]'

    return f"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: joint ext4 + Steam Frame systemd + curated target + XR probe.
# Runs as a systemd oneshot service BEFORE frico-steamframe-report.service; never forces poweroff
# or mounts over systemd's /run.
set -u
export PATH=/usr/bin:/bin
BB=/usr/bin/busybox

echo "FRICO_VM_JOINT_SERVICE_START=1"
echo "FRICO_VM_SYSTEMD_INVOCATION_ID=${{INVOCATION_ID:-}}"

if [ -r /proc/version ]; then
    IFS= read -r proc_ver < /proc/version || proc_ver=""
    echo "FRICO_VM_PROC_VERSION=$proc_ver"
fi

if [ -r /proc/cpuinfo ]; then
    cpu_arch=""
    while IFS= read -r line; do
        case "$line" in
            "CPU architecture"*)
                [ -z "$cpu_arch" ] && cpu_arch="${{line#*: }}"
                ;;
        esac
    done < /proc/cpuinfo
    echo "FRICO_VM_CPU_ARCH=$cpu_arch"
fi

bb_banner=$("$BB" --help | "$BB" head -n 1)
echo "FRICO_VM_BUSYBOX_BANNER=$bb_banner"

# Verify direct read-only NVMe ext4 rootfs and systemd-owned /run tmpfs
echo "FRICO_VM_EXT4_ROOT_MODE=1"
root_fstype=""
root_source=""
root_majmin=""
root_opts=""
root_block_dev=""
run_fstype=""
if [ -r /proc/self/mountinfo ]; then
    while IFS= read -r mline; do
        set -- $mline
        mp="${{5:-}}"
        if [ "$mp" = "/" ] || [ "$mp" = "/run" ]; then
            majmin="${{3:-}}"
            vfs_opts="${{6:-}}"
            shift 6
            while [ "$#" -gt 0 ] && [ "$1" != "-" ]; do shift; done
            if [ "${{1:-}}" = "-" ]; then
                fst="${{2:-}}"
                src="${{3:-}}"
                sopts="${{4:-}}"
                if [ "$mp" = "/" ]; then
                    root_majmin="$majmin"
                    root_fstype="$fst"
                    root_source="$src"
                    root_opts="${{vfs_opts}},${{sopts}}"
                elif [ "$mp" = "/run" ]; then
                    run_fstype="$fst"
                fi
            fi
        fi
    done < /proc/self/mountinfo
fi
if [ -n "$root_majmin" ] && [ -e "/sys/dev/block/$root_majmin" ]; then
    sys_target=$("$BB" readlink -f "/sys/dev/block/$root_majmin" 2>/dev/null || true)
    root_block_dev="${{sys_target##*/}}"
fi
echo "FRICO_VM_ROOT_FSTYPE=$root_fstype"
echo "FRICO_VM_ROOT_SOURCE=$root_source"
echo "FRICO_VM_ROOT_DEV_MAJMIN=$root_majmin"
echo "FRICO_VM_ROOT_BLOCK_DEV=$root_block_dev"
echo "FRICO_VM_ROOT_OPTS=$root_opts"
echo "FRICO_VM_RUN_FSTYPE=$run_fstype"

(echo "ro-probe" > /.frico_ro_probe) 2>/dev/null
root_write_rc=$?
echo "FRICO_VM_ROOT_WRITE_RC=$root_write_rc"

# Supplemental Holo Core vm/ manifest binary + library digests
bb_sha=$("$BB" sha256sum /usr/bin/busybox 2>/dev/null || true)
libm_sha=$("$BB" sha256sum /usr/lib/libm.so.6 2>/dev/null || true)
libdl_sha=$("$BB" sha256sum /usr/lib/libdl.so.2 2>/dev/null || true)
echo "FRICO_VM_BUSYBOX_SHA256=${{bb_sha%% *}}"
echo "FRICO_VM_LIBM_SHA256=${{libm_sha%% *}}"
echo "FRICO_VM_LIBDL_SHA256=${{libdl_sha%% *}}"

# Embedded frico_system provenance + curated PICO 4 target/ key file digests
if [ -r /usr/share/frico/assembly-info.json ]; then
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=1"
    asm_sha=$("$BB" sha256sum /usr/share/frico/assembly-info.json 2>/dev/null || true)
    echo "FRICO_VM_ASSEMBLY_INFO_SHA256=${{asm_sha%% *}}"
else
    echo "FRICO_VM_ASSEMBLY_INFO_PRESENT=0"
fi

{target_hash_block}

# Verify uncropped pico4-base presets/sysctls and target hardware services are absent
omitted_absent=1
for p in \\
    {omitted_paths_expr}; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        omitted_absent=0
    fi
done
echo "FRICO_VM_TARGET_OMITTED_ABSENT=$omitted_absent"
{xr_block}
# Bounded bidirectional serial handshake with host runner over /dev/console
handshake_ok=0
echo "FRICO_VM_HANDSHAKE_READY"
if IFS= read -r -t 10 hs_line; then
    hs_line="${{hs_line%$'\\r'}}"
    case "$hs_line" in
        "FRICO_PING "*)
            hs_nonce="${{hs_line#FRICO_PING }}"
            if [ -n "$hs_nonce" ]; then
                echo "FRICO_VM_HANDSHAKE_PONG=$hs_nonce"
                handshake_ok=1
            else
                echo "FRICO_VM_HANDSHAKE_ERROR=empty_nonce"
            fi
            ;;
        *)
            echo "FRICO_VM_HANDSHAKE_ERROR=bad_command"
            ;;
    esac
else
    echo "FRICO_VM_HANDSHAKE_ERROR=timeout"
fi

# Read FRICO_VM_PROBE_MODE directly from /proc/cmdline (systemd does not forward custom cmdline vars)
probe_mode="${{FRICO_VM_PROBE_MODE:-normal}}"
if [ -r /proc/cmdline ]; then
    IFS= read -r kcmdline < /proc/cmdline || kcmdline=""
    for tok in $kcmdline; do
        case "$tok" in
            FRICO_VM_PROBE_MODE=*)
                probe_mode="${{tok#FRICO_VM_PROBE_MODE=}}"
                ;;
        esac
    done
fi
echo "FRICO_VM_PROBE_MODE=$probe_mode"

if [ "$probe_mode" = "force-fail" ]; then
    echo "FRICO_VM_FORCED_FAILURE=1"
    echo "FRICO_VM_RESULT=FAIL"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 17
elif [ "$root_fstype" = "ext4" ] && [ "$root_write_rc" -ne 0 ] && [ "$omitted_absent" -eq 1 ] && [ "$handshake_ok" -eq 1 ]{xr_pass_cond}; then
    echo "FRICO_VM_RESULT=PASS"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 0
else
    echo "FRICO_VM_RESULT=FAIL"
    echo "FRICO_VM_JOINT_SERVICE_RAN=1"
    exit 18
fi
"""


def build_frico_joint_systemd_entries(
    *,
    enable_xr: bool,
    mock_profile: str = "steam_frame_ref",
    enable_driver_smoke: bool = False,
) -> list[CpioEntry]:
    """Return non-deployment systemd service entries wired before frico-steamframe-report.service."""
    script_text = render_steamframe_joint_probe_script(
        enable_xr=enable_xr,
        mock_profile=mock_profile,
        enable_driver_smoke=enable_driver_smoke,
    )
    return [
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-smoke.target.wants",
            mode=stat.S_IFDIR | 0o755,
        ),
        CpioEntry(
            path="etc/systemd/system/frico-vm-joint-probe.service",
            mode=stat.S_IFREG | 0o644,
            data=FRICO_JOINT_PROBE_SERVICE.encode("utf-8"),
        ),
        CpioEntry(
            path="etc/systemd/system/frico-steamframe-smoke.target.wants/frico-vm-joint-probe.service",
            mode=stat.S_IFLNK | 0o777,
            data=b"../frico-vm-joint-probe.service",
        ),
        CpioEntry(
            path="usr/libexec/frico/frico-vm-joint-probe.sh",
            mode=stat.S_IFREG | 0o755,
            data=script_text.encode("utf-8"),
        ),
    ]
