# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Render isolated guest bootstrap, probe, report and transient unit scripts."""

from __future__ import annotations

from ._native_boot_contract import (
    DSP_HELPER_REL,
    GUEST_CLEANLINESS_ABSENT_PATHS,
    LOGIND_UNIT,
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_SYSTEMD_PATH,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
)
from .runner import MAX_MONADO_STDERR_CHARS


def render_native_bootstrap_init_script(
    *,
    has_xr_probe: bool,
    has_driver_probe: bool,
    ephemeral_overlay: bool = False,
    has_standalone_session: bool = False,
) -> str:
    """Render the tiny external initramfs /init that mounts native ext4 RO and switch_roots to real systemd."""
    copy_bins = ""
    if has_xr_probe or has_driver_probe:
        copy_bins = (
            '"$BB" mkdir -p /run/frico-native-check/bin\n'
            + (
                '"$BB" cp /ephemeral-run/frico-native-check/bin/frico-xr-probe '
                '/run/frico-native-check/bin/frico-xr-probe\n'
                '"$BB" chmod 0755 /run/frico-native-check/bin/frico-xr-probe\n'
                if has_xr_probe
                else ""
            )
            + (
                '"$BB" cp /ephemeral-run/frico-native-check/bin/frico-driver-smoke '
                '/run/frico-native-check/bin/frico-driver-smoke\n'
                '"$BB" chmod 0755 /run/frico-native-check/bin/frico-driver-smoke\n'
                if has_driver_probe
                else ""
            )
        )

    unit_list = [
        NATIVE_BOOT_TARGET,
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
        "frico-native-report.service",
    ]
    wants_list = [
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
        "frico-native-report.service",
    ]
    extra_script_copy = ""
    if ephemeral_overlay and has_standalone_session:
        unit_list.append("frico-native-standalone-unpriv.service")
        wants_list.append("frico-native-standalone-unpriv.service")
        extra_script_copy = (
            '"$BB" cp /ephemeral-run/frico-native-check/standalone-unpriv.sh '
            '/run/frico-native-check/standalone-unpriv.sh\n'
            '"$BB" chmod 0755 /run/frico-native-check/standalone-unpriv.sh\n'
        )

    if ephemeral_overlay:
        mount_root_block = """# Mount unmodified native ext4 strictly read-only at /run/frico-native-lower,
# then overlay an EMPTY in-RAM tmpfs upper/work layer at /sysroot (zero disk mutation).
"$BB" mkdir -p /run/frico-native-lower /ephemeral-state
if ! "$BB" mount -t ext4 -o ro,noload /dev/nvme0n1 /run/frico-native-lower; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=mount_ro_ext4_failed"
    "$BB" poweroff -f
fi

if [ ! -f /run/frico-native-lower/usr/lib/systemd/systemd ]; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=missing_native_systemd_on_disk"
    "$BB" poweroff -f
fi

if ! "$BB" mount -t tmpfs -o mode=0755,nosuid,nodev,size=128m tmpfs /ephemeral-state; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=mount_ephemeral_tmpfs_failed"
    "$BB" poweroff -f
fi
"$BB" mkdir -p /ephemeral-state/upper /ephemeral-state/work
upper_count=$("$BB" ls -A /ephemeral-state/upper | "$BB" wc -l)
if [ "$upper_count" -eq 0 ]; then
    echo "FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1"
else
    echo "FRICO_NATIVE_OVERLAY_UPPER_EMPTY=0"
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=overlay_upper_not_empty"
    "$BB" poweroff -f
fi

if ! "$BB" mount -t overlay -o "lowerdir=/run/frico-native-lower,upperdir=/ephemeral-state/upper,workdir=/ephemeral-state/work" overlay /sysroot; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=mount_overlay_failed"
    "$BB" poweroff -f
fi
echo "FRICO_NATIVE_BOOTSTRAP_OVERLAY=1"
"""
    else:
        mount_root_block = """if ! "$BB" mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=mount_ro_ext4_failed"
    "$BB" poweroff -f
fi

if [ ! -f /sysroot/usr/lib/systemd/systemd ]; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=missing_native_systemd_on_disk"
    "$BB" poweroff -f
fi
"""

    return f"""#!/usr/bin/busybox sh
# SPDX-License-Identifier: MIT
# Ephemeral external bootstrap initramfs: NEVER mutates /dev/nvme0n1 and NEVER substitutes systemd.
BB=/usr/bin/busybox
"$BB" mount -t proc proc /proc
"$BB" mount -t sysfs sysfs /sys
"$BB" mount -t devtmpfs devtmpfs /dev
"$BB" mount -t tmpfs -o mode=0755,nosuid,nodev,size=32m tmpfs /run

echo "FRICO_NATIVE_BOOTSTRAP_START=1"
i=0
while [ ! -b /dev/nvme0n1 ] && [ "$i" -lt 80 ]; do
    "$BB" usleep 100000
    i=$((i + 1))
done
if [ ! -b /dev/nvme0n1 ]; then
    echo "FRICO_NATIVE_BOOTSTRAP_ERROR=no_nvme0n1"
    "$BB" poweroff -f
fi

{mount_root_block}
# Populate ONLY ephemeral /run tmpfs (zero writes to lower disk or overlay upper).
"$BB" mkdir -p /run/systemd/system/{NATIVE_BOOT_TARGET}.wants /run/frico-native-check/tmp
for u in {" ".join(unit_list)}; do
    "$BB" cp "/ephemeral-run/systemd/system/$u" "/run/systemd/system/$u"
done
for u in {" ".join(wants_list)}; do
    "$BB" ln -s "../$u" "/run/systemd/system/{NATIVE_BOOT_TARGET}.wants/$u"
done
"$BB" cp /ephemeral-run/frico-native-check/probe.sh /run/frico-native-check/probe.sh
"$BB" cp /ephemeral-run/frico-native-check/report.sh /run/frico-native-check/report.sh
"$BB" chmod 0755 /run/frico-native-check/probe.sh /run/frico-native-check/report.sh
{extra_script_copy}{copy_bins}
echo "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1"
"$BB" mount --move /run /sysroot/run
exec "$BB" switch_root /sysroot {NATIVE_SYSTEMD_PATH} systemd.unit={NATIVE_BOOT_TARGET} systemd.log_target=console systemd.log_level=info systemd.show_status=true systemd.crash_reboot=no
"""


def render_native_standalone_unpriv_script() -> str:
    """Render ephemeral /run/frico-native-check/standalone-unpriv.sh for DynamicUser standalone --check."""
    return f"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Temporary unprivileged standalone preflight runner (DynamicUser=yes; no launch, no fake users).
set -u
export PATH=/usr/bin:/bin

cur_euid=$(/usr/bin/id -u 2>/dev/null || echo 0)
if [ "$cur_euid" != "0" ] && [ -n "$cur_euid" ]; then
    echo "FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=1"
else
    echo "FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=0"
fi

# Resolve a genuine non-symlink mode-0700 private XDG_RUNTIME_DIR owned by this dynamic user.
xdg_dir=""
if [ -n "${{RUNTIME_DIRECTORY:-}}" ] && [ -d "$RUNTIME_DIRECTORY" ] && [ ! -L "$RUNTIME_DIRECTORY" ]; then
    xdg_dir="$RUNTIME_DIRECTORY"
elif [ -n "${{RUNTIME_DIRECTORY:-}}" ] && [ -L "$RUNTIME_DIRECTORY" ]; then
    cand=$(/usr/bin/readlink -f "$RUNTIME_DIRECTORY" 2>/dev/null || true)
    if [ -n "$cand" ] && [ -d "$cand" ] && [ ! -L "$cand" ] && [ -r "$cand" ] && [ -w "$cand" ] && [ -x "$cand" ]; then
        xdg_dir="$cand"
    fi
fi
if [ -z "$xdg_dir" ]; then
    xdg_dir=$(/usr/bin/mktemp -d /tmp/frico-standalone-xdg.XXXXXX 2>/dev/null || true)
    if [ -n "$xdg_dir" ]; then
        /usr/bin/chmod 0700 "$xdg_dir" 2>/dev/null || true
    fi
fi

xdg_mode=""
xdg_is_link=1
if [ -n "$xdg_dir" ]; then
    xdg_mode=$(/usr/bin/stat -c '%a' "$xdg_dir" 2>/dev/null || true)
    if [ -d "$xdg_dir" ] && [ ! -L "$xdg_dir" ]; then
        xdg_is_link=0
    fi
fi
echo "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=$xdg_mode"
echo "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK=$xdg_is_link"

check_json=$(XDG_RUNTIME_DIR="$xdg_dir" LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json 2>/tmp/frico-standalone-check.stderr)
rc=$?
echo "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN"
while IFS= read -r line; do
    printf 'FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE=%s\\n' "$line"
done <<< "$check_json"
echo "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END"
echo "FRICO_NATIVE_STANDALONE_CHECK_RC=$rc"
echo "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN"
/usr/bin/head -c {MAX_MONADO_STDERR_CHARS} /tmp/frico-standalone-check.stderr 2>/dev/null || true
echo ""
echo "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END"

if [ "$rc" -eq 2 ]; then
    exit 0
fi
exit 19
"""


def render_native_guest_probe_script(
    *,
    expected_digest_paths: tuple[str, ...],
    ld_list_targets: tuple[str, ...],
    has_xr_probe: bool = False,
    has_driver_probe: bool = False,
    has_standalone_session: bool = False,
    has_dsp_runtime_helper: bool = False,
    ephemeral_overlay: bool = False,
) -> str:
    """Render the ephemeral /run/frico-native-check/probe.sh using ONLY native rootfs binaries."""
    hash_lines: list[str] = []
    field_by_rel = {rel: fld for rel, fld, _ in NATIVE_KEY_DIGEST_CHECKS}
    for rel in expected_digest_paths:
        fld = field_by_rel.get(rel)
        if not fld:
            continue
        hash_lines.append(
            f'h=$(/usr/bin/sha256sum "/{rel}" 2>/dev/null || true)\n'
            f'echo "{fld}=${{h%% *}}"'
        )
    hash_block = "\n".join(hash_lines)

    clean_checks = "\n".join(
        f'if [ -e "{p}" ] || [ -L "{p}" ]; then clean_root_ok=0; dirty_paths="${{dirty_paths}} {p}"; fi'
        for p in GUEST_CLEANLINESS_ABSENT_PATHS
    )
    allowed_libexec_paths: list[str] = []
    if has_standalone_session:
        allowed_libexec_paths.append(f"/{STANDALONE_HELPER_REL}")
    if has_dsp_runtime_helper:
        allowed_libexec_paths.append(f"/{DSP_HELPER_REL}")

    if allowed_libexec_paths:
        req_conds = [
            f'[ ! -d "/{STANDALONE_LIBEXEC_DIR}" ]',
            f'[ -L "/{STANDALONE_LIBEXEC_DIR}" ]',
        ]
        for allowed_p in allowed_libexec_paths:
            req_conds.extend(
                [
                    f'[ ! -f "{allowed_p}" ]',
                    f'[ -L "{allowed_p}" ]',
                    f'[ ! -x "{allowed_p}" ]',
                ]
            )
        if has_standalone_session:
            req_conds.extend(
                [
                    f'[ ! -f "/{STANDALONE_UNIT_REL}" ]',
                    f'[ -L "/{STANDALONE_UNIT_REL}" ]',
                ]
            )
        mismatch_cond = " && ".join(f'[ "$ent" != "{allowed_p}" ]' for allowed_p in allowed_libexec_paths)
        mode_checks = [
            (
                f'if [ "$(/usr/bin/stat -c \'%a\' "/{STANDALONE_LIBEXEC_DIR}" 2>/dev/null || true)" != "755" ]; then '
                f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_LIBEXEC_DIR}(mode)"; fi'
            )
        ]
        for allowed_p in allowed_libexec_paths:
            mode_checks.append(
                f'if [ "$(/usr/bin/stat -c \'%a\' "{allowed_p}" 2>/dev/null || true)" != "755" ]; then '
                f'clean_root_ok=0; dirty_paths="${{dirty_paths}} {allowed_p}(mode)"; fi'
            )
        if has_standalone_session:
            mode_checks.append(
                f'if [ "$(/usr/bin/stat -c \'%a\' "/{STANDALONE_UNIT_REL}" 2>/dev/null || true)" != "644" ]; then '
                f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_UNIT_REL}(mode)"; fi'
            )
        clean_checks += (
            f'\nif {" || ".join(req_conds)}; then '
            f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_LIBEXEC_DIR}"; '
            f'else '
            f'if [ -x /usr/bin/stat ]; then {"; ".join(mode_checks)}; fi; '
            f'for ent in "/{STANDALONE_LIBEXEC_DIR}"/* "/{STANDALONE_LIBEXEC_DIR}"/.[!.]* "/{STANDALONE_LIBEXEC_DIR}"/..?*; do '
            f'[ -e "$ent" ] || [ -L "$ent" ] || continue; '
            f'if {mismatch_cond}; then clean_root_ok=0; dirty_paths="${{dirty_paths}} $ent"; fi; '
            f'done; fi'
        )
        if not has_standalone_session:
            clean_checks += (
                f'\nif [ -e "/{STANDALONE_UNIT_REL}" ] || [ -L "/{STANDALONE_UNIT_REL}" ]; then '
                f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_UNIT_REL}"; fi'
            )
    else:
        clean_checks += (
            f'\nif [ -e "/{STANDALONE_LIBEXEC_DIR}" ] || [ -L "/{STANDALONE_LIBEXEC_DIR}" ]; then '
            f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_LIBEXEC_DIR}"; fi'
            f'\nif [ -e "/{STANDALONE_UNIT_REL}" ] || [ -L "/{STANDALONE_UNIT_REL}" ]; then '
            f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_UNIT_REL}"; fi'
        )

    ld_blocks: list[str] = []
    for idx, target in enumerate(ld_list_targets):
        ld_blocks.append(
            f'echo "FRICO_NATIVE_LD_BEGIN {target}"\n'
            f'LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list "{target}" '
            f'2>"/run/frico-native-check/tmp/ld_{idx}.stderr"\n'
            f'ld_rc=$?\n'
            f'echo "FRICO_NATIVE_LD_END {target}"\n'
            f'echo "FRICO_NATIVE_LD_RC_{idx}=$ld_rc"\n'
            f'echo "FRICO_NATIVE_LD_STDERR_BEGIN {target}"\n'
            f'/usr/bin/head -c {MAX_MONADO_STDERR_CHARS} "/run/frico-native-check/tmp/ld_{idx}.stderr" 2>/dev/null || true\n'
            f'echo ""\n'
            f'echo "FRICO_NATIVE_LD_STDERR_END {target}"\n'
            f'if [ "$ld_rc" -ne 0 ]; then all_ld_ok=0; fi'
        )
    ld_section = "\n".join(ld_blocks)

    ext_xr_block = ""
    ext_xr_cond = ""
    if has_xr_probe:
        ext_xr_block = f"""
xr_probe_sha=$(/usr/bin/sha256sum /run/frico-native-check/bin/frico-xr-probe 2>/dev/null || true)
echo "FRICO_NATIVE_EXT_XR_PROBE_SHA256=${{xr_probe_sha%% *}}"
/usr/bin/mkdir -p /run/frico-native-check/empty-xdg
echo "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware"
echo "FRICO_VM_XR_MONADO_JSON_BEGIN"
(
    unset XR_RUNTIME_JSON
    XDG_RUNTIME_DIR=/run/frico-native-check/empty-xdg \\
    /run/frico-native-check/bin/frico-xr-probe --format json 2>/run/frico-native-check/tmp/monado.stderr
)
xr_monado_rc=$?
echo ""
echo "FRICO_VM_XR_MONADO_JSON_END"
echo "FRICO_VM_XR_MONADO_RC=$xr_monado_rc"
echo "FRICO_VM_XR_MONADO_STDERR_BEGIN"
/usr/bin/head -c {MAX_MONADO_STDERR_CHARS} /run/frico-native-check/tmp/monado.stderr 2>/dev/null || true
echo ""
echo "FRICO_VM_XR_MONADO_STDERR_END"
"""
        ext_xr_cond = ' && [ "$xr_monado_rc" -eq 1 ]'

    ext_drv_block = ""
    ext_drv_cond = ""
    if has_driver_probe:
        ext_drv_block = """
drv_probe_sha=$(/usr/bin/sha256sum /run/frico-native-check/bin/frico-driver-smoke 2>/dev/null || true)
echo "FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256=${drv_probe_sha%% *}"
/usr/bin/mkdir -p /run/frico-native-check/empty-home
echo "FRICO_VM_XR_DRIVER_JSON_BEGIN"
HOME=/run/frico-native-check/empty-home \\
XDG_CONFIG_HOME=/run/frico-native-check/empty-home \\
XDG_DATA_HOME=/run/frico-native-check/empty-home \\
LC_ALL=C \\
/run/frico-native-check/bin/frico-driver-smoke /usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so 2>/run/frico-native-check/tmp/driver.stderr
xr_driver_rc=$?
echo ""
echo "FRICO_VM_XR_DRIVER_JSON_END"
echo "FRICO_VM_XR_DRIVER_RC=$xr_driver_rc"

echo "FRICO_VM_XR_VIT_JSON_BEGIN"
HOME=/run/frico-native-check/empty-home \\
XDG_CONFIG_HOME=/run/frico-native-check/empty-home \\
XDG_DATA_HOME=/run/frico-native-check/empty-home \\
LC_ALL=C \\
/run/frico-native-check/bin/frico-driver-smoke --vit /usr/lib/libbasalt.so.2.0.1 2>/run/frico-native-check/tmp/vit.stderr
xr_vit_rc=$?
echo ""
echo "FRICO_VM_XR_VIT_JSON_END"
echo "FRICO_VM_XR_VIT_RC=$xr_vit_rc"
"""
        ext_drv_cond = ' && [ "$xr_driver_rc" -eq 0 ] && [ "$xr_vit_rc" -eq 0 ]'

    standalone_block = ""
    standalone_cond = ""
    # In --ephemeral-overlay mode, standalone --check executes in its own unprivileged DynamicUser service.
    if has_standalone_session and not ephemeral_overlay:
        standalone_block = f"""
echo "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN"
LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json 2>/run/frico-native-check/tmp/standalone.stderr
standalone_check_rc=$?
echo ""
echo "FRICO_NATIVE_STANDALONE_CHECK_JSON_END"
echo "FRICO_NATIVE_STANDALONE_CHECK_RC=$standalone_check_rc"
echo "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN"
/usr/bin/head -c {MAX_MONADO_STDERR_CHARS} /run/frico-native-check/tmp/standalone.stderr 2>/dev/null || true
echo ""
echo "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END"
"""
        standalone_cond = ' && [ "$standalone_check_rc" -eq 2 ]'

    overlay_services_block = ""
    if ephemeral_overlay:
        root_mount_checks = """
lower_fstype=""
lower_source=""
lower_majmin=""
lower_opts=""
lower_block_dev=""
if [ -r /proc/self/mountinfo ]; then
    while IFS= read -r mline; do
        set -- $mline
        mp="${5:-}"
        if [ "$mp" = "/run/frico-native-lower" ]; then
            majmin="${3:-}"
            vfs_opts="${6:-}"
            shift 6
            while [ "$#" -gt 0 ] && [ "$1" != "-" ]; do shift; done
            if [ "${1:-}" = "-" ]; then
                lower_majmin="$majmin"
                lower_fstype="${2:-}"
                lower_source="${3:-}"
                lower_opts="${vfs_opts},${4:-}"
            fi
        fi
    done < /proc/self/mountinfo
fi
if [ -n "$lower_majmin" ] && [ -e "/sys/dev/block/$lower_majmin" ]; then
    sys_target=$(/usr/bin/readlink -f "/sys/dev/block/$lower_majmin" 2>/dev/null || true)
    lower_block_dev="${sys_target##*/}"
fi
echo "FRICO_NATIVE_LOWER_FSTYPE=$lower_fstype"
echo "FRICO_NATIVE_LOWER_SOURCE=$lower_source"
echo "FRICO_NATIVE_LOWER_DEV_MAJMIN=$lower_majmin"
echo "FRICO_NATIVE_LOWER_BLOCK_DEV=$lower_block_dev"
echo "FRICO_NATIVE_LOWER_OPTS=$lower_opts"

(echo "ro-probe" > /run/frico-native-lower/.frico_ro_probe) 2>/dev/null
lower_write_rc=$?
echo "FRICO_NATIVE_LOWER_WRITE_RC=$lower_write_rc"

(echo "overlay-rw-probe" > /var/tmp/.frico_overlay_rw_probe) 2>/dev/null
overlay_write_rc=$?
/usr/bin/rm -f /var/tmp/.frico_overlay_rw_probe 2>/dev/null || true
echo "FRICO_NATIVE_OVERLAY_WRITE_RC=$overlay_write_rc"
"""
        overlay_services_block = """
if /usr/bin/getent passwd dbus >/dev/null 2>&1; then
    echo "FRICO_NATIVE_SYSUSERS_DBUS_PRESENT=1"
else
    echo "FRICO_NATIVE_SYSUSERS_DBUS_PRESENT=0"
fi
if [ -f /etc/ld.so.cache ]; then
    ld_cache_sz=$(/usr/bin/stat -c '%s' /etc/ld.so.cache 2>/dev/null || echo 0)
else
    ld_cache_sz=0
fi
echo "FRICO_NATIVE_LD_SO_CACHE_SIZE=$ld_cache_sz"

# Report random-seed presence & byte count ONLY; NEVER print seed contents.
if [ -f /var/lib/systemd/random-seed ]; then
    rseed_sz=$(/usr/bin/stat -c '%s' /var/lib/systemd/random-seed 2>/dev/null || echo 0)
else
    rseed_sz=0
fi
echo "FRICO_NATIVE_RANDOM_SEED_SIZE=$rseed_sz"

if [ -S /run/dbus/system_bus_socket ]; then
    echo "FRICO_NATIVE_DBUS_SOCKET_PRESENT=1"
else
    echo "FRICO_NATIVE_DBUS_SOCKET_PRESENT=0"
fi

dbus_names=$(/usr/bin/dbus-send --system --print-reply --dest=org.freedesktop.DBus --reply-timeout=3000 /org/freedesktop/DBus org.freedesktop.DBus.ListNames 2>/dev/null)
dbus_list_rc=$?
dbus_unique_count=0
systemd1_listed=0
login1_listed=0
echo "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN"
while read -r type value; do
    case "$type:$value" in
        'method:return '*)
            echo "method return"
            ;;
        'string:"org.freedesktop.DBus"')
            echo 'string "org.freedesktop.DBus"'
            ;;
        'string:"org.freedesktop.systemd1"')
            echo 'string "org.freedesktop.systemd1"'
            systemd1_listed=1
            ;;
        'string:"org.freedesktop.login1"')
            echo 'string "org.freedesktop.login1"'
            login1_listed=1
            ;;
        'string:":'*)
            ((dbus_unique_count += 1))
            ;;
    esac
done <<< "$dbus_names"
echo "unique connections: $dbus_unique_count"
echo "FRICO_NATIVE_DBUS_LIST_NAMES_END"
echo "FRICO_NATIVE_DBUS_LIST_NAMES_RC=$dbus_list_rc"

# Query only owned names, without activating a service or printing reply bodies or errors.
if [ "$dbus_list_rc" -eq 0 ] && [ "$systemd1_listed" -eq 1 ]; then
    systemd1_reply=$(/usr/bin/busctl --system --timeout=3s --auto-start=no call \\
        org.freedesktop.systemd1 /org/freedesktop/systemd1 \\
        org.freedesktop.DBus.Properties Get ss org.freedesktop.systemd1.Manager Architecture 2>/dev/null)
    echo "FRICO_NATIVE_SYSTEMD1_QUERY_RC=$?"
    if [ "$systemd1_reply" = 'v s "arm64"' ]; then
        echo "FRICO_NATIVE_SYSTEMD1_REPLY_VALID=1"
    else
        echo "FRICO_NATIVE_SYSTEMD1_REPLY_VALID=0"
    fi
fi
if [ "$dbus_list_rc" -eq 0 ] && [ "$login1_listed" -eq 1 ]; then
    login1_reply=$(/usr/bin/busctl --system --timeout=3s --auto-start=no call \\
        org.freedesktop.login1 /org/freedesktop/login1 \\
        org.freedesktop.DBus.Properties Get ss org.freedesktop.login1.Manager IdleHint 2>/dev/null)
    echo "FRICO_NATIVE_LOGIN1_QUERY_RC=$?"
    case "$login1_reply" in
        'v b true'|'v b false') echo "FRICO_NATIVE_LOGIN1_REPLY_VALID=1" ;;
        *) echo "FRICO_NATIVE_LOGIN1_REPLY_VALID=0" ;;
    esac
fi
"""
        root_pass_cond = '[ "$root_fstype" = "overlay" ] && [ "$lower_fstype" = "ext4" ] && [ "$lower_write_rc" -ne 0 ] && [ "$overlay_write_rc" -eq 0 ] && [ "$dbus_list_rc" -eq 0 ]'
    else:
        root_mount_checks = """
(echo "ro-probe" > /.frico_ro_probe) 2>/dev/null
root_write_rc=$?
echo "FRICO_NATIVE_ROOT_WRITE_RC=$root_write_rc"
"""
        root_pass_cond = '[ "$root_fstype" = "ext4" ] && [ "$root_write_rc" -ne 0 ]'

    return f"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Ephemeral external probe running inside /run tmpfs using ONLY genuine native rootfs binaries.
set -u
export PATH=/usr/bin:/bin

echo "FRICO_NATIVE_PROBE_START=1"
if [ -n "${{INVOCATION_ID:-}}" ]; then
    echo "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present"
else
    echo "FRICO_NATIVE_SYSTEMD_INVOCATION_ID="
fi
echo "FRICO_NATIVE_UNAME_S=$(/usr/bin/uname -s)"
echo "FRICO_NATIVE_UNAME_M=$(/usr/bin/uname -m)"
echo "FRICO_NATIVE_UNAME_R=$(/usr/bin/uname -r)"
echo "FRICO_NATIVE_PAGESIZE=$(/usr/bin/getconf PAGESIZE 2>/dev/null || true)"
echo "FRICO_NATIVE_LONG_BIT=$(/usr/bin/getconf LONG_BIT 2>/dev/null || true)"
echo "FRICO_NATIVE_GLIBC_CONF=$(/usr/bin/getconf GNU_LIBC_VERSION 2>/dev/null || true)"
echo "FRICO_NATIVE_PID1_COMM=$(/usr/bin/cat /proc/1/comm 2>/dev/null || true)"
echo "FRICO_NATIVE_PID1_EXE=$(/usr/bin/readlink /proc/1/exe 2>/dev/null || true)"
echo "FRICO_NATIVE_SYSTEMCTL_VERSION=$(/usr/bin/systemctl --version 2>/dev/null | /usr/bin/head -n 1 || true)"
echo "FRICO_NATIVE_DETECT_VIRT=$(/usr/bin/systemd-detect-virt 2>/dev/null || true)"
echo "FRICO_NATIVE_BASH_VERSION=$(/usr/bin/bash --version 2>/dev/null | /usr/bin/head -n 1 || true)"
echo "FRICO_NATIVE_COREUTILS_VERSION=$(/usr/bin/uname --version 2>/dev/null | /usr/bin/head -n 1 || true)"

if [ -r /proc/version ]; then
    read -r proc_os proc_version proc_release _ < /proc/version || proc_release=""
    if [ "$proc_os $proc_version" = "Linux version" ]; then
        echo "FRICO_NATIVE_PROC_VERSION=Linux version $proc_release"
    fi
fi

os_id=""
os_codename=""
if [ -r /usr/lib/os-release ]; then
    while IFS='=' read -r k v; do
        v="${{v#\\"}}"; v="${{v%\\"}}"
        case "$k" in
            ID) os_id="$v" ;;
            VERSION_CODENAME) os_codename="$v" ;;
        esac
    done < /usr/lib/os-release
fi
echo "FRICO_NATIVE_OS_ID=$os_id"
echo "FRICO_NATIVE_OS_CODENAME=$os_codename"
echo "FRICO_NATIVE_OS_RELEASE_LINK=$(/usr/bin/readlink /etc/os-release 2>/dev/null || true)"
echo "FRICO_NATIVE_OPENXR_ACTIVE_LINK=$(/usr/bin/readlink /etc/openxr/1/active_runtime.json 2>/dev/null || true)"

if [ -e /etc/machine-id ]; then
    echo "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=1"
else
    echo "FRICO_NATIVE_ETC_MACHINE_ID_PRESENT=0"
fi
if [ -r /etc/machine-id ]; then
    IFS= read -r mid_val < /etc/machine-id || mid_val=""
    echo "FRICO_NATIVE_ETC_MACHINE_ID_LEN=${{#mid_val}}"
else
    echo "FRICO_NATIVE_ETC_MACHINE_ID_LEN=0"
fi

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
    sys_target=$(/usr/bin/readlink -f "/sys/dev/block/$root_majmin" 2>/dev/null || true)
    root_block_dev="${{sys_target##*/}}"
fi
echo "FRICO_NATIVE_ROOT_FSTYPE=$root_fstype"
echo "FRICO_NATIVE_ROOT_SOURCE=$root_source"
echo "FRICO_NATIVE_ROOT_DEV_MAJMIN=$root_majmin"
echo "FRICO_NATIVE_ROOT_BLOCK_DEV=$root_block_dev"
echo "FRICO_NATIVE_ROOT_OPTS=$root_opts"
echo "FRICO_NATIVE_RUN_FSTYPE=$run_fstype"
{root_mount_checks}
clean_root_ok=1
dirty_paths=""
{clean_checks}
echo "FRICO_NATIVE_ROOT_CLEAN=$clean_root_ok"
echo "FRICO_NATIVE_ROOT_DIRTY_PATHS=${{dirty_paths# }}"

{hash_block}

all_ld_ok=1
{ld_section}
echo "FRICO_NATIVE_ALL_LD_OK=$all_ld_ok"
{overlay_services_block}{standalone_block}{ext_xr_block}{ext_drv_block}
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
    echo "FRICO_NATIVE_PROBE_RAN=1"
    exit 17
elif {root_pass_cond} && [ "$clean_root_ok" -eq 1 ] && [ "$all_ld_ok" -eq 1 ] && [ "$handshake_ok" -eq 1 ]{standalone_cond}{ext_xr_cond}{ext_drv_cond}; then
    echo "FRICO_VM_RESULT=PASS"
    echo "FRICO_NATIVE_PROBE_RAN=1"
    exit 0
else
    echo "FRICO_VM_RESULT=FAIL"
    echo "FRICO_NATIVE_PROBE_RAN=1"
    exit 18
fi
"""


def render_native_guest_report_script(
    *,
    ephemeral_overlay: bool = False,
    has_standalone_session: bool = False,
) -> str:
    """Render ephemeral /run/frico-native-check/report.sh to query genuine PID 1 states before poweroff."""
    pairs = [
        '"OK:frico-native-ok.service"',
        '"FAIL:frico-native-deliberate-fail.service"',
        '"PROBE:frico-native-probe.service"',
    ]
    if ephemeral_overlay:
        pairs.extend(
            [
                '"SYSUSERS:systemd-sysusers.service"',
                '"LDCONFIG:ldconfig.service"',
                '"RANDOMSEED:systemd-random-seed.service"',
                '"DBUSSOCK:dbus.socket"',
                '"DBUSBROKER:dbus-broker.service"',
                '"LOGIND:systemd-logind.service"',
            ]
        )
        if has_standalone_session:
            pairs.append('"UNPRIVSA:frico-native-standalone-unpriv.service"')
    pair_list = " ".join(pairs)
    failed_units_status = 'echo "FRICO_NATIVE_FAILED_UNITS_RC=$failed_units_rc"' if ephemeral_overlay else ""
    return f"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Ephemeral report script querying genuine systemd PID 1 unit states before clean poweroff.
set -u
export PATH=/usr/bin:/bin

for pair in {pair_list}; do
    tag="${{pair%%:*}}"
    unit="${{pair#*:}}"
    echo "FRICO_NATIVE_${{tag}}_ACTIVE_STATE=$(/usr/bin/systemctl show -p ActiveState --value "$unit" 2>/dev/null || true)"
    echo "FRICO_NATIVE_${{tag}}_SUB_STATE=$(/usr/bin/systemctl show -p SubState --value "$unit" 2>/dev/null || true)"
    echo "FRICO_NATIVE_${{tag}}_RESULT=$(/usr/bin/systemctl show -p Result --value "$unit" 2>/dev/null || true)"
    echo "FRICO_NATIVE_${{tag}}_EXIT_STATUS=$(/usr/bin/systemctl show -p ExecMainStatus --value "$unit" 2>/dev/null || true)"
done

echo "FRICO_NATIVE_FAILED_UNITS_BEGIN"
/usr/bin/systemctl list-units --failed --no-legend --no-pager --plain --full 2>/dev/null
failed_units_rc=$?
echo "FRICO_NATIVE_FAILED_UNITS_END"
{failed_units_status}
echo "FRICO_NATIVE_REPORT_COMPLETE=1"
echo "FRICO_NATIVE_SHUTDOWN_REQUEST=1"
exit 0
"""


def _render_ephemeral_systemd_units(
    *,
    ephemeral_overlay: bool = False,
    has_standalone_session: bool = False,
    request_logind: bool = False,
) -> dict[str, str]:
    target_wants = [
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
        "frico-native-report.service",
    ]
    probe_after = [
        "basic.target",
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
    ]
    report_deps = [
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
    ]
    if ephemeral_overlay:
        bus_units = ["dbus.socket", "dbus.service"]
        if request_logind:
            bus_units.append(LOGIND_UNIT)
        target_wants = bus_units + target_wants
        probe_after.extend(bus_units)
        report_deps = bus_units + report_deps
        if has_standalone_session:
            target_wants.append("frico-native-standalone-unpriv.service")
            probe_after.append("frico-native-standalone-unpriv.service")
            report_deps.append("frico-native-standalone-unpriv.service")

    units = {
        NATIVE_BOOT_TARGET: f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unmodified Native Filesystem Boot Check Target
Requires=basic.target
After=basic.target
Wants={" ".join(target_wants)}
AllowIsolate=yes
""",
        "frico-native-ok.service": """# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Success Control Service
After=basic.target
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-deliberate-fail.service": """# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Deliberate Failure Control Service
After=basic.target
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
ExecStart=/usr/bin/bash -c 'exit 42'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-probe.service": f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unmodified Native Userspace and XR Linkage Probe
After={" ".join(probe_after)}
Before=frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/bash /run/frico-native-check/probe.sh
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-report.service": f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Report and Clean Poweroff
After=basic.target {" ".join(report_deps)}
Wants={" ".join(report_deps)}
SuccessAction=poweroff
FailureAction=poweroff

[Service]
Type=oneshot
ExecStart=/usr/bin/bash /run/frico-native-check/report.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
    }
    if ephemeral_overlay and has_standalone_session:
        units["frico-native-standalone-unpriv.service"] = """# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unprivileged Standalone Preflight Check (DynamicUser, No Launch)
After=basic.target dbus.socket dbus.service frico-native-ok.service frico-native-deliberate-fail.service
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
DynamicUser=yes
RuntimeDirectory=frico-standalone-xdg
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/bash /run/frico-native-check/standalone-unpriv.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""
    return units
