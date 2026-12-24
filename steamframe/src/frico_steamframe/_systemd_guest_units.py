# SPDX-License-Identifier: MIT
"""Static initramfs-only systemd smoke units and scripts."""

from __future__ import annotations

FRICO_SMOKE_TARGET = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU smoke target only (auto-powers off).
[Unit]
Description=Frico Steam Frame FOSS systemd PID 1 Verification Target
Requires=basic.target
After=basic.target
Wants=frico-steamframe-ok.service frico-steamframe-deliberate-fail.service frico-steamframe-report.service
AllowIsolate=yes
"""

FRICO_OK_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: isolated QEMU smoke probe service.
[Unit]
Description=Frico Steam Frame Probe Service (Expected Success)
After=basic.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/libexec/frico/frico-steamframe-ok.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_FAIL_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: deliberate failure service (exit 42) for PID 1 testing.
[Unit]
Description=Frico Steam Frame Probe Service (Deliberate Failure rc=42)
After=basic.target frico-steamframe-ok.service

[Service]
Type=oneshot
ExecStart=/usr/libexec/frico/frico-steamframe-fail.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_REPORT_SERVICE = """# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: reports unit states and triggers QEMU poweroff.
[Unit]
Description=Frico Steam Frame Status Reporter and Clean Poweroff
After=basic.target frico-steamframe-ok.service frico-steamframe-deliberate-fail.service
SuccessAction=poweroff
FailureAction=poweroff

[Service]
Type=oneshot
ExecStart=/usr/libexec/frico/frico-steamframe-report.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""

FRICO_OK_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: verifies AArch64 Steam Frame systemd PID 1 runtime.
set -u
export PATH=/usr/bin:/bin

echo "FRICO_SF_OK_SERVICE_START=1"
echo "FRICO_SF_UNAME_S=$(/usr/bin/uname -s)"
echo "FRICO_SF_UNAME_M=$(/usr/bin/uname -m)"
echo "FRICO_SF_UNAME_R=$(/usr/bin/uname -r)"
echo "FRICO_SF_PAGESIZE=$(/usr/bin/getconf PAGESIZE)"
echo "FRICO_SF_LONG_BIT=$(/usr/bin/getconf LONG_BIT)"
echo "FRICO_SF_GLIBC_CONF=$(/usr/bin/getconf GNU_LIBC_VERSION)"
echo "FRICO_SF_BASH_VERSION=$BASH_VERSION"

pid1_comm=""
if [ -r /proc/1/comm ]; then
    IFS= read -r pid1_comm < /proc/1/comm || pid1_comm=""
fi
echo "FRICO_SF_PID1_COMM=$pid1_comm"
pid1_exe=$(/usr/bin/readlink /proc/1/exe 2>/dev/null || true)
echo "FRICO_SF_PID1_EXE=$pid1_exe"

os_id=""
os_codename=""
if [ -r /etc/os-release ]; then
    while IFS= read -r line; do
        case "$line" in
            ID=*) os_id="${line#ID=}" ;;
            VERSION_CODENAME=*) os_codename="${line#VERSION_CODENAME=}" ;;
        esac
    done < /etc/os-release
fi
echo "FRICO_SF_OS_ID=$os_id"
echo "FRICO_SF_OS_CODENAME=$os_codename"

sc_ver=$(/usr/bin/systemctl --version 2>/dev/null | /usr/bin/head -n 1 || true)
echo "FRICO_SF_SYSTEMCTL_VERSION=$sc_ver"

systemd_sha=$(/usr/bin/sha256sum /usr/lib/systemd/systemd)
libsystemd_sha=$(/usr/bin/sha256sum /usr/lib/libsystemd.so.0.40.0)
libc_sha=$(/usr/bin/sha256sum /usr/lib/libc.so.6)
echo "FRICO_SF_SYSTEMD_SHA256=${systemd_sha%% *}"
echo "FRICO_SF_LIBSYSTEMD_SHA256=${libsystemd_sha%% *}"
echo "FRICO_SF_LIBC_SHA256=${libc_sha%% *}"

echo "FRICO_SF_OK_SERVICE_RAN=1"
exit 0
"""

FRICO_FAIL_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: deliberately exits 42 to verify PID 1 failure handling.
set -u
export PATH=/usr/bin:/bin

echo "FRICO_SF_FAIL_SERVICE_RAN=1"
echo "FRICO_SF_FAIL_SERVICE_INTENDED_RC=42"
exit 42
"""

FRICO_REPORT_SCRIPT = r"""#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# NON-DEPLOYMENT VERIFICATION ARTIFACT: queries live PID 1 unit states before SuccessAction=poweroff.
set -u
export PATH=/usr/bin:/bin

ok_is_active=$(/usr/bin/systemctl is-active frico-steamframe-ok.service 2>/dev/null || true)
ok_active=$(/usr/bin/systemctl show -p ActiveState --value frico-steamframe-ok.service 2>/dev/null || true)
ok_sub=$(/usr/bin/systemctl show -p SubState --value frico-steamframe-ok.service 2>/dev/null || true)
ok_result=$(/usr/bin/systemctl show -p Result --value frico-steamframe-ok.service 2>/dev/null || true)
ok_status=$(/usr/bin/systemctl show -p ExecMainStatus --value frico-steamframe-ok.service 2>/dev/null || true)

fail_is_failed=$(/usr/bin/systemctl is-failed frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_active=$(/usr/bin/systemctl show -p ActiveState --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_sub=$(/usr/bin/systemctl show -p SubState --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_result=$(/usr/bin/systemctl show -p Result --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)
fail_status=$(/usr/bin/systemctl show -p ExecMainStatus --value frico-steamframe-deliberate-fail.service 2>/dev/null || true)

sys_state=$(/usr/bin/systemctl is-system-running 2>/dev/null || true)

echo "FRICO_SF_OK_IS_ACTIVE=$ok_is_active"
echo "FRICO_SF_OK_ACTIVE_STATE=$ok_active"
echo "FRICO_SF_OK_SUB_STATE=$ok_sub"
echo "FRICO_SF_OK_RESULT=$ok_result"
echo "FRICO_SF_OK_EXIT_STATUS=$ok_status"

echo "FRICO_SF_FAIL_IS_FAILED=$fail_is_failed"
echo "FRICO_SF_FAIL_ACTIVE_STATE=$fail_active"
echo "FRICO_SF_FAIL_SUB_STATE=$fail_sub"
echo "FRICO_SF_FAIL_RESULT=$fail_result"
echo "FRICO_SF_FAIL_EXIT_STATUS=$fail_status"

echo "FRICO_SF_SYSTEM_STATE=$sys_state"
echo "FRICO_SF_REPORT_COMPLETE=1"
echo "FRICO_SF_SHUTDOWN_REQUEST=1"
exit 0
"""

MINIMAL_NSSWITCH_CONF = """# SPDX-License-Identifier: MIT
# Minimal files-only NSS configuration for isolated QEMU verification guests.
passwd: files
group: files
shadow: files
hosts: files
"""

BASE_GUEST_DIRS: tuple[str, ...] = (
    "usr",
    "usr/bin",
    "usr/lib",
    "usr/lib/systemd",
    "usr/lib/systemd/system",
    "usr/libexec",
    "usr/libexec/frico",
    "etc",
    "etc/systemd",
    "etc/systemd/system",
    "dev",
    "proc",
    "sys",
    "tmp",
    "run",
    "var",
    "var/tmp",
    "root",
)
