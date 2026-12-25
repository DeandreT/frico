# SPDX-License-Identifier: MIT
"""Static initramfs-only systemd smoke units."""

from __future__ import annotations

FRICO_SMOKE_HELPER_RELPATH = "usr/libexec/frico/frico-steamframe-smoke"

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
ExecStart=/usr/libexec/frico/frico-steamframe-smoke ok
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
ExecStart=/usr/libexec/frico/frico-steamframe-smoke fail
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
ExecStart=/usr/libexec/frico/frico-steamframe-smoke report
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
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
