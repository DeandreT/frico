# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Wire the non-deployment static Rust Steam Frame guest probe and systemd entries."""

from __future__ import annotations

from pathlib import Path
import stat

from . import _joint_probe_bin
from ._ext4_root_contract import Ext4RootError
from ._joint_probe_bin import (
    JOINT_PROBE_BIN_PATH,
    JOINT_PROBE_OPTIONS_PATH,
    _validate_joint_probe_elf,
    encode_joint_probe_options,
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
ExecStart=/usr/libexec/frico/frico-vm-joint-probe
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
    """Fail-closed stub; generated shell scripts were replaced by the static Rust probe."""
    _ = (enable_xr, mock_profile, enable_driver_smoke)
    raise Ext4RootError(
        "Generated shell joint probe scripts were retired; "
        "use the static Rust helper via build_frico_joint_systemd_entries()"
    )


def build_frico_joint_systemd_entries(
    *,
    enable_xr: bool,
    mock_profile: str = "steam_frame_ref",
    enable_driver_smoke: bool = False,
    scratch: Path | None = None,
) -> list[CpioEntry]:
    """Return non-deployment systemd service and static Rust helper entries."""
    if type(enable_xr) is not bool or type(enable_driver_smoke) is not bool:
        raise Ext4RootError("Joint probe mode flags must be booleans")
    options_bytes = encode_joint_probe_options(
        enable_xr=enable_xr,
        mock_profile=mock_profile if enable_xr else None,
        enable_driver_smoke=enable_driver_smoke,
    )
    helper_elf = _joint_probe_bin._build_joint_probe_bin(scratch)
    _validate_joint_probe_elf(helper_elf)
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
            path=JOINT_PROBE_BIN_PATH,
            mode=stat.S_IFREG | 0o755,
            data=helper_elf,
        ),
        CpioEntry(
            path=JOINT_PROBE_OPTIONS_PATH,
            mode=stat.S_IFREG | 0o400,
            data=options_bytes,
        ),
    ]
