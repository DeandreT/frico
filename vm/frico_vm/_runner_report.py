# SPDX-License-Identifier: MIT
"""Public report for the isolated QEMU boot probe."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class BootProbeReport:
    manifest_name: str
    kernel_profile: str
    kernel_sha256: str
    kernel_pinned: bool
    root_mode: str
    initramfs_provenance: str
    initramfs_sha256: str | None
    ext4_sha256_before: str | None
    ext4_sha256_after: str | None
    init_path: str
    systemd_unit: str | None
    expect_xr: bool
    execution_mode: str
    qemu_binary: str
    qemu_command: tuple[str, ...]
    cpu_model: str
    memory_mb: int
    smp: int
    probe_mode: str
    nonce: str
    handshake_sent: bool
    qemu_exit_code: int | None
    timed_out: bool
    elapsed_seconds: float
    checks: dict[str, bool]
    failures: tuple[str, ...]
    overall_passed: bool
    guest_fields: dict[str, str]
    ldd_bash_lines: tuple[str, ...]
    xr_ldd_loader_lines: tuple[str, ...]
    xr_ldd_probe_lines: tuple[str, ...]
    xr_positive_report: dict[str, Any] | None
    xr_negative_report: dict[str, Any] | None
    console_output: str
    console_truncated: bool
    scope_boundaries: dict[str, Any]
    steamframe: bool = False
    steamframe_fields: dict[str, str] = field(default_factory=dict)
    xr_ldd_monado_lines: tuple[str, ...] = ()
    xr_monado_client_abi_report: dict[str, Any] | None = None
    expect_driver_smoke: bool = False
    xr_driver_smoke_report: dict[str, Any] | None = None

    def to_dict(self, *, include_console: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "kernel_sha256": self.kernel_sha256,
            "kernel_pinned": self.kernel_pinned,
            "root_mode": self.root_mode,
            "steamframe": self.steamframe,
            "initramfs_provenance": self.initramfs_provenance,
            "initramfs_sha256": self.initramfs_sha256,
            "ext4_sha256_before": self.ext4_sha256_before,
            "ext4_sha256_after": self.ext4_sha256_after,
            "init_path": self.init_path,
            "systemd_unit": self.systemd_unit,
            "expect_xr": self.expect_xr,
            "expect_driver_smoke": self.expect_driver_smoke,
            "execution_mode": self.execution_mode,
            "qemu_binary": self.qemu_binary,
            "qemu_command": list(self.qemu_command),
            "cpu_model": self.cpu_model,
            "memory_mb": self.memory_mb,
            "smp": self.smp,
            "probe_mode": self.probe_mode,
            "nonce": self.nonce,
            "handshake_sent": self.handshake_sent,
            "qemu_exit_code": self.qemu_exit_code,
            "timed_out": self.timed_out,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "checks": dict(self.checks),
            "failures": list(self.failures),
            "overall_passed": self.overall_passed,
            "guest_fields": dict(self.guest_fields),
            "ldd_bash_lines": list(self.ldd_bash_lines),
            "console_truncated": self.console_truncated,
            "scope_boundaries": dict(self.scope_boundaries),
            "boot_ready": False,
            "suitable_for_device_deployment": False,
        }
        if self.steamframe:
            payload["steamframe_fields"] = dict(self.steamframe_fields)
        if self.expect_xr:
            payload["xr_ldd_loader_lines"] = list(self.xr_ldd_loader_lines)
            payload["xr_ldd_probe_lines"] = list(self.xr_ldd_probe_lines)
            payload["xr_positive_report"] = self.xr_positive_report
            payload["xr_negative_report"] = self.xr_negative_report
            if self.steamframe:
                payload["xr_ldd_monado_lines"] = list(self.xr_ldd_monado_lines)
                payload["xr_monado_client_abi_report"] = (
                    self.xr_monado_client_abi_report
                )
                if self.expect_driver_smoke:
                    payload["xr_driver_smoke_report"] = self.xr_driver_smoke_report
        if include_console:
            payload["console_output"] = self.console_output
        return payload
