# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned native boot paths, console fields and result types."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Any

NATIVE_BOOT_TARGET = "frico-native-check.target"
NATIVE_SYSTEMD_PATH = "/usr/lib/systemd/systemd"
SYSTEMD_BUS_NAMES = ("org.freedesktop.systemd1", "org.freedesktop.login1")
LOGIND_UNIT = "systemd-logind.service"
MAX_NATIVE_EXT4_BYTES = 1024 * 1024 * 1024  # Matches frico_system ResourceLimits.
MAX_MANIFEST_JSON_BYTES = 32 * 1024 * 1024

# VM/test artifacts and overrides forbidden in the clean native ext4 root.
FORBIDDEN_NATIVE_SUBSTRINGS: tuple[str, ...] = (
    "frico-steamframe-",
    "frico-vm-",
    "frico-native-check",
    "frico_mock_runtime",
    "libfrico_mock_openxr_runtime",
    "frico-xr-probe",
    "frico-driver-smoke",
    "libvulkan_lvp",
    "lvp_icd",
    "XrApiLayer_VALVE_fdm_injection",
)
FORBIDDEN_NATIVE_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "init",
        "etc/hostname",
        "usr/bin/busybox",
        "etc/systemd/system/default.target",
    }
)


STANDALONE_LIBEXEC_DIR = "usr/libexec/frico"
STANDALONE_HELPER_REL = "usr/libexec/frico/pico4-monado-standalone"
IDENTITY_REL = "usr/libexec/frico/pico4-xr-identity"
STANDALONE_UNIT_REL = "usr/lib/systemd/user/frico-pico4-monado.service"
DSP_HELPER_REL = "usr/libexec/frico/pico4-dsp-runtime"

# Empty and uninitialized values allowed on a clean read-only root (systemd machine-id(5)).
ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S: frozenset[str] = frozenset(
    {
        hashlib.sha256(b"").hexdigest(),
        hashlib.sha256(b"uninitialized\n").hexdigest(),
    }
)

# Required files for genuine systemd PID 1 boot.
REQUIRED_NATIVE_ROOT_PATHS: tuple[str, ...] = (
    "usr/lib/systemd/systemd",
    "usr/lib/systemd/systemd-shutdown",
    "usr/lib/os-release",
    "etc/os-release",
    "usr/bin/bash",
    "usr/bin/systemctl",
    "usr/bin/uname",
    "usr/bin/sha256sum",
    "usr/bin/readlink",
    "usr/bin/head",
    "usr/bin/getconf",
    "usr/bin/true",
    "usr/lib/ld-linux-aarch64.so.1",
    "usr/lib/libc.so.6",
    "usr/share/frico/assembly-info.json",
)

# (Relative path, console field name, required on every native root.)
NATIVE_KEY_DIGEST_CHECKS: tuple[tuple[str, str, bool], ...] = (
    ("usr/lib/systemd/systemd", "FRICO_NATIVE_SYSTEMD_SHA256", True),
    ("usr/lib/libsystemd.so.0.40.0", "FRICO_NATIVE_LIBSYSTEMD_SHA256", True),
    ("usr/lib/libc.so.6", "FRICO_NATIVE_LIBC_SHA256", True),
    ("usr/share/frico/assembly-info.json", "FRICO_NATIVE_ASSEMBLY_INFO_SHA256", True),
    ("usr/lib/libopenxr_loader.so.1.1.53", "FRICO_NATIVE_OPENXR_LOADER_SHA256", True),
    ("usr/lib/libopenxr_monado.so", "FRICO_NATIVE_OPENXR_MONADO_SHA256", True),
    (
        "usr/share/openxr/1/openxr_monado.json",
        "FRICO_NATIVE_OPENXR_MONADO_JSON_SHA256",
        True,
    ),
    (
        "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        "FRICO_NATIVE_DRIVER_MONADO_SHA256",
        True,
    ),
    ("usr/bin/monado-service", "FRICO_NATIVE_MONADO_SERVICE_SHA256", True),
    ("usr/lib/libbasalt.so.2.0.1", "FRICO_NATIVE_BASALT_SHA256", True),
    ("usr/lib/libvulkan.so.1.4.328", "FRICO_NATIVE_LIBVULKAN_SHA256", False),
    (
        "usr/share/steamos-manager/devices/pico-phoenix.toml",
        "FRICO_NATIVE_MANAGER_PROFILE_SHA256",
        False,
    ),
    (STANDALONE_HELPER_REL, "FRICO_NATIVE_STANDALONE_HELPER_SHA256", False),
    (STANDALONE_UNIT_REL, "FRICO_NATIVE_STANDALONE_UNIT_SHA256", False),
    (DSP_HELPER_REL, "FRICO_NATIVE_DSP_HELPER_SHA256", False),
    (IDENTITY_REL, "FRICO_NATIVE_XR_IDENTITY_SHA256", False),
)


NATIVE_LD_LIST_BASE_TARGETS: tuple[str, ...] = (
    "/usr/lib/libopenxr_loader.so.1.1.53",
    "/usr/bin/hexagonrpcd",
)


NATIVE_LD_LIST_XR_EXTENDED_TARGETS: tuple[str, ...] = (
    "/usr/lib/libopenxr_monado.so",
    "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
    "/usr/lib/libbasalt.so.2.0.1",
    "/usr/bin/monado-service",
    "/usr/bin/monado-ctl",
    "/usr/lib/libVkLayer_PICO4_swapchain_usage.so",
    "/usr/bin/pico4-openxr-display",
    "/usr/bin/pico4-openxr-pose",
    "/usr/bin/pico4-roomview",
    "/usr/bin/pico4-vulkan-test",
)


GUEST_CLEANLINESS_ABSENT_PATHS: tuple[str, ...] = (
    "/usr/bin/busybox",
    "/init",
    "/etc/openxr/frico_mock_runtime.json",
    "/usr/lib/libfrico_mock_openxr_runtime.so",
    "/usr/bin/frico-xr-probe",
    "/usr/bin/frico-driver-smoke",
    "/etc/systemd/system/frico-steamframe-smoke.target",
    "/etc/systemd/system/frico-vm-joint-probe.service",
)


class NativeBootError(RuntimeError):
    """Raised when native bundle verification, bootstrap assembly, or QEMU execution fails."""


@dataclass(frozen=True)
class NativeBootVerification:
    passed: bool
    bundle_dir: str
    kernel_path: str | None
    kernel_sha256: str | None
    ext4_path: str | None
    ext4_manifest_path: str | None
    ext4_sha256: str | None
    ext4_size_bytes: int
    ext4_entry_count: int
    bundle_manifest_sha256: str | None
    profile_capabilities: dict[str, Any]
    expected_guest_digests: dict[str, str]
    ld_list_targets: tuple[str, ...]
    static_profile_gaps: tuple[dict[str, str], ...]
    external_probe_digests: dict[str, str]
    bootstrap_packages: tuple[dict[str, Any], ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "bundle_dir": self.bundle_dir,
            "kernel_path": self.kernel_path,
            "kernel_sha256": self.kernel_sha256,
            "ext4_path": self.ext4_path,
            "ext4_manifest_path": self.ext4_manifest_path,
            "ext4_sha256": self.ext4_sha256,
            "ext4_size_bytes": self.ext4_size_bytes,
            "ext4_entry_count": self.ext4_entry_count,
            "bundle_manifest_sha256": self.bundle_manifest_sha256,
            "profile_capabilities": dict(self.profile_capabilities),
            "expected_guest_digests": dict(self.expected_guest_digests),
            "ld_list_targets": list(self.ld_list_targets),
            "static_profile_gaps": [dict(g) for g in self.static_profile_gaps],
            "external_probe_digests": dict(self.external_probe_digests),
            "bootstrap_packages": [dict(p) for p in self.bootstrap_packages],
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ParsedNativeConsole:
    fields: dict[str, str]
    ld_list_outputs: dict[str, tuple[str, str]]  # target -> (stdout, stderr)
    failed_units: tuple[str, ...]
    xr_monado_json_raw: str | None
    xr_monado_stderr_raw: str | None
    xr_driver_json_raw: str | None
    xr_vit_json_raw: str | None
    standalone_check_json_raw: str | None
    standalone_check_stderr_raw: str | None
    dbus_list_names_raw: str | None
    systemd_banner_seen: bool
    steamos_welcome_seen: bool
    missing_machine_id_ro_logged: bool
    power_down_seen: bool
    truncated: bool


@dataclass(frozen=True)
class NativeBootReport:
    overall_passed: bool
    bundle_dir: str
    kernel_path: str
    kernel_sha256: str
    ext4_path: str
    ext4_sha256_before: str
    ext4_sha256_after: str
    ext4_size_before: int
    ext4_size_after: int
    ext4_byte_identical: bool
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
    console_truncated: bool
    ephemeral_instrumentation: dict[str, Any]
    profile_capabilities: dict[str, Any]
    profile_gaps_observed: tuple[dict[str, str], ...]
    failed_units_observed: tuple[str, ...]
    unexpected_failed_units: tuple[str, ...]
    guest_fields: dict[str, str]
    ld_list_results: dict[str, dict[str, Any]]
    external_monado_abi_report: dict[str, Any] | None
    external_driver_smoke_report: dict[str, Any] | None
    checks: dict[str, bool]
    failures: tuple[str, ...]
    standalone_check_report: dict[str, Any] | None = None
    ephemeral_overlay: bool = False
    system_services_report: dict[str, Any] | None = None
    scope_boundaries: dict[str, Any] = field(default_factory=dict)
    console_output: str = ""

    def to_dict(self, *, include_console: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "overall_passed": self.overall_passed,
            "bundle_dir": self.bundle_dir,
            "kernel_path": self.kernel_path,
            "kernel_sha256": self.kernel_sha256,
            "ext4_path": self.ext4_path,
            "ext4_sha256_before": self.ext4_sha256_before,
            "ext4_sha256_after": self.ext4_sha256_after,
            "ext4_size_before": self.ext4_size_before,
            "ext4_size_after": self.ext4_size_after,
            "ext4_byte_identical": self.ext4_byte_identical,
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
            "console_truncated": self.console_truncated,
            "ephemeral_instrumentation": dict(self.ephemeral_instrumentation),
            "profile_capabilities": dict(self.profile_capabilities),
            "profile_gaps_observed": [dict(g) for g in self.profile_gaps_observed],
            "failed_units_observed": list(self.failed_units_observed),
            "unexpected_failed_units": list(self.unexpected_failed_units),
            "guest_fields": dict(self.guest_fields),
            "ld_list_results": {k: dict(v) for k, v in self.ld_list_results.items()},
            "external_monado_abi_report": self.external_monado_abi_report,
            "external_driver_smoke_report": self.external_driver_smoke_report,
            "standalone_check_report": self.standalone_check_report,
            "ephemeral_overlay": self.ephemeral_overlay,
            "system_services_report": self.system_services_report,
            "checks": dict(self.checks),
            "failures": list(self.failures),
            "scope_boundaries": dict(self.scope_boundaries),
        }
        if include_console:
            payload["console_output"] = self.console_output
        return payload


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _has_systemd_bus_policy(capabilities: dict[str, Any], name: str) -> bool:
    policies = capabilities.get("systemd_dbus_policies", {})
    return bool(policies.get(name, capabilities.get("has_systemd_dbus_policies")))
