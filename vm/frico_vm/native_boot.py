# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded read-only QEMU ARM64 boot check for an unmodified Frico native filesystem.

Unlike the instrumented ``run --root-mode ext4 --steamframe`` workflow (which builds a
test-only ext4 image with baked-in smoke units and a mock OpenXR runtime), this module
takes an already-verified Frico native board bundle (``frico_native``) and its clean,
unmodified ARM64 ``ext4`` filesystem, mounts that disk strictly read-only on emulated
NVMe under headless network-free QEMU ``virt,gic-version=3``, boots genuine Steam Frame
``systemd`` from the unmodified native disk as PID 1, and attaches all ephemeral boot
instrumentation strictly externally via a tiny private bootstrap initramfs and ``/run``
tmpfs. Zero files are written into the native ``ext4`` disk, and before/after SHA-256
equality is verified on every run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import gzip
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

from .initramfs import (
    CpioEntry,
    InitramfsError,
    MAX_EXTRACTED_FILE_BYTES,
    encode_cpio_newc,
    extract_allowlisted_entries,
)
from .manifest import (
    DEFAULT_MANIFEST_PATH,
    ManifestError,
    RuntimeManifest,
    inspect_arm64_kernel_image,
    load_manifest,
    resolve_input_file,
    sha256_file,
    validate_aarch64_elf_file,
)
from .runner import (
    ALLOWED_CPUS,
    ALLOWED_PROBE_MODES,
    EXT4_SUPERBLOCK_MAGIC,
    EXT4_SUPERBLOCK_MAGIC_OFFSET,
    MAX_CONSOLE_BYTES,
    MAX_MONADO_STDERR_CHARS,
    NONCE_PATTERN,
    RunnerError,
    _decompress_gzip_kernel,
    _terminate_process_group,
    _try_parse_json_object,
)


NATIVE_BOOT_TARGET = "frico-native-check.target"
NATIVE_SYSTEMD_PATH = "/usr/lib/systemd/systemd"
SYSTEMD_BUS_NAMES = ("org.freedesktop.systemd1", "org.freedesktop.login1")
LOGIND_UNIT = "systemd-logind.service"
MAX_NATIVE_EXT4_BYTES = 1024 * 1024 * 1024  # 1 GiB (matches frico_system ResourceLimits)
MAX_MANIFEST_JSON_BYTES = 32 * 1024 * 1024
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

# Substrings & exact paths that must NEVER appear inside a clean unmodified native ext4 root.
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
STANDALONE_UNIT_REL = "usr/lib/systemd/user/frico-pico4-monado.service"
DSP_HELPER_REL = "usr/libexec/frico/pico4-dsp-runtime"

# Empty / uninitialized machine-id SHA-256s allowed on clean RO roots (systemd machine-id(5)).
ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S: frozenset[str] = frozenset(
    {
        hashlib.sha256(b"").hexdigest(),
        hashlib.sha256(b"uninitialized\n").hexdigest(),
    }
)

# Required core binaries/files that MUST exist on the clean native ext4 root for real PID 1 boot.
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

# Key native files hashed inside the running guest and compared to the verified ext4 manifest.
# (relative_path, console_field_name, required_always)
NATIVE_KEY_DIGEST_CHECKS: tuple[tuple[str, str, bool], ...] = (
    ("usr/lib/systemd/systemd", "FRICO_NATIVE_SYSTEMD_SHA256", True),
    ("usr/lib/libsystemd.so.0.40.0", "FRICO_NATIVE_LIBSYSTEMD_SHA256", True),
    ("usr/lib/libc.so.6", "FRICO_NATIVE_LIBC_SHA256", True),
    ("usr/share/frico/assembly-info.json", "FRICO_NATIVE_ASSEMBLY_INFO_SHA256", True),
    ("usr/lib/libopenxr_loader.so.1.1.53", "FRICO_NATIVE_OPENXR_LOADER_SHA256", True),
    ("usr/lib/libopenxr_monado.so", "FRICO_NATIVE_OPENXR_MONADO_SHA256", True),
    ("usr/share/openxr/1/openxr_monado.json", "FRICO_NATIVE_OPENXR_MONADO_JSON_SHA256", True),
    ("usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so", "FRICO_NATIVE_DRIVER_MONADO_SHA256", True),
    ("usr/bin/monado-service", "FRICO_NATIVE_MONADO_SERVICE_SHA256", True),
    ("usr/lib/libbasalt.so.2.0.1", "FRICO_NATIVE_BASALT_SHA256", True),
    ("usr/lib/libvulkan.so.1.4.328", "FRICO_NATIVE_LIBVULKAN_SHA256", False),
    ("usr/share/steamos-manager/devices/pico-phoenix.toml", "FRICO_NATIVE_MANAGER_PROFILE_SHA256", False),
    (STANDALONE_HELPER_REL, "FRICO_NATIVE_STANDALONE_HELPER_SHA256", False),
    (STANDALONE_UNIT_REL, "FRICO_NATIVE_STANDALONE_UNIT_SHA256", False),
    (DSP_HELPER_REL, "FRICO_NATIVE_DSP_HELPER_SHA256", False),
)

# Authentic native ARM64 ELF binaries verified inside the running guest via ld.so --list (no activation).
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

# Paths checked inside the guest to confirm ZERO VM/test artifacts leaked onto the native root.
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


def _import_frico_native() -> Any:
    native_src = _repo_root() / "native" / "src"
    if not (native_src / "frico_native" / "builder.py").is_file():
        raise NativeBootError(f"Sibling native/ module not found at {native_src}")
    src_str = str(native_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_native.builder")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_native.builder: {exc}") from exc


def _import_frico_system_ext4() -> Any:
    sys_src = _repo_root() / "system" / "src"
    if not (sys_src / "frico_system" / "ext4.py").is_file():
        raise NativeBootError(f"Sibling system/ module not found at {sys_src}")
    src_str = str(sys_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_system.ext4")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_system.ext4: {exc}") from exc


def _import_frico_xr_monado_diag() -> Any:
    xr_tools = _repo_root() / "xr" / "tools"
    if not (xr_tools / "real_monado_openxr_diag.py").is_file():
        raise NativeBootError(f"Sibling xr/tools/real_monado_openxr_diag.py not found under {xr_tools}")
    src_str = str(xr_tools)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("real_monado_openxr_diag")
    except Exception as exc:
        raise NativeBootError(f"Failed importing real_monado_openxr_diag: {exc}") from exc


def _import_frico_xr_driver_smoke() -> Any:
    drv_root = _repo_root() / "xr" / "driver"
    if not (drv_root / "frico_xr_driver" / "smoke.py").is_file():
        raise NativeBootError(f"Sibling xr/driver/frico_xr_driver/smoke.py not found under {drv_root}")
    src_str = str(drv_root)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_xr_driver.smoke")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_xr_driver.smoke: {exc}") from exc


def _import_frico_target_standalone_session() -> Any:
    target_src = _repo_root() / "target" / "src"
    if not (target_src / "frico_target" / "standalone_session.py").is_file():
        raise NativeBootError(f"Sibling target/ standalone_session.py not found under {target_src}")
    src_str = str(target_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_target.standalone_session")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_target.standalone_session: {exc}") from exc


def _import_frico_target_dsp_helper_asset() -> Any:
    target_src = _repo_root() / "target" / "src"
    if not (target_src / "frico_target" / "dsp_helper_asset.py").is_file():
        raise NativeBootError(f"Sibling target/ dsp_helper_asset.py not found under {target_src}")
    src_str = str(target_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_target.dsp_helper_asset")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_target.dsp_helper_asset: {exc}") from exc


def _parse_mode_octal(raw: Any) -> int | None:
    if type(raw) is int:
        if raw < 0:
            return None
        return raw & 0o7777
    if isinstance(raw, str):
        s = raw.strip()
        if s and not s.startswith(("+", "-")):
            try:
                return int(s, 8) & 0o7777
            except ValueError:
                return None
    return None


def _expected_standalone_assets() -> tuple[str, int, str, int]:
    """Return exact (helper_sha256, helper_size, unit_sha256, unit_size) from frico_target."""
    ss = _import_frico_target_standalone_session()
    helper_text = ss.render_standalone_helper()
    unit_text = ss.render_standalone_user_unit()
    h_errs = ss.validate_standalone_helper_content(helper_text)
    u_errs = ss.validate_standalone_unit_content(unit_text)
    if h_errs or u_errs:
        raise NativeBootError(
            "Shipped frico_target standalone_session assets failed static validation: "
            + "; ".join(h_errs + u_errs)
        )
    helper_bytes = helper_text.encode("utf-8")
    unit_bytes = unit_text.encode("utf-8")
    return (
        hashlib.sha256(helper_bytes).hexdigest(),
        len(helper_bytes),
        hashlib.sha256(unit_bytes).hexdigest(),
        len(unit_bytes),
    )


def _expected_dsp_helper_asset() -> tuple[str, int, int]:
    """Lazily return exact (sha256, size_bytes, mode) for /usr/libexec/frico/pico4-dsp-runtime."""
    asset = _import_frico_target_dsp_helper_asset()
    if getattr(asset, "DSP_RUNTIME_HELPER_REL", None) != DSP_HELPER_REL:
        raise NativeBootError(
            "frico_target.dsp_helper_asset path mismatch: "
            f"got {getattr(asset, 'DSP_RUNTIME_HELPER_REL', None)!r}, expected {DSP_HELPER_REL!r}"
        )
    exp_mode = getattr(asset, "DSP_RUNTIME_HELPER_MODE", None)
    if type(exp_mode) is not int or exp_mode != 0o755:
        raise NativeBootError(
            f"frico_target.dsp_helper_asset mode mismatch: got {exp_mode!r}, expected 0755"
        )
    try:
        raw_bytes, exp_sha = asset.load_trusted_dsp_runtime_payload()
    except Exception as exc:
        raise NativeBootError(f"Failed loading trusted frico_target DSP helper asset: {exc}") from exc
    return exp_sha, len(raw_bytes), exp_mode


def _verify_manifest_regular_asset(
    rec: dict[str, Any],
    *,
    rel: str,
    exp_sha: str,
    exp_size: int,
    exp_mode: int,
    source_label: str,
    errors: list[str],
) -> bool:
    if rec.get("kind") != "file":
        errors.append(f"Native ext4 /{rel} must be a regular file, got {rec.get('kind')!r}")
        return False
    ok = True
    if _parse_mode_octal(rec.get("mode")) != exp_mode:
        errors.append(
            f"Native ext4 /{rel} mode mismatch: got {rec.get('mode')!r}, expected {exp_mode:04o}"
        )
        ok = False
    for owner_key in ("uid", "gid"):
        if owner_key in rec and (type(rec[owner_key]) is not int or rec[owner_key] != 0):
            errors.append(f"Native ext4 /{rel} must have {owner_key}=0, got {rec[owner_key]!r}")
            ok = False
    if rec.get("sha256") != exp_sha:
        errors.append(
            f"Native ext4 /{rel} SHA-256 does not match verified {source_label} "
            f"(got {rec.get('sha256')!r}, expected {exp_sha!r})"
        )
        ok = False
    size_keys = [k for k in ("size", "size_bytes") if k in rec]
    if not size_keys:
        errors.append(f"Native ext4 /{rel} missing size metadata (expected {exp_size})")
        ok = False
    else:
        for sk in size_keys:
            raw_sz = rec[sk]
            if type(raw_sz) is not int or raw_sz != exp_size:
                errors.append(f"Native ext4 /{rel} {sk} mismatch: got {raw_sz!r}, expected {exp_size}")
                ok = False
    return ok


def _verify_file_digest(path: Path, expected_size: int, expected_sha256: str) -> tuple[bool, str, int, str]:
    try:
        actual_size, actual_sha = sha256_file(path)
    except ManifestError as exc:
        return False, str(exc), 0, ""
    if actual_size != expected_size:
        return False, f"size mismatch: got {actual_size}, expected {expected_size}", actual_size, actual_sha
    if actual_sha != expected_sha256:
        return (
            False,
            f"SHA-256 mismatch: got {actual_sha}, expected {expected_sha256}",
            actual_size,
            actual_sha,
        )
    return True, "ok", actual_size, actual_sha


def _validate_native_ext4_regular_file(ext4_path: Path) -> tuple[int, str]:
    raw_str = str(ext4_path)
    if any(ch in raw_str for ch in ("\x00", "\n", "\r")):
        raise NativeBootError(f"Unsafe characters in native ext4 path: {raw_str!r}")
    if raw_str.startswith("/dev/"):
        raise NativeBootError(f"Refusing block device path as native ext4 image: {ext4_path}")
    if ext4_path.is_symlink():
        raise NativeBootError(f"Refusing symlink native ext4 image path: {ext4_path}")
    try:
        st = ext4_path.lstat()
    except OSError as exc:
        raise NativeBootError(f"Native ext4 image not accessible: {ext4_path} ({exc})") from exc
    if not stat.S_ISREG(st.st_mode):
        raise NativeBootError(f"Native ext4 image must be an ordinary regular file: {ext4_path}")
    if st.st_size < 2048 or st.st_size > MAX_NATIVE_EXT4_BYTES:
        raise NativeBootError(
            f"Native ext4 image size {st.st_size} outside permitted bounds (2048..{MAX_NATIVE_EXT4_BYTES})"
        )
    try:
        with ext4_path.open("rb") as fh:
            fh.seek(EXT4_SUPERBLOCK_MAGIC_OFFSET)
            magic = fh.read(2)
    except OSError as exc:
        raise NativeBootError(f"Failed reading ext4 superblock from {ext4_path}: {exc}") from exc
    if magic != EXT4_SUPERBLOCK_MAGIC:
        raise NativeBootError(
            f"File is not a valid ext4 filesystem image (missing 0xEF53 superblock magic): {ext4_path}"
        )
    try:
        return sha256_file(ext4_path)
    except ManifestError as exc:
        raise NativeBootError(str(exc)) from exc


def _read_json_file_bounded(path: Path, label: str) -> dict[str, Any]:
    if path.is_symlink():
        raise NativeBootError(f"Refusing symlink {label}: {path}")
    try:
        st = path.lstat()
    except OSError as exc:
        raise NativeBootError(f"{label} not accessible: {path} ({exc})") from exc
    if not stat.S_ISREG(st.st_mode):
        raise NativeBootError(f"{label} must be a regular file: {path}")
    if st.st_size > MAX_MANIFEST_JSON_BYTES:
        raise NativeBootError(f"{label} exceeds size limit ({st.st_size} bytes)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NativeBootError(f"Malformed {label} at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise NativeBootError(f"{label} root must be a JSON object: {path}")
    return data


def audit_native_ext4_manifest(
    ext4_manifest: dict[str, Any],
) -> tuple[list[str], dict[str, Any], dict[str, str], tuple[str, ...], list[dict[str, str]]]:
    """Audit a verified frico_system ext4 manifest for clean native boot suitability.

    Returns ``(errors, capabilities, expected_guest_digests, ld_list_targets, static_profile_gaps)``.
    Refuses any VM/test/mock/synthetic-ID contamination baked into the native ext4 image.
    """
    errors: list[str] = []
    entries = ext4_manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        return (["ext4 manifest has missing or empty entries list"], {}, {}, (), [])

    by_path: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        rel = item["path"].lstrip("/")
        if rel:
            by_path[rel] = item

    # 1. Cleanliness check: reject ANY VM/test/mock/synthetic-ID artifacts in the native ext4.
    #    Permit /usr/libexec/frico ONLY as a 0755 dir holding verified project assets:
    #    - the exact verified standalone helper paired with its disabled-by-default user unit,
    #    - the exact verified manual DSP runtime helper (independently, inert/no unit),
    #    - or both together.
    libexec_entries = sorted(
        rel for rel in by_path if rel == STANDALONE_LIBEXEC_DIR or rel.startswith(STANDALONE_LIBEXEC_DIR + "/")
    )
    has_helper = STANDALONE_HELPER_REL in by_path
    has_unit = STANDALONE_UNIT_REL in by_path
    has_dsp_helper = DSP_HELPER_REL in by_path
    has_verified_standalone = False
    has_verified_dsp_helper = False

    if libexec_entries or has_unit:
        unknown_libexec = [
            rel
            for rel in libexec_entries
            if rel not in (STANDALONE_LIBEXEC_DIR, STANDALONE_HELPER_REL, DSP_HELPER_REL)
        ]
        for bad_rel in unknown_libexec:
            errors.append(
                f"Native ext4 contains unauthorized/test entry under /{STANDALONE_LIBEXEC_DIR}: /{bad_rel}"
            )

        if libexec_entries and not has_helper and not has_unit and not has_dsp_helper:
            errors.append(
                f"Native ext4 contains unexpected /{STANDALONE_LIBEXEC_DIR} without verified helper asset"
            )

        dir_ok = True
        if has_helper or has_dsp_helper:
            dir_rec = by_path.get(STANDALONE_LIBEXEC_DIR)
            if dir_rec is None:
                errors.append(
                    f"Native ext4 missing required 0755 dir entry /{STANDALONE_LIBEXEC_DIR}"
                )
                dir_ok = False
            else:
                dir_mode = _parse_mode_octal(dir_rec.get("mode"))
                if dir_rec.get("kind") != "dir" or dir_mode != 0o755:
                    errors.append(
                        f"Native ext4 /{STANDALONE_LIBEXEC_DIR} must be a 0755 dir, "
                        f"got kind={dir_rec.get('kind')!r} mode={dir_rec.get('mode')!r}"
                    )
                    dir_ok = False
                for owner_key in ("uid", "gid"):
                    if owner_key in dir_rec and (
                        type(dir_rec[owner_key]) is not int or dir_rec[owner_key] != 0
                    ):
                        errors.append(
                            f"Native ext4 /{STANDALONE_LIBEXEC_DIR} must have {owner_key}=0, "
                            f"got {dir_rec[owner_key]!r}"
                        )
                        dir_ok = False

        if has_helper != has_unit:
            errors.append(
                "Native ext4 contains unpaired standalone session file (both "
                f"/{STANDALONE_HELPER_REL} and /{STANDALONE_UNIT_REL} must be present together)"
            )
        elif has_helper and has_unit:
            standalone_ok = dir_ok
            exp_h_sha, exp_h_size, exp_u_sha, exp_u_size = _expected_standalone_assets()
            for rel_s, exp_sha, exp_sz, exp_mode in (
                (STANDALONE_HELPER_REL, exp_h_sha, exp_h_size, 0o755),
                (STANDALONE_UNIT_REL, exp_u_sha, exp_u_size, 0o644),
            ):
                if not _verify_manifest_regular_asset(
                    by_path[rel_s],
                    rel=rel_s,
                    exp_sha=exp_sha,
                    exp_size=exp_sz,
                    exp_mode=exp_mode,
                    source_label="frico_target standalone_session",
                    errors=errors,
                ):
                    standalone_ok = False
            if standalone_ok and not unknown_libexec:
                has_verified_standalone = True

        if has_dsp_helper:
            dsp_ok = dir_ok
            try:
                exp_d_sha, exp_d_size, exp_d_mode = _expected_dsp_helper_asset()
            except NativeBootError as exc:
                errors.append(str(exc))
                dsp_ok = False
            else:
                if not _verify_manifest_regular_asset(
                    by_path[DSP_HELPER_REL],
                    rel=DSP_HELPER_REL,
                    exp_sha=exp_d_sha,
                    exp_size=exp_d_size,
                    exp_mode=exp_d_mode,
                    source_label="frico_target dsp_helper_asset",
                    errors=errors,
                ):
                    dsp_ok = False
            if dsp_ok and not unknown_libexec:
                has_verified_dsp_helper = True

    for rel, rec in sorted(by_path.items()):
        if rel in FORBIDDEN_NATIVE_EXACT_PATHS:
            errors.append(f"Native ext4 contains forbidden VM/test artifact: /{rel}")
            continue
        for sub in FORBIDDEN_NATIVE_SUBSTRINGS:
            if sub in rel:
                errors.append(f"Native ext4 contains forbidden VM/test substring {sub!r}: /{rel}")
                break
        if (
            rel != STANDALONE_UNIT_REL
            and rel.rsplit("/", 1)[-1] == "frico-pico4-monado.service"
            and (".wants/" in rel or ".requires/" in rel)
        ):
            errors.append(
                f"Native ext4 pre-enables disabled-by-default standalone unit via /{rel}"
            )
            has_verified_standalone = False
        if (
            "pico4-dsp-runtime" in rel
            and rel != DSP_HELPER_REL
            and ("systemd/" in rel or ".wants/" in rel or ".requires/" in rel)
        ):
            errors.append(
                f"Native ext4 contains forbidden systemd unit/activation for manual-only DSP helper: /{rel}"
            )
            has_verified_dsp_helper = False
        if rel == "etc/machine-id":
            if rec.get("kind") != "file":
                errors.append(f"Native ext4 /etc/machine-id must be an empty regular file if present, got {rec.get('kind')!r}")
            else:
                mid_sha = rec.get("sha256")
                if mid_sha not in ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S:
                    errors.append(
                        "Native ext4 contains a pre-populated static /etc/machine-id "
                        f"(sha256={mid_sha!r}); clean native images must omit it or ship an empty 0-byte mountpoint"
                    )

    # 2. Required genuine OS core paths on the native ext4
    for req in REQUIRED_NATIVE_ROOT_PATHS:
        rec = by_path.get(req)
        if rec is None:
            errors.append(f"Native ext4 missing required native OS file: /{req}")
        elif req == "usr/lib/systemd/systemd" and rec.get("kind") != "file":
            errors.append(f"Native ext4 /usr/lib/systemd/systemd must be a regular file, got {rec.get('kind')!r}")

    # 3. Profile capability detection (honest, manifest-driven)
    mid_rec = by_path.get("etc/machine-id")
    has_empty_machine_id = (
        mid_rec is not None
        and mid_rec.get("kind") == "file"
        and mid_rec.get("sha256") in ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S
    )
    has_mount_bin = "usr/bin/mount" in by_path
    has_ld_so_cache = "etc/ld.so.cache" in by_path
    has_manager_profile = "usr/share/steamos-manager/devices/pico-phoenix.toml" in by_path
    has_python3_runtime = "usr/bin/python3" in by_path
    dbus_markers = (
        "usr/bin/dbus-broker",
        "usr/bin/dbus-broker-launch",
        "usr/bin/dbus-send",
        "usr/bin/busctl",
        "usr/lib/systemd/system/dbus.socket",
        "usr/lib/systemd/system/dbus.service",
        "usr/lib/systemd/system/dbus-broker.service",
        "usr/lib/sysusers.d/dbus.conf",
        "usr/share/dbus-1/system.conf",
    )
    has_dbus_system_bus = all(p in by_path for p in dbus_markers)
    systemd_dbus_policies = {
        name: f"usr/share/dbus-1/system.d/{name}.conf" in by_path for name in SYSTEMD_BUS_NAMES
    }
    has_systemd_dbus_policies = all(systemd_dbus_policies.values())
    missing_logind_paths = [
        path for path in ("usr/lib/systemd/systemd-logind", f"usr/lib/systemd/system/{LOGIND_UNIT}")
        if path not in by_path
    ]
    has_mutable_boot_tools = all(
        p in by_path
        for p in (
            "usr/bin/ldconfig",
            "usr/bin/systemd-sysusers",
            "usr/lib/systemd/systemd-random-seed",
            "usr/bin/getent",
            "usr/bin/stat",
            "usr/bin/id",
        )
    )
    xr_ext_markers = (
        "usr/lib/libvulkan.so.1.4.328",
        "usr/lib/libfmt.so.12.1.0",
        "usr/lib/libdrm.so.2",
        "usr/lib/libwayland-client.so.0",
    )
    has_xr_extended_libs = all(p in by_path for p in xr_ext_markers)

    capabilities: dict[str, Any] = {
        "has_native_systemd": "usr/lib/systemd/systemd" in by_path,
        "has_systemd_shutdown": "usr/lib/systemd/systemd-shutdown" in by_path,
        "has_os_release": "usr/lib/os-release" in by_path and "etc/os-release" in by_path,
        "has_bash_and_coreutils": all(
            p in by_path for p in ("usr/bin/bash", "usr/bin/uname", "usr/bin/sha256sum", "usr/bin/readlink")
        ),
        "has_mount_binary": has_mount_bin,
        "has_empty_machine_id_mountpoint": has_empty_machine_id,
        "has_ld_so_cache": has_ld_so_cache,
        "has_xr_extended_libs": has_xr_extended_libs,
        "has_manager_profile": has_manager_profile,
        "has_standalone_session": has_verified_standalone,
        "has_dsp_runtime_helper": has_verified_dsp_helper,
        "has_python3_runtime": has_python3_runtime,
        "has_dbus_system_bus": has_dbus_system_bus,
        "has_systemd_dbus_policies": has_systemd_dbus_policies,
        "systemd_dbus_policies": systemd_dbus_policies,
        "missing_logind_paths": missing_logind_paths,
        "has_mutable_boot_tools": has_mutable_boot_tools,
        "ext4_entry_count": len(by_path),
    }

    # 4. Static profile gaps observed directly from the manifest
    static_gaps: list[dict[str, str]] = []
    if has_dbus_system_bus and not has_systemd_dbus_policies:
        static_gaps.append(
            {
                "gap": "missing_systemd_dbus_policies",
                "detail": "System D-Bus broker is present; missing upstream systemd D-Bus policies: "
                + ", ".join(
                    f"/usr/share/dbus-1/system.d/{name}.conf"
                    for name, present in systemd_dbus_policies.items() if not present
                ),
            }
        )
    if has_verified_standalone and not has_python3_runtime:
        static_gaps.append(
            {
                "gap": "missing_python3_for_standalone_helper",
                "detail": (
                    f"/{STANDALONE_HELPER_REL} invokes '#!/usr/bin/env python3', "
                    "but /usr/bin/python3 is absent from this base profile."
                ),
            }
        )
    if not has_empty_machine_id:
        static_gaps.append(
            {
                "gap": "missing_empty_etc_machine_id",
                "detail": (
                    "/etc/machine-id is absent on this clean native rootfs; on a read-only root, "
                    "systemd 257 requires an empty 0-byte /etc/machine-id mountpoint (or 'uninitialized\\n') "
                    "to bind-mount a transient /run/machine-id cleanly."
                ),
            }
        )
    if not has_mount_bin:
        static_gaps.append(
            {
                "gap": "missing_usr_bin_mount",
                "detail": (
                    "/usr/bin/mount (util-linux) is absent on this clean native rootfs; upstream systemd "
                    ".mount units (tmp.mount, dev-hugepages.mount, dev-mqueue.mount, sys-kernel-debug.mount, "
                    "sys-kernel-tracing.mount) fail with 203/EXEC until util-linux mount/umount are included."
                ),
            }
        )
    if not has_ld_so_cache:
        static_gaps.append(
            {
                "gap": "missing_etc_ld_so_cache_on_ro_etc",
                "detail": (
                    "/etc/ld.so.cache is absent (offline assembly skips ldconfig); ldconfig.service fails "
                    "with status=1/FAILURE when /etc is mounted read-only."
                ),
            }
        )
    if not has_xr_extended_libs:
        missing_xr = [p for p in xr_ext_markers if p not in by_path]
        static_gaps.append(
            {
                "gap": "missing_xr_extended_libraries",
                "detail": (
                    "Base profile omits xr-extended runtime libraries ("
                    + ", ".join("/" + p for p in missing_xr)
                    + "); PICO 4 Monado/Basalt/Vulkan binaries require system/base --profile xr-extended."
                ),
            }
        )

    # 5. Extract expected guest SHA-256 digests from the verified ext4 manifest
    expected_digests: dict[str, str] = {}
    for rel, _, req_always in NATIVE_KEY_DIGEST_CHECKS:
        if rel == DSP_HELPER_REL and not has_verified_dsp_helper:
            continue
        if rel in (STANDALONE_HELPER_REL, STANDALONE_UNIT_REL) and not has_verified_standalone:
            continue
        rec = by_path.get(rel)
        if rec is None:
            if req_always:
                errors.append(f"Native ext4 missing expected key file: /{rel}")
            continue
        if rec.get("kind") == "file" and isinstance(rec.get("sha256"), str):
            expected_digests[rel] = rec["sha256"]
        elif req_always:
            errors.append(f"Native ext4 /{rel} has no regular-file SHA-256 digest in manifest")

    # 6. Determine authentic native ELF ld.so --list targets present in the filesystem
    ld_targets: list[str] = []
    for t in NATIVE_LD_LIST_BASE_TARGETS:
        if t.lstrip("/") in by_path:
            ld_targets.append(t)
    if has_xr_extended_libs:
        for t in NATIVE_LD_LIST_XR_EXTENDED_TARGETS:
            if t.lstrip("/") in by_path:
                ld_targets.append(t)

    return errors, capabilities, expected_digests, tuple(ld_targets), static_gaps


def _has_systemd_bus_policy(capabilities: dict[str, Any], name: str) -> bool:
    policies = capabilities.get("systemd_dbus_policies", {})
    return bool(policies.get(name, capabilities.get("has_systemd_dbus_policies")))


def verify_native_boot_inputs(
    bundle_dir: Path,
    inputs_dir: Path,
    *,
    manifest: RuntimeManifest | None = None,
    ext4_image: Path | None = None,
    ext4_manifest_path: Path | None = None,
    xr_probe_bin: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    ephemeral_overlay: bool = False,
    native_mod: Any | None = None,
    system_ext4_mod: Any | None = None,
) -> NativeBootVerification:
    """Strictly read-only offline verification of a native board bundle, clean ext4, and bootstrap pins."""
    eff_manifest = manifest if manifest is not None else load_manifest(DEFAULT_MANIFEST_PATH)
    errors: list[str] = []
    bootstrap_packages: list[dict[str, Any]] = []
    external_probe_digests: dict[str, str] = {}

    # 1. Verify the Frico native board bundle strictly read-only via frico_native.verify_native_bundle
    bundle_manifest_sha: str | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    resolved_ext4: Path | None = None
    resolved_ext4_man: Path | None = None
    ext4_sha256: str | None = None
    ext4_size = 0
    ext4_entry_count = 0
    capabilities: dict[str, Any] = {}
    expected_digests: dict[str, str] = {}
    ld_targets: tuple[str, ...] = ()
    static_gaps: list[dict[str, str]] = []

    try:
        nat = native_mod if native_mod is not None else _import_frico_native()
        b_res = nat.verify_native_bundle(bundle_dir)
    except Exception as exc:
        errors.append(f"Native board bundle verification error: {exc}")
        b_res = None

    if isinstance(b_res, dict):
        bundle_manifest_sha = b_res.get("manifest_sha256")
        if not b_res.get("verified"):
            for b_err in b_res.get("errors", []):
                errors.append(f"native bundle: {b_err}")
        if not b_res.get("board_verified"):
            errors.append("Native bundle board/ verification did not pass")
        if not b_res.get("target_verified"):
            errors.append("Native bundle target/ verification did not pass")

        cand_kernel = bundle_dir / "board" / "Image.gz"
        if cand_kernel.is_file() and not cand_kernel.is_symlink():
            kernel_path = cand_kernel
            try:
                kh = inspect_arm64_kernel_image(cand_kernel)
                kernel_sha256 = kh.sha256
                kp_spec = eff_manifest.alternate_kernels.get("phoenix-7.2-15")
                if kp_spec is None:
                    errors.append("VM manifest missing pinned phoenix-7.2-15 kernel entry")
                elif kh.sha256 != kp_spec.sha256 or kh.size != kp_spec.size:
                    errors.append(
                        f"Bundle kernel board/Image.gz digest/size mismatch vs pinned phoenix-7.2-15 "
                        f"(got {kh.sha256}/{kh.size}, expected {kp_spec.sha256}/{kp_spec.size})"
                    )
            except ManifestError as exc:
                errors.append(f"Bundle kernel ARM64 Image header check failed: {exc}")
        else:
            errors.append(f"Bundle missing regular board/Image.gz: {cand_kernel}")

        # Resolve clean native ext4 image + manifest (either bundled or explicitly supplied)
        if ext4_image is not None:
            if ext4_manifest_path is None:
                errors.append("--ext4-image requires --ext4-manifest for read-only verification")
            else:
                resolved_ext4 = ext4_image
                resolved_ext4_man = ext4_manifest_path
                try:
                    ext4_man_obj = _read_json_file_bounded(ext4_manifest_path, "ext4 manifest")
                    sys_ext4 = system_ext4_mod if system_ext4_mod is not None else _import_frico_system_ext4()
                    ext4_size, ext4_sha256 = _validate_native_ext4_regular_file(ext4_image)
                    v_ext4 = sys_ext4.verify_ext4_image(ext4_image, manifest=ext4_man_obj, check_all_bytes=True)
                    if not v_ext4.get("verified"):
                        for e in v_ext4.get("errors", []):
                            errors.append(f"ext4 verify: {e}")
                    audit_errs, capabilities, expected_digests, ld_targets, static_gaps = (
                        audit_native_ext4_manifest(ext4_man_obj)
                    )
                    errors.extend(audit_errs)
                    ext4_entry_count = int(capabilities.get("ext4_entry_count", 0))
                except (NativeBootError, Exception) as exc:
                    errors.append(f"Explicit ext4 image verification failed: {exc}")
        else:
            if ext4_manifest_path is not None:
                errors.append("--ext4-manifest requires --ext4-image")
            elif b_res.get("combined_rootfs_verified") is not True:
                errors.append(
                    "Native bundle has no verified rootfs/pico4-native-combined.ext4 "
                    "(rebuild with frico_native --base-dir ... --assemble-rootfs or pass --ext4-image + --ext4-manifest)"
                )
            else:
                resolved_ext4 = bundle_dir / "rootfs" / "pico4-native-combined.ext4"
                resolved_ext4_man = bundle_dir / "rootfs" / "pico4-native-combined.ext4.manifest.json"
                try:
                    ext4_size, ext4_sha256 = _validate_native_ext4_regular_file(resolved_ext4)
                    ext4_man_obj = _read_json_file_bounded(resolved_ext4_man, "bundled ext4 manifest")
                    audit_errs, capabilities, expected_digests, ld_targets, static_gaps = (
                        audit_native_ext4_manifest(ext4_man_obj)
                    )
                    errors.extend(audit_errs)
                    ext4_entry_count = int(capabilities.get("ext4_entry_count", 0))
                except NativeBootError as exc:
                    errors.append(str(exc))

    # 2. Verify ONLY the 2 pinned FOSS bootstrap packages (busybox + glibc) in --inputs-dir
    #    Used strictly to assemble the ephemeral external switch_root initramfs.
    if not inputs_dir.is_dir():
        errors.append(f"Bootstrap inputs directory not found: {inputs_dir}")
    else:
        for pkg in eff_manifest.packages:
            if pkg.name not in ("busybox", "glibc"):
                continue
            pkg_path = resolve_input_file(inputs_dir, pkg.filename, ("holo", "packages", pkg.repo))
            if pkg_path is None:
                errors.append(
                    f"Missing pinned bootstrap package {pkg.filename!r} under {inputs_dir} "
                    f"(required strictly for external ephemeral switch_root initramfs)"
                )
                continue
            ok, msg, actual_size, actual_sha = _verify_file_digest(pkg_path, pkg.size, pkg.sha256)
            if not ok:
                errors.append(f"Bootstrap package {pkg.name}: {msg}")
            else:
                bootstrap_packages.append(
                    {
                        "name": pkg.name,
                        "version": pkg.version,
                        "filename": pkg.filename,
                        "size_bytes": actual_size,
                        "sha256": actual_sha,
                        "role": "external_ephemeral_initramfs_only",
                    }
                )

    # 3. Verify optional external ARM64 probe binaries (staged strictly in /run tmpfs, NEVER in ext4)
    for label, guest_key, probe_path in (
        ("External ARM64 OpenXR probe (--xr-probe-bin)", "run/frico-native-check/bin/frico-xr-probe", xr_probe_bin),
        (
            "External ARM64 OpenVR/Basalt driver probe (--xr-driver-probe-bin)",
            "run/frico-native-check/bin/frico-driver-smoke",
            xr_driver_probe_bin,
        ),
    ):
        if probe_path is None:
            continue
        if probe_path.is_symlink():
            errors.append(f"Refusing symlink {label}: {probe_path}")
            continue
        try:
            psize, psha = validate_aarch64_elf_file(probe_path, label)
        except ManifestError as exc:
            errors.append(str(exc))
            continue
        if psize > MAX_EXTRACTED_FILE_BYTES:
            errors.append(f"{label} exceeds size limit ({psize} bytes)")
            continue
        if capabilities and not capabilities.get("has_xr_extended_libs"):
            errors.append(
                f"{label} requires a native rootfs with xr-extended libraries "
                "(libvulkan.so.1, libdrm, wayland, fmt, opencv, onetbb)"
            )
            continue
        external_probe_digests[guest_key] = psha

    if ephemeral_overlay and capabilities:
        missing_ov_reqs = [
            req_name
            for req_name in (
                "has_mount_binary",
                "has_empty_machine_id_mountpoint",
                "has_dbus_system_bus",
                "has_mutable_boot_tools",
            )
            if not capabilities.get(req_name)
        ]
        if missing_ov_reqs:
            errors.append(
                "--ephemeral-overlay requires a pico4-runtime-class native ext4 missing: "
                + ", ".join(missing_ov_reqs)
            )
        if _has_systemd_bus_policy(capabilities, "org.freedesktop.login1"):
            missing_logind_paths = capabilities["missing_logind_paths"]
            if missing_logind_paths:
                errors.append(
                    "--ephemeral-overlay requires native logind with the login1 policy; missing: "
                    + ", ".join("/" + path for path in missing_logind_paths)
                )

    return NativeBootVerification(
        passed=len(errors) == 0,
        bundle_dir=str(bundle_dir),
        kernel_path=str(kernel_path) if kernel_path else None,
        kernel_sha256=kernel_sha256,
        ext4_path=str(resolved_ext4) if resolved_ext4 else None,
        ext4_manifest_path=str(resolved_ext4_man) if resolved_ext4_man else None,
        ext4_sha256=ext4_sha256,
        ext4_size_bytes=ext4_size,
        ext4_entry_count=ext4_entry_count,
        bundle_manifest_sha256=bundle_manifest_sha,
        profile_capabilities=capabilities,
        expected_guest_digests=expected_digests,
        ld_list_targets=ld_targets,
        static_profile_gaps=tuple(static_gaps),
        external_probe_digests=external_probe_digests,
        bootstrap_packages=tuple(bootstrap_packages),
        errors=tuple(errors),
    )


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
            f'if [ "$(/usr/bin/stat -c \'%a\' "/{STANDALONE_LIBEXEC_DIR}" 2>/dev/null || true)" != "755" ]; then '
            f'clean_root_ok=0; dirty_paths="${{dirty_paths}} /{STANDALONE_LIBEXEC_DIR}(mode)"; fi'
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


def build_native_bootstrap_initramfs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    output_path: Path,
    *,
    expected_digest_paths: tuple[str, ...],
    ld_list_targets: tuple[str, ...],
    xr_probe_bin: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    has_standalone_session: bool = False,
    has_dsp_runtime_helper: bool = False,
    ephemeral_overlay: bool = False,
    request_logind: bool = False,
) -> tuple[Path, str, int, dict[str, Any]]:
    """Build a fresh private (0600) ephemeral bootstrap initramfs strictly external to the native ext4."""
    entries: list[CpioEntry] = [
        CpioEntry(path=d, mode=stat.S_IFDIR | 0o755)
        for d in (
            "dev",
            "proc",
            "sys",
            "run",
            "sysroot",
            "usr",
            "usr/bin",
            "usr/lib",
            "ephemeral-run",
            "ephemeral-run/systemd",
            "ephemeral-run/systemd/system",
            "ephemeral-run/frico-native-check",
        )
    ]
    entries.extend(
        [
            CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        ]
    )

    initramfs_sources: list[str] = []
    for pkg in manifest.packages:
        if pkg.name == "glibc":
            pkg_path = resolve_input_file(inputs_dir, pkg.filename, ("holo", "packages", pkg.repo))
            if pkg_path is None:
                raise NativeBootError(f"Missing verified bootstrap package {pkg.filename!r}")
            ok, msg, _, _ = _verify_file_digest(pkg_path, pkg.size, pkg.sha256)
            if not ok:
                raise NativeBootError(f"Bootstrap glibc verification failed: {msg}")
            try:
                entries.extend(
                    extract_allowlisted_entries(
                        pkg_path, ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/libc.so.6")
                    )
                )
            except InitramfsError as exc:
                raise NativeBootError(str(exc)) from exc
            initramfs_sources.append(f"usr/lib/ld-linux-aarch64.so.1 ({pkg.name}-{pkg.version}, initrd-only)")
            initramfs_sources.append(f"usr/lib/libc.so.6 ({pkg.name}-{pkg.version}, initrd-only)")
        elif pkg.name == "busybox":
            pkg_path = resolve_input_file(inputs_dir, pkg.filename, ("holo", "packages", pkg.repo))
            if pkg_path is None:
                raise NativeBootError(f"Missing verified bootstrap package {pkg.filename!r}")
            ok, msg, _, _ = _verify_file_digest(pkg_path, pkg.size, pkg.sha256)
            if not ok:
                raise NativeBootError(f"Bootstrap busybox verification failed: {msg}")
            try:
                entries.extend(extract_allowlisted_entries(pkg_path, ("usr/bin/busybox",)))
            except InitramfsError as exc:
                raise NativeBootError(str(exc)) from exc
            initramfs_sources.append(f"usr/bin/busybox ({pkg.name}-{pkg.version}, initrd-only)")

    run_artifacts: list[str] = []
    for uname, ubody in sorted(
        _render_ephemeral_systemd_units(
            ephemeral_overlay=ephemeral_overlay,
            has_standalone_session=has_standalone_session,
            request_logind=request_logind,
        ).items()
    ):
        entries.append(
            CpioEntry(
                path=f"ephemeral-run/systemd/system/{uname}",
                mode=stat.S_IFREG | 0o644,
                data=ubody.encode("utf-8"),
            )
        )
        run_artifacts.append(f"/run/systemd/system/{uname}")

    probe_sh = render_native_guest_probe_script(
        expected_digest_paths=expected_digest_paths,
        ld_list_targets=ld_list_targets,
        has_xr_probe=xr_probe_bin is not None,
        has_driver_probe=xr_driver_probe_bin is not None,
        has_standalone_session=has_standalone_session,
        has_dsp_runtime_helper=has_dsp_runtime_helper,
        ephemeral_overlay=ephemeral_overlay,
    )
    report_sh = render_native_guest_report_script(
        ephemeral_overlay=ephemeral_overlay,
        has_standalone_session=has_standalone_session,
    )
    entries.append(
        CpioEntry(
            path="ephemeral-run/frico-native-check/probe.sh",
            mode=stat.S_IFREG | 0o755,
            data=probe_sh.encode("utf-8"),
        )
    )
    entries.append(
        CpioEntry(
            path="ephemeral-run/frico-native-check/report.sh",
            mode=stat.S_IFREG | 0o755,
            data=report_sh.encode("utf-8"),
        )
    )
    run_artifacts.extend(
        ["/run/frico-native-check/probe.sh", "/run/frico-native-check/report.sh"]
    )
    if ephemeral_overlay and has_standalone_session:
        unpriv_sh = render_native_standalone_unpriv_script()
        entries.append(
            CpioEntry(
                path="ephemeral-run/frico-native-check/standalone-unpriv.sh",
                mode=stat.S_IFREG | 0o755,
                data=unpriv_sh.encode("utf-8"),
            )
        )
        run_artifacts.append("/run/frico-native-check/standalone-unpriv.sh")

    if xr_probe_bin is not None or xr_driver_probe_bin is not None:
        entries.append(
            CpioEntry(path="ephemeral-run/frico-native-check/bin", mode=stat.S_IFDIR | 0o755)
        )
    if xr_probe_bin is not None:
        entries.append(
            CpioEntry(
                path="ephemeral-run/frico-native-check/bin/frico-xr-probe",
                mode=stat.S_IFREG | 0o755,
                data=xr_probe_bin.read_bytes(),
            )
        )
        run_artifacts.append("/run/frico-native-check/bin/frico-xr-probe")
    if xr_driver_probe_bin is not None:
        entries.append(
            CpioEntry(
                path="ephemeral-run/frico-native-check/bin/frico-driver-smoke",
                mode=stat.S_IFREG | 0o755,
                data=xr_driver_probe_bin.read_bytes(),
            )
        )
        run_artifacts.append("/run/frico-native-check/bin/frico-driver-smoke")

    init_sh = render_native_bootstrap_init_script(
        has_xr_probe=xr_probe_bin is not None,
        has_driver_probe=xr_driver_probe_bin is not None,
        ephemeral_overlay=ephemeral_overlay,
        has_standalone_session=has_standalone_session,
    )
    entries.append(CpioEntry(path="init", mode=stat.S_IFREG | 0o755, data=init_sh.encode("utf-8")))
    initramfs_sources.append("init (ephemeral switch_root bootstrap, discarded on switch_root)")

    cpio_bytes = encode_cpio_newc(entries)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(cpio_bytes)
    gz_bytes = gz_buf.getvalue()

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(output_path), flags, 0o600)
    except OSError as exc:
        raise NativeBootError(f"Failed creating fresh bootstrap initramfs {output_path}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(gz_bytes)
    except OSError as exc:
        raise NativeBootError(f"Failed writing bootstrap initramfs {output_path}: {exc}") from exc

    initramfs_sha = hashlib.sha256(gz_bytes).hexdigest()
    disclosure = {
        "mechanism": (
            "external_ephemeral_initramfs_plus_empty_ram_overlay_and_run_tmpfs"
            if ephemeral_overlay
            else "external_ephemeral_initramfs_plus_run_tmpfs"
        ),
        "ephemeral_overlay": ephemeral_overlay,
        "lower_disk_mount": "/run/frico-native-lower (ext4 ro,noload)" if ephemeral_overlay else "/ (ext4 ro,noload)",
        "upper_storage": "empty_ram_tmpfs_128m_discarded_on_poweroff" if ephemeral_overlay else "none_strict_read_only",
        "native_ext4_mutated": False,
        "native_ext4_files_replaced": [],
        "systemd_pid1_substituted": False,
        "fake_users_or_ids_baked": False,
        "initramfs_sha256": initramfs_sha,
        "initramfs_size_bytes": len(gz_bytes),
        "initramfs_contents": initramfs_sources,
        "run_tmpfs_artifacts": run_artifacts,
        "mock_openxr_runtime_injected": False,
        "fake_apps_injected": False,
        "optional_external_probes_in_run_tmpfs": {
            "frico_xr_probe": xr_probe_bin is not None,
            "frico_driver_smoke": xr_driver_probe_bin is not None,
        },
    }
    return output_path, initramfs_sha, len(gz_bytes), disclosure


def build_native_boot_qemu_command(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initramfs_path: Path,
    ext4_root_path: Path,
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
    probe_mode: str = "normal",
) -> list[str]:
    """Construct isolated headless QEMU ARM64 argv attaching native ext4 strictly read-only + external initrd."""
    if cpu not in ALLOWED_CPUS:
        raise NativeBootError(f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}")
    if not (128 <= memory_mb <= 1024):
        raise NativeBootError(f"memory_mb must be between 128 and 1024, got {memory_mb}")
    if not (1 <= smp <= 4):
        raise NativeBootError(f"smp must be between 1 and 4, got {smp}")
    if probe_mode not in ALLOWED_PROBE_MODES:
        raise NativeBootError(
            f"Unsupported probe_mode {probe_mode!r}; allowed: {', '.join(ALLOWED_PROBE_MODES)}"
        )

    file_node = json.dumps(
        {
            "driver": "file",
            "node-name": "frico-native-file",
            "filename": str(ext4_root_path.resolve()),
            "read-only": True,
        },
        separators=(",", ":"),
    )
    raw_node = json.dumps(
        {
            "driver": "raw",
            "node-name": "frico-native-raw",
            "file": "frico-native-file",
            "read-only": True,
        },
        separators=(",", ":"),
    )
    append_cmdline = " ".join(
        [
            "console=ttyAMA0,115200",
            "panic=-1",
            "rdinit=/init",
            f"systemd.unit={NATIVE_BOOT_TARGET}",
            "systemd.log_target=console",
            "systemd.log_level=info",
            "systemd.show_status=true",
            "systemd.crash_reboot=no",
            "loglevel=4",
            f"FRICO_VM_PROBE_MODE={probe_mode}",
        ]
    )
    return [
        qemu_bin,
        "-machine",
        "virt,gic-version=3",
        "-cpu",
        cpu,
        "-smp",
        str(smp),
        "-m",
        f"{memory_mb}M",
        "-nodefaults",
        "-nographic",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel_path),
        "-initrd",
        str(initramfs_path),
        "-blockdev",
        file_node,
        "-blockdev",
        raw_node,
        "-device",
        "nvme,id=nvme0,serial=frico-native-rootfs",
        "-device",
        "nvme-ns,drive=frico-native-raw,bus=nvme0,nsid=1",
        "-append",
        append_cmdline,
    ]


def parse_native_boot_console(console_text: str, *, truncated: bool = False) -> ParsedNativeConsole:
    """Parse structured FRICO_NATIVE_* / FRICO_VM_* markers, ld.so blocks, and systemd messages."""
    fields: dict[str, str] = {}
    ld_stdout_map: dict[str, list[str]] = {}
    ld_stderr_map: dict[str, list[str]] = {}
    failed_units: list[str] = []
    monado_json_lines: list[str] = []
    monado_stderr_lines: list[str] = []
    driver_json_lines: list[str] = []
    vit_json_lines: list[str] = []
    standalone_json_lines: list[str] = []
    standalone_stderr_lines: list[str] = []
    dbus_list_lines: list[str] = []

    systemd_banner_seen = False
    steamos_welcome_seen = False
    missing_machine_id_ro_logged = False
    power_down_seen = False

    mode: str | None = None
    cur_ld_target: str | None = None

    for raw_line in console_text.splitlines():
        clean = _ANSI_RE.sub("", raw_line).replace("\r", "").strip()
        if not clean:
            continue

        if "systemd 257.7-2.2-arch running in system mode" in clean:
            systemd_banner_seen = True
        if "Welcome to SteamOS!" in clean:
            steamos_welcome_seen = True
        if "Missing /etc/machine-id and /etc is mounted read-only" in clean:
            missing_machine_id_ro_logged = True
        if "reboot: Power down" in clean:
            power_down_seen = True

        if clean.startswith("FRICO_NATIVE_LD_BEGIN "):
            cur_ld_target = clean[len("FRICO_NATIVE_LD_BEGIN ") :].strip()
            ld_stdout_map[cur_ld_target] = []
            mode = "ld_stdout"
            continue
        if clean.startswith("FRICO_NATIVE_LD_END "):
            mode = None
            cur_ld_target = None
            continue
        if clean.startswith("FRICO_NATIVE_LD_STDERR_BEGIN "):
            cur_ld_target = clean[len("FRICO_NATIVE_LD_STDERR_BEGIN ") :].strip()
            ld_stderr_map[cur_ld_target] = []
            mode = "ld_stderr"
            continue
        if clean.startswith("FRICO_NATIVE_LD_STDERR_END "):
            mode = None
            cur_ld_target = None
            continue

        if clean == "FRICO_NATIVE_FAILED_UNITS_BEGIN":
            mode = "failed_units"
            continue
        if clean == "FRICO_NATIVE_FAILED_UNITS_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_MONADO_JSON_BEGIN":
            mode = "monado_json"
            continue
        if clean == "FRICO_VM_XR_MONADO_JSON_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_MONADO_STDERR_BEGIN":
            mode = "monado_stderr"
            continue
        if clean == "FRICO_VM_XR_MONADO_STDERR_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_DRIVER_JSON_BEGIN":
            mode = "driver_json"
            continue
        if clean == "FRICO_VM_XR_DRIVER_JSON_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_VIT_JSON_BEGIN":
            mode = "vit_json"
            continue
        if clean == "FRICO_VM_XR_VIT_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN":
            mode = "standalone_json"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN":
            mode = "standalone_framed_json"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN":
            mode = "standalone_stderr"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN":
            mode = "dbus_list"
            continue
        if clean == "FRICO_NATIVE_DBUS_LIST_NAMES_END":
            mode = None
            continue

        if mode == "ld_stdout" and cur_ld_target is not None:
            ld_stdout_map[cur_ld_target].append(clean)
            continue
        if mode == "ld_stderr" and cur_ld_target is not None:
            ld_stderr_map[cur_ld_target].append(clean)
            continue
        if mode == "failed_units":
            tok = clean.split()[0] if clean.split() else ""
            if tok and tok not in failed_units:
                failed_units.append(tok)
            continue
        if mode == "monado_json":
            monado_json_lines.append(clean)
            continue
        if mode == "monado_stderr":
            monado_stderr_lines.append(clean)
            continue
        if mode == "driver_json":
            driver_json_lines.append(clean)
            continue
        if mode == "vit_json":
            vit_json_lines.append(clean)
            continue
        if mode == "standalone_json":
            standalone_json_lines.append(clean)
            continue
        if mode == "standalone_framed_json":
            prefix = "FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE="
            if clean.startswith(prefix):
                standalone_json_lines.append(clean[len(prefix):])
            continue
        if mode == "standalone_stderr":
            standalone_stderr_lines.append(clean)
            continue
        if mode == "dbus_list":
            dbus_list_lines.append(clean)
            continue

        for prefix in ("FRICO_NATIVE_", "FRICO_VM_"):
            idx = clean.find(prefix)
            if idx != -1:
                sub = clean[idx:]
                if "=" in sub:
                    k, v = sub.split("=", 1)
                    fields[k] = v
                break

    ld_outputs: dict[str, tuple[str, str]] = {}
    for target in set(ld_stdout_map) | set(ld_stderr_map):
        out_s = "\n".join(ld_stdout_map.get(target, []))
        err_s = "\n".join(ld_stderr_map.get(target, []))[:MAX_MONADO_STDERR_CHARS]
        ld_outputs[target] = (out_s, err_s)

    monado_stderr_raw = (
        "\n".join(monado_stderr_lines)[:MAX_MONADO_STDERR_CHARS] if monado_stderr_lines else None
    )
    standalone_stderr_raw = (
        "\n".join(standalone_stderr_lines)[:MAX_MONADO_STDERR_CHARS]
        if standalone_stderr_lines
        else None
    )
    return ParsedNativeConsole(
        fields=fields,
        ld_list_outputs=ld_outputs,
        failed_units=tuple(sorted(failed_units)),
        xr_monado_json_raw="\n".join(monado_json_lines) if monado_json_lines else None,
        xr_monado_stderr_raw=monado_stderr_raw,
        xr_driver_json_raw="\n".join(driver_json_lines) if driver_json_lines else None,
        xr_vit_json_raw="\n".join(vit_json_lines) if vit_json_lines else None,
        standalone_check_json_raw="\n".join(standalone_json_lines) if standalone_json_lines else None,
        standalone_check_stderr_raw=standalone_stderr_raw,
        dbus_list_names_raw="\n".join(dbus_list_lines) if dbus_list_lines else None,
        systemd_banner_seen=systemd_banner_seen,
        steamos_welcome_seen=steamos_welcome_seen,
        missing_machine_id_ro_logged=missing_machine_id_ro_logged,
        power_down_seen=power_down_seen,
        truncated=truncated,
    )


def evaluate_standalone_check_output(
    rc_raw: str | None,
    json_raw: str | None,
    *,
    require_unprivileged_and_runtime_dir: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly evaluate in-guest ``pico4-monado-standalone --check --format json`` under QEMU.

    Requires exit code ``2`` with valid schema v1 JSON reporting ``ready: false`` and
    ``board_identity`` check ``ok: false`` (no launch/daemon/hardware access). Missing
    interpreter (rc 127), empty/garbage stdout, or malformed JSON fail closed.
    When ``require_unprivileged_and_runtime_dir=True`` (``--ephemeral-overlay`` mode),
    also requires ``ordinary_user`` and ``runtime_dir`` checks to report ``ok: true``.
    Emits only compact summary fields.
    """
    issues: list[str] = []
    if rc_raw != "2":
        issues.append(f"rc={rc_raw!r} (expected '2')")

    sc_json, sc_err = _try_parse_json_object(json_raw)
    board_id_ok: bool | None = None
    ordinary_user_ok: bool | None = None
    runtime_dir_ok: bool | None = None
    passed_count = 0
    failed_names: list[str] = []
    checks_total = 0

    if sc_err is not None or sc_json is None:
        issues.append(f"standalone --check JSON invalid: {sc_err or 'missing'}")
    else:
        sv = sc_json.get("schema_version")
        if type(sv) is not int or sv != 1:
            issues.append(f"unexpected schema_version={sv!r} (expected 1)")
        if sc_json.get("ready") is not False:
            issues.append(f"expected ready=false under QEMU, got {sc_json.get('ready')!r}")
        if sc_json.get("proves_runtime_rendering_or_tracking") is not False:
            issues.append("proves_runtime_rendering_or_tracking must be false")
        if sc_json.get("proves_physical_thermal_or_battery_safety") is not False:
            issues.append("proves_physical_thermal_or_battery_safety must be false")
        if sc_json.get("exec_wrapper") != "/usr/libexec/pico4/monado-service":
            issues.append(f"unexpected exec_wrapper={sc_json.get('exec_wrapper')!r}")

        raw_checks = sc_json.get("checks")
        if not isinstance(raw_checks, list) or not raw_checks:
            issues.append("standalone --check JSON missing non-empty 'checks' list")
        else:
            checks_total = len(raw_checks)
            for idx, item in enumerate(raw_checks):
                if (
                    not isinstance(item, dict)
                    or not isinstance(item.get("check"), str)
                    or not item["check"]
                    or type(item.get("ok")) is not bool
                ):
                    issues.append(f"malformed checks[{idx}] entry")
                    continue
                cname = item["check"]
                cok = item["ok"]
                if cok:
                    passed_count += 1
                else:
                    failed_names.append(cname)
                if cname == "board_identity":
                    board_id_ok = cok
                elif cname == "ordinary_user":
                    ordinary_user_ok = cok
                elif cname == "runtime_dir":
                    runtime_dir_ok = cok
            if board_id_ok is not False:
                issues.append(f"expected board_identity ok=false under QEMU, got {board_id_ok!r}")
            if require_unprivileged_and_runtime_dir:
                if ordinary_user_ok is not True:
                    issues.append(f"expected ordinary_user ok=true under DynamicUser, got {ordinary_user_ok!r}")
                if runtime_dir_ok is not True:
                    issues.append(f"expected runtime_dir ok=true with private 0700 XDG_RUNTIME_DIR, got {runtime_dir_ok!r}")
            if not failed_names:
                issues.append("expected at least one failed preflight check consistent with ready=false")

    summary = {
        "helper_path": "/" + STANDALONE_HELPER_REL,
        "returncode": rc_raw,
        "schema_version": sc_json.get("schema_version") if isinstance(sc_json, dict) else None,
        "ready": sc_json.get("ready") if isinstance(sc_json, dict) else None,
        "board_identity_ok": board_id_ok,
        "ordinary_user_ok": ordinary_user_ok,
        "runtime_dir_ok": runtime_dir_ok,
        "checks_total": checks_total,
        "checks_passed": passed_count,
        "checks_failed": len(failed_names),
        "failed_check_names": failed_names,
        "launched": False,
    }
    return len(issues) == 0, issues, summary


_DBUS_STRING_RE = re.compile(r'string\s+"([^"]+)"')


def parse_dbus_list_names(raw: str | None) -> dict[str, Any]:
    """Parse the guest's filtered ListNames reply (or a legacy raw reply)."""
    if not raw:
        return {
            "method_return": False,
            "well_known_names": (),
            "unique_connection_count": 0,
        }
    method_return = any(line.strip().startswith("method return") for line in raw.splitlines())
    well_known: list[str] = []
    unique_count = 0
    for m in _DBUS_STRING_RE.finditer(raw):
        name = m.group(1).strip()
        if name.startswith(":"):
            unique_count += 1
        elif name in ("org.freedesktop.DBus", *SYSTEMD_BUS_NAMES) and name not in well_known:
            well_known.append(name)
    count = re.search(r"^unique connections: (\d{1,9})$", raw, re.MULTILINE)
    if count:
        unique_count = int(count.group(1))
    well_known.sort()
    return {
        "method_return": method_return,
        "well_known_names": tuple(well_known),
        "unique_connection_count": unique_count,
    }


def _parse_nonneg_int(raw: str | None) -> int:
    if raw is None:
        return -1
    try:
        val = int(raw.strip())
    except ValueError:
        return -1
    return val if val >= 0 else -1


def evaluate_ephemeral_overlay_services(
    parsed: ParsedNativeConsole,
    profile_capabilities: dict[str, Any],
) -> tuple[dict[str, bool], list[str], dict[str, Any]]:
    """Evaluate --ephemeral-overlay mount invariants, real SteamOS system services, and D-Bus."""
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    root_opts_tokens = [tok.strip() for tok in f.get("FRICO_NATIVE_ROOT_OPTS", "").split(",") if tok.strip()]
    lower_opts_tokens = [tok.strip() for tok in f.get("FRICO_NATIVE_LOWER_OPTS", "").split(",") if tok.strip()]
    lower_has_ro = "ro" in lower_opts_tokens and "rw" not in lower_opts_tokens
    lower_has_noload = "norecovery" in lower_opts_tokens or "noload" in lower_opts_tokens
    overlay_rw = "rw" in root_opts_tokens

    rec(
        "ephemeral_overlay_and_lower_ro_ext4",
        f.get("FRICO_NATIVE_BOOTSTRAP_OVERLAY") == "1"
        and f.get("FRICO_NATIVE_OVERLAY_UPPER_EMPTY") == "1"
        and f.get("FRICO_NATIVE_ROOT_FSTYPE") == "overlay"
        and overlay_rw
        and f.get("FRICO_NATIVE_LOWER_FSTYPE") == "ext4"
        and f.get("FRICO_NATIVE_LOWER_BLOCK_DEV") == "nvme0n1"
        and lower_has_ro
        and lower_has_noload
        and f.get("FRICO_NATIVE_RUN_FSTYPE") == "tmpfs",
        f"overlay_boot={f.get('FRICO_NATIVE_BOOTSTRAP_OVERLAY')!r}, upper_empty={f.get('FRICO_NATIVE_OVERLAY_UPPER_EMPTY')!r}, "
        f"root={f.get('FRICO_NATIVE_ROOT_FSTYPE')!r}({f.get('FRICO_NATIVE_ROOT_OPTS')!r}), "
        f"lower={f.get('FRICO_NATIVE_LOWER_FSTYPE')!r}/{f.get('FRICO_NATIVE_LOWER_BLOCK_DEV')!r}({f.get('FRICO_NATIVE_LOWER_OPTS')!r}), "
        f"run={f.get('FRICO_NATIVE_RUN_FSTYPE')!r}",
    )
    lower_write_blocked = f.get("FRICO_NATIVE_LOWER_WRITE_RC", "0") not in ("", "0")
    rec(
        "lower_ro_disk_write_blocked",
        lower_write_blocked,
        f"lower_write_rc={f.get('FRICO_NATIVE_LOWER_WRITE_RC')!r} (expected nonzero EROFS)",
    )
    overlay_ram_writable = f.get("FRICO_NATIVE_OVERLAY_WRITE_RC") == "0"
    rec(
        "ephemeral_overlay_ram_writable",
        overlay_ram_writable,
        f"overlay_write_rc={f.get('FRICO_NATIVE_OVERLAY_WRITE_RC')!r} (expected '0')",
    )

    # Real upstream systemd services exercised on the empty RAM overlay
    sysusers_ok = (
        f.get("FRICO_NATIVE_SYSUSERS_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_SYSUSERS_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_SYSUSERS_RESULT") == "success"
        and f.get("FRICO_NATIVE_SYSUSERS_EXIT_STATUS") == "0"
        and f.get("FRICO_NATIVE_SYSUSERS_DBUS_PRESENT") == "1"
    )
    rec(
        "systemd_sysusers_active",
        sysusers_ok,
        f"state={f.get('FRICO_NATIVE_SYSUSERS_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_SYSUSERS_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_SYSUSERS_RESULT')!r}/{f.get('FRICO_NATIVE_SYSUSERS_EXIT_STATUS')!r}, "
        f"dbus_user={f.get('FRICO_NATIVE_SYSUSERS_DBUS_PRESENT')!r}",
    )

    ld_cache_bytes = _parse_nonneg_int(f.get("FRICO_NATIVE_LD_SO_CACHE_SIZE"))
    ldconfig_ok = (
        f.get("FRICO_NATIVE_LDCONFIG_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_LDCONFIG_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_LDCONFIG_RESULT") == "success"
        and f.get("FRICO_NATIVE_LDCONFIG_EXIT_STATUS") == "0"
        and ld_cache_bytes > 0
    )
    rec(
        "ldconfig_cache_generated",
        ldconfig_ok,
        f"state={f.get('FRICO_NATIVE_LDCONFIG_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_LDCONFIG_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_LDCONFIG_RESULT')!r}/{f.get('FRICO_NATIVE_LDCONFIG_EXIT_STATUS')!r}, "
        f"cache_bytes={ld_cache_bytes}",
    )

    rseed_bytes = _parse_nonneg_int(f.get("FRICO_NATIVE_RANDOM_SEED_SIZE"))
    random_seed_ok = (
        f.get("FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_RANDOMSEED_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_RANDOMSEED_RESULT") == "success"
        and f.get("FRICO_NATIVE_RANDOMSEED_EXIT_STATUS") == "0"
        and rseed_bytes > 0
    )
    rec(
        "systemd_random_seed_active",
        random_seed_ok,
        f"state={f.get('FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_RANDOMSEED_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_RANDOMSEED_RESULT')!r}/{f.get('FRICO_NATIVE_RANDOMSEED_EXIT_STATUS')!r}, "
        f"seed_bytes={rseed_bytes}",
    )

    dbus_parsed = parse_dbus_list_names(parsed.dbus_list_names_raw)
    well_known = dbus_parsed["well_known_names"]
    list_rc = f.get("FRICO_NATIVE_DBUS_LIST_NAMES_RC")
    list_ok = list_rc == "0" and dbus_parsed["method_return"]
    has_org_dbus = list_ok and "org.freedesktop.DBus" in well_known
    dbus_ok = (
        f.get("FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_DBUSSOCK_SUB_STATE") in ("running", "listening")
        and f.get("FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_DBUSBROKER_SUB_STATE") == "running"
        and f.get("FRICO_NATIVE_DBUS_SOCKET_PRESENT") == "1"
        and has_org_dbus
    )
    rec(
        "system_dbus_method_verified",
        dbus_ok,
        f"sock={f.get('FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_DBUSSOCK_SUB_STATE')!r}, "
        f"broker={f.get('FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_DBUSBROKER_SUB_STATE')!r}, "
        f"socket_file={f.get('FRICO_NATIVE_DBUS_SOCKET_PRESENT')!r}, "
        f"list_rc={list_rc!r}, "
        f"method_return={dbus_parsed['method_return']}, names={list(well_known)}",
    )

    service_queries: dict[str, dict[str, Any]] = {}
    for service, prop in (("systemd1", "Architecture"), ("login1", "IdleHint")):
        name = f"org.freedesktop.{service}"
        policy_present = _has_systemd_bus_policy(profile_capabilities, name)
        name_present = list_ok and name in well_known
        query_rc = f.get(f"FRICO_NATIVE_{service.upper()}_QUERY_RC")
        reply_valid = f.get(f"FRICO_NATIVE_{service.upper()}_REPLY_VALID") == "1"
        verified = dbus_ok and name_present and query_rc == "0" and reply_valid
        status = "untested"
        if policy_present or name_present:
            status = "verified" if verified else "failed"
            rec(
                f"system_dbus_{service}_query_verified",
                verified,
                f"{name}.Manager.{prop}: name present={name_present}, "
                f"query rc={query_rc!r}, valid reply={reply_valid}",
            )
        service_queries[service] = {
            "bus_name": name,
            "bus_name_present": name_present,
            "policy_present": policy_present,
            "property": prop,
            "returncode": query_rc,
            "reply_valid": reply_valid,
            "status": status,
        }

    login1 = service_queries["login1"]
    logind_state = {
        "active_state": f.get("FRICO_NATIVE_LOGIND_ACTIVE_STATE"),
        "sub_state": f.get("FRICO_NATIVE_LOGIND_SUB_STATE"),
        "result": f.get("FRICO_NATIVE_LOGIND_RESULT"),
        "exit_status": f.get("FRICO_NATIVE_LOGIND_EXIT_STATUS"),
    }
    logind_healthy = (
        logind_state["active_state"] == "active"
        and logind_state["sub_state"] == "running"
        and logind_state["result"] == "success"
        and logind_state["exit_status"] == "0"
        and LOGIND_UNIT not in parsed.failed_units
    )
    if login1["status"] != "untested":
        rec("systemd_logind_healthy", logind_healthy, f"{LOGIND_UNIT}: {logind_state}")

    unpriv_sa_report: dict[str, Any] | None = None
    if profile_capabilities.get("has_standalone_session"):
        unpriv_ok = (
            f.get("FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE") == "active"
            and f.get("FRICO_NATIVE_UNPRIVSA_SUB_STATE") == "exited"
            and f.get("FRICO_NATIVE_UNPRIVSA_RESULT") == "success"
            and f.get("FRICO_NATIVE_UNPRIVSA_EXIT_STATUS") == "0"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO") == "1"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE") == "700"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK") == "0"
        )
        rec(
            "unprivileged_standalone_service_ran",
            unpriv_ok,
            f"state={f.get('FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_UNPRIVSA_SUB_STATE')!r}/"
            f"{f.get('FRICO_NATIVE_UNPRIVSA_RESULT')!r}/{f.get('FRICO_NATIVE_UNPRIVSA_EXIT_STATUS')!r}, "
            f"euid_nonzero={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO')!r}, "
            f"xdg_mode={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE')!r}, "
            f"xdg_symlink={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK')!r}",
        )
        unpriv_sa_report = {
            "service": "frico-native-standalone-unpriv.service",
            "dynamic_user": True,
            "active_state": f.get("FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_UNPRIVSA_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_UNPRIVSA_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_UNPRIVSA_EXIT_STATUS"),
            "euid_nonzero": f.get("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO") == "1",
            "xdg_runtime_mode": f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE"),
            "xdg_runtime_is_symlink": f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK") == "1",
        }

    summary: dict[str, Any] = {
        "overlay_mode": "empty_ram_tmpfs_upper_over_ro_nvme_ext4",
        "upper_started_empty": f.get("FRICO_NATIVE_OVERLAY_UPPER_EMPTY") == "1",
        "overlay_ram_writable": overlay_ram_writable,
        "lower_mount": {
            "path": "/run/frico-native-lower",
            "fstype": f.get("FRICO_NATIVE_LOWER_FSTYPE"),
            "block_dev": f.get("FRICO_NATIVE_LOWER_BLOCK_DEV"),
            "opts": f.get("FRICO_NATIVE_LOWER_OPTS"),
            "write_blocked": lower_write_blocked,
        },
        "systemd_sysusers": {
            "active_state": f.get("FRICO_NATIVE_SYSUSERS_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_SYSUSERS_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_SYSUSERS_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_SYSUSERS_EXIT_STATUS"),
            "dbus_user_present": f.get("FRICO_NATIVE_SYSUSERS_DBUS_PRESENT") == "1",
        },
        "ldconfig": {
            "active_state": f.get("FRICO_NATIVE_LDCONFIG_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_LDCONFIG_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_LDCONFIG_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_LDCONFIG_EXIT_STATUS"),
            "ld_so_cache_bytes": max(ld_cache_bytes, 0),
        },
        "systemd_random_seed": {
            "active_state": f.get("FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_RANDOMSEED_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_RANDOMSEED_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_RANDOMSEED_EXIT_STATUS"),
            "random_seed_bytes": max(rseed_bytes, 0),
        },
        "dbus_socket": {
            "active_state": f.get("FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_DBUSSOCK_SUB_STATE"),
            "socket_present": f.get("FRICO_NATIVE_DBUS_SOCKET_PRESENT") == "1",
        },
        "dbus_broker": {
            "active_state": f.get("FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_DBUSBROKER_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_DBUSBROKER_RESULT"),
        },
        "dbus_list_names": {
            "returncode": list_rc,
            "method_return": dbus_parsed["method_return"],
            "well_known_names": list(well_known),
            "unique_connection_count": dbus_parsed["unique_connection_count"],
            "has_org_freedesktop_dbus": has_org_dbus,
            "has_org_freedesktop_systemd1": service_queries["systemd1"]["bus_name_present"],
            "has_org_freedesktop_login1": login1["bus_name_present"],
        },
        "systemd_logind": {
            **logind_state,
            "healthy": logind_healthy,
            "requested_by_target": login1["policy_present"],
            "dbus_policy_present": login1["policy_present"],
        },
        "systemd1_bus_name_present": service_queries["systemd1"]["bus_name_present"],
        "login1_bus_name_present": login1["bus_name_present"],
        "systemd_dbus_policies_present": bool(profile_capabilities.get("has_systemd_dbus_policies")),
        "system_dbus_service_queries": service_queries,
        "unprivileged_standalone_service": unpriv_sa_report,
    }
    return checks, failures, summary


def evaluate_native_boot_console(
    console_text: str,
    *,
    truncated: bool = False,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    ext4_sha256_before: str,
    ext4_sha256_after: str,
    ext4_size_before: int,
    ext4_size_after: int,
    profile_capabilities: dict[str, Any],
    expected_guest_digests: dict[str, str],
    ld_list_targets: tuple[str, ...],
    static_profile_gaps: tuple[dict[str, str], ...] = (),
    external_probe_digests: dict[str, str] | None = None,
    expect_external_xr_probe: bool = False,
    expect_external_driver_probe: bool = False,
    ephemeral_overlay: bool = False,
    xr_diag_mod: Any | None = None,
    driver_smoke_mod: Any | None = None,
) -> tuple[
    ParsedNativeConsole,
    dict[str, bool],
    tuple[str, ...],
    tuple[dict[str, str], ...],
    tuple[str, ...],
    dict[str, dict[str, Any]],
    dict[str, Any] | None,
    dict[str, Any] | None,
]:
    """Evaluate unmodified native filesystem boot console against strict invariants."""
    parsed = parse_native_boot_console(console_text, truncated=truncated)
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []
    observed_gaps: list[dict[str, str]] = [dict(g) for g in static_profile_gaps]

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Bootstrap switch_root & genuine native systemd PID 1 (no test substitute)
    record(
        "bootstrap_switch_root_ran",
        f.get("FRICO_NATIVE_BOOTSTRAP_START") == "1"
        and f.get("FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT") == "1"
        and "FRICO_NATIVE_BOOTSTRAP_ERROR" not in f,
        f"start={f.get('FRICO_NATIVE_BOOTSTRAP_START')!r}, switch_root={f.get('FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT')!r}, err={f.get('FRICO_NATIVE_BOOTSTRAP_ERROR')!r}",
    )
    record(
        "native_systemd_pid1_from_disk",
        parsed.systemd_banner_seen
        and f.get("FRICO_NATIVE_PID1_COMM") == "systemd"
        and f.get("FRICO_NATIVE_PID1_EXE") == NATIVE_SYSTEMD_PATH
        and "257.7-2.2" in f.get("FRICO_NATIVE_SYSTEMCTL_VERSION", "")
        and bool(f.get("FRICO_NATIVE_SYSTEMD_INVOCATION_ID")),
        f"banner={parsed.systemd_banner_seen}, comm={f.get('FRICO_NATIVE_PID1_COMM')!r}, "
        f"exe={f.get('FRICO_NATIVE_PID1_EXE')!r}, ver={f.get('FRICO_NATIVE_SYSTEMCTL_VERSION')!r}",
    )

    # 2. Pinned PICO 4 kernel release & ARM64 4K ABI
    uname_r = f.get("FRICO_NATIVE_UNAME_R", "")
    proc_ver = f.get("FRICO_NATIVE_PROC_VERSION", "")
    record(
        "pinned_pico4_kernel_release",
        f.get("FRICO_NATIVE_UNAME_S") == "Linux"
        and f.get("FRICO_NATIVE_UNAME_M") == "aarch64"
        and uname_r == "7.2.0-pico4"
        and "7.2.0-pico4" in proc_ver
        and f.get("FRICO_NATIVE_PAGESIZE") == "4096"
        and f.get("FRICO_NATIVE_LONG_BIT") == "64"
        and f.get("FRICO_NATIVE_GLIBC_CONF", "").startswith("glibc 2.42"),
        f"uname={f.get('FRICO_NATIVE_UNAME_S')!r}/{uname_r!r}/{f.get('FRICO_NATIVE_UNAME_M')!r}, "
        f"pagesize={f.get('FRICO_NATIVE_PAGESIZE')!r}, glibc={f.get('FRICO_NATIVE_GLIBC_CONF')!r}",
    )

    # 3. Genuine Steam Frame OS identity & real GNU bash + coreutils (no BusyBox on /)
    record(
        "steamos_holo_identity",
        parsed.steamos_welcome_seen
        and f.get("FRICO_NATIVE_OS_ID") == "steamos"
        and f.get("FRICO_NATIVE_OS_CODENAME") == "holo"
        and f.get("FRICO_NATIVE_OS_RELEASE_LINK") == "../usr/lib/os-release",
        f"welcome={parsed.steamos_welcome_seen}, id={f.get('FRICO_NATIVE_OS_ID')!r}, "
        f"codename={f.get('FRICO_NATIVE_OS_CODENAME')!r}, link={f.get('FRICO_NATIVE_OS_RELEASE_LINK')!r}",
    )
    record(
        "real_gnu_bash_and_coreutils",
        "5.3.3" in f.get("FRICO_NATIVE_BASH_VERSION", "")
        and "GNU coreutils" in f.get("FRICO_NATIVE_COREUTILS_VERSION", ""),
        f"bash={f.get('FRICO_NATIVE_BASH_VERSION')!r}, coreutils={f.get('FRICO_NATIVE_COREUTILS_VERSION')!r}",
    )
    record(
        "guest_clean_no_vm_artifacts_on_root",
        f.get("FRICO_NATIVE_ROOT_CLEAN") == "1",
        f"clean={f.get('FRICO_NATIVE_ROOT_CLEAN')!r}, dirty={f.get('FRICO_NATIVE_ROOT_DIRTY_PATHS')!r}",
    )

    # 4. Root filesystem & ephemeral overlay / service checks
    if ephemeral_overlay:
        ov_checks, ov_failures, services = evaluate_ephemeral_overlay_services(parsed, profile_capabilities)
        checks.update(ov_checks)
        failures.extend(ov_failures)
        untested = [
            query["bus_name"] for query in services["system_dbus_service_queries"].values()
            if query["status"] == "untested"
        ]
        if untested:
            observed_gaps.append(
                {
                    "gap": "system_dbus_services_untested",
                    "detail": "No upstream policy and no verified owned system-bus name for: " + ", ".join(untested),
                }
            )
    else:
        root_opts_tokens = [tok.strip() for tok in f.get("FRICO_NATIVE_ROOT_OPTS", "").split(",") if tok.strip()]
        has_ro = "ro" in root_opts_tokens and "rw" not in root_opts_tokens
        has_noload = "norecovery" in root_opts_tokens or "noload" in root_opts_tokens
        record(
            "direct_ro_nvme_ext4_root",
            f.get("FRICO_NATIVE_ROOT_FSTYPE") == "ext4"
            and f.get("FRICO_NATIVE_ROOT_BLOCK_DEV") == "nvme0n1"
            and has_ro
            and has_noload
            and f.get("FRICO_NATIVE_RUN_FSTYPE") == "tmpfs",
            f"fstype={f.get('FRICO_NATIVE_ROOT_FSTYPE')!r}, blk={f.get('FRICO_NATIVE_ROOT_BLOCK_DEV')!r}, "
            f"opts={f.get('FRICO_NATIVE_ROOT_OPTS')!r}, run={f.get('FRICO_NATIVE_RUN_FSTYPE')!r}",
        )
        record(
            "ro_root_write_blocked",
            f.get("FRICO_NATIVE_ROOT_WRITE_RC", "0") not in ("", "0"),
            f"write_rc={f.get('FRICO_NATIVE_ROOT_WRITE_RC')!r} (expected nonzero EROFS)",
        )

    # 5. In-guest SHA-256 verification of key unmodified native files vs verified ext4 manifest
    digest_mismatches: list[str] = []
    field_by_rel = {rel: fld for rel, fld, _ in NATIVE_KEY_DIGEST_CHECKS}
    for rel, exp_sha in sorted(expected_guest_digests.items()):
        fld = field_by_rel.get(rel)
        if not fld:
            continue
        got_sha = f.get(fld, "")
        if got_sha != exp_sha:
            digest_mismatches.append(f"/{rel}({got_sha!r}!={exp_sha!r})")
    record(
        "native_file_digests_match_manifest",
        len(expected_guest_digests) > 0 and len(digest_mismatches) == 0,
        "; ".join(digest_mismatches) if digest_mismatches else "ok",
    )
    record(
        "target_openxr_active_symlink_preserved",
        f.get("FRICO_NATIVE_OPENXR_ACTIVE_LINK") == "/usr/share/openxr/1/openxr_monado.json",
        f"active_runtime_link={f.get('FRICO_NATIVE_OPENXR_ACTIVE_LINK')!r}",
    )

    # 6. Genuine systemd unit execution (positive + deliberate negative control)
    record(
        "native_systemd_ok_service",
        f.get("FRICO_NATIVE_OK_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_OK_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_OK_RESULT") == "success"
        and f.get("FRICO_NATIVE_OK_EXIT_STATUS") == "0",
        f"state={f.get('FRICO_NATIVE_OK_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_OK_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_OK_RESULT')!r}/{f.get('FRICO_NATIVE_OK_EXIT_STATUS')!r}",
    )
    record(
        "native_systemd_deliberate_fail_service",
        f.get("FRICO_NATIVE_FAIL_ACTIVE_STATE") == "failed"
        and f.get("FRICO_NATIVE_FAIL_SUB_STATE") == "failed"
        and f.get("FRICO_NATIVE_FAIL_RESULT") == "exit-code"
        and f.get("FRICO_NATIVE_FAIL_EXIT_STATUS") == "42",
        f"state={f.get('FRICO_NATIVE_FAIL_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_FAIL_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_FAIL_RESULT')!r}/{f.get('FRICO_NATIVE_FAIL_EXIT_STATUS')!r}",
    )

    # 7. Honest classification of systemd failed units (known profile gaps vs unexpected failures)
    if ephemeral_overlay:
        # Zero upstream systemd unit failures are masked in --ephemeral-overlay mode.
        allowed_known_gap_units: set[str] = {
            "frico-native-deliberate-fail.service",
        }
    else:
        allowed_known_gap_units = {
            "frico-native-deliberate-fail.service",
            "systemd-random-seed.service",  # strictly RO /var/lib/systemd
        }
        if not profile_capabilities.get("has_mount_binary"):
            allowed_known_gap_units.update(
                {
                    "dev-hugepages.mount",
                    "dev-mqueue.mount",
                    "sys-kernel-debug.mount",
                    "sys-kernel-tracing.mount",
                    "tmp.mount",
                }
            )
        if not profile_capabilities.get("has_ld_so_cache"):
            allowed_known_gap_units.add("ldconfig.service")

    unexpected_failed = tuple(
        sorted(
            u
            for u in parsed.failed_units
            if u not in allowed_known_gap_units
            and not (
                f.get("FRICO_VM_PROBE_MODE") == "force-fail" and u == "frico-native-probe.service"
            )
        )
    )
    record(
        "unexpected_failed_units_absent",
        len(unexpected_failed) == 0 and (
            not ephemeral_overlay or f.get("FRICO_NATIVE_FAILED_UNITS_RC") == "0"
        ),
        f"unexpected failed units: {list(unexpected_failed)}, "
        f"failed-unit list rc={f.get('FRICO_NATIVE_FAILED_UNITS_RC')!r}",
    )

    # Tighten automatically when a future profile ships an empty /etc/machine-id mountpoint
    if profile_capabilities.get("has_empty_machine_id_mountpoint"):
        record(
            "machine_id_ro_mountpoint_initialized",
            not parsed.missing_machine_id_ro_logged
            and f.get("FRICO_NATIVE_ETC_MACHINE_ID_PRESENT") == "1"
            and f.get("FRICO_NATIVE_ETC_MACHINE_ID_LEN") == "32",
            f"ro_err_logged={parsed.missing_machine_id_ro_logged}, present={f.get('FRICO_NATIVE_ETC_MACHINE_ID_PRESENT')!r}, len={f.get('FRICO_NATIVE_ETC_MACHINE_ID_LEN')!r}",
        )

    if parsed.missing_machine_id_ro_logged:
        observed_gaps.append(
            {
                "gap": "runtime_systemd_missing_machine_id_on_ro_etc",
                "detail": (
                    "Genuine systemd 257 logged 'Missing /etc/machine-id and /etc is mounted read-only'; "
                    "add an empty 0-byte /etc/machine-id regular file to system/base so systemd bind-mounts "
                    "a transient /run/machine-id cleanly on read-only boots."
                ),
            }
        )
    ro_failed_units = [
        u for u in parsed.failed_units if u != "frico-native-deliberate-fail.service" and u in allowed_known_gap_units
    ]
    if ro_failed_units:
        observed_gaps.append(
            {
                "gap": "runtime_ro_profile_failed_units",
                "detail": "Upstream units failed due to missing profile binaries/RO paths: " + ", ".join(ro_failed_units),
            }
        )

    # 8. Real native XR/userspace dynamic loader checks (LD_WARN=yes LD_BIND_NOW=yes ld.so --list, no activation)
    drv_mod = driver_smoke_mod if driver_smoke_mod is not None else _import_frico_xr_driver_smoke()
    ld_results: dict[str, dict[str, Any]] = {}
    ld_issues: list[str] = []
    for idx, target in enumerate(ld_list_targets):
        rc_val = f.get(f"FRICO_NATIVE_LD_RC_{idx}")
        out_s, err_s = parsed.ld_list_outputs.get(target, ("", ""))
        lp = drv_mod.parse_ld_list_output(out_s, err_s)
        ok_t = (
            rc_val == "0"
            and lp["resolved_count"] > 0
            and not lp["not_found"]
            and not lp["undefined_symbols"]
            and not lp["non_sysroot_paths"]
        )
        ld_results[target] = {
            "returncode": rc_val,
            "resolved_count": lp["resolved_count"],
            "not_found": lp["not_found"],
            "undefined_symbols": lp["undefined_symbols"][:5],
            "non_sysroot_paths": lp["non_sysroot_paths"],
            "ok": ok_t,
            "executed": False,
        }
        if not ok_t:
            ld_issues.append(
                f"{target}(rc={rc_val!r}, resolved={lp['resolved_count']}, nf={lp['not_found']}, "
                f"undef={len(lp['undefined_symbols'])}, non_sysroot={lp['non_sysroot_paths']})"
            )
    record(
        "native_xr_userspace_ld_list_clean",
        len(ld_list_targets) > 0 and len(ld_issues) == 0,
        "; ".join(ld_issues) if ld_issues else "ok",
    )

    # 8b. Verified standalone launcher offline check (ONLY when verified standalone pair is present)
    if profile_capabilities.get("has_standalone_session"):
        sc_ok, sc_issues, _ = evaluate_standalone_check_output(
            f.get("FRICO_NATIVE_STANDALONE_CHECK_RC"),
            parsed.standalone_check_json_raw,
            require_unprivileged_and_runtime_dir=ephemeral_overlay,
        )
        record(
            "standalone_helper_check_blocked",
            sc_ok,
            "; ".join(sc_issues) if sc_issues else "ok",
        )

    # 9. Optional external ephemeral real-ABI probes (strictly in /run tmpfs, ZERO mock runtime!)
    ext_monado_report: dict[str, Any] | None = None
    if expect_external_xr_probe:
        exp_xr_sha = (external_probe_digests or {}).get("run/frico-native-check/bin/frico-xr-probe", "")
        got_xr_sha = f.get("FRICO_NATIVE_EXT_XR_PROBE_SHA256", "")
        xr_diag = xr_diag_mod if xr_diag_mod is not None else _import_frico_xr_monado_diag()
        monado_json, monado_err = _try_parse_json_object(parsed.xr_monado_json_raw)
        monado_rc_raw = f.get("FRICO_VM_XR_MONADO_RC", "")
        try:
            monado_rc_int = int(monado_rc_raw)
        except ValueError:
            monado_rc_int = -1
        monado_issues: list[str] = []
        if not exp_xr_sha or got_xr_sha != exp_xr_sha:
            monado_issues.append(f"probe SHA mismatch ({got_xr_sha!r}!={exp_xr_sha!r})")
        if f.get("FRICO_VM_XR_MONADO_SCOPE") != "client_abi_only_no_service_or_hardware":
            monado_issues.append(f"unexpected scope {f.get('FRICO_VM_XR_MONADO_SCOPE')!r}")
        outcome_summary: dict[str, Any] = {}
        if monado_err is not None or monado_json is None:
            monado_issues.append(f"invalid JSON: {monado_err or 'missing'}")
        else:
            eval_ok, eval_errors, outcome_summary = xr_diag.evaluate_probe_outcome(
                "monado_active_runtime",
                monado_rc_int,
                monado_json,
                parsed.xr_monado_stderr_raw or "",
            )
            if not eval_ok:
                monado_issues.extend(eval_errors or ["real_monado_openxr_diag failed"])
        record(
            "external_monado_openxr_client_abi",
            len(monado_issues) == 0,
            "; ".join(monado_issues) if monado_issues else "ok",
        )
        exts_obj = monado_json.get("extensions", {}) if isinstance(monado_json, dict) else {}
        rt_obj = monado_json.get("runtime", {}) if isinstance(monado_json, dict) else {}
        ext_monado_report = {
            "scope": "client_abi_only_no_service_or_hardware",
            "probe_location": "/run/frico-native-check/bin/frico-xr-probe (ephemeral tmpfs, not on ext4)",
            "mock_runtime_present": False,
            "monado_service_started": False,
            "classification": outcome_summary.get("classification") if isinstance(outcome_summary, dict) else None,
            "exit_code": monado_rc_int,
            "extension_count": exts_obj.get("total_count") if isinstance(exts_obj, dict) else None,
            "enumerate_extensions_result": rt_obj.get("enumerate_extensions_result") if isinstance(rt_obj, dict) else None,
            "create_instance_result": rt_obj.get("create_instance_result") if isinstance(rt_obj, dict) else None,
            "live_instance_created": bool(rt_obj.get("available")) if isinstance(rt_obj, dict) else False,
        }

    ext_driver_report: dict[str, Any] | None = None
    if expect_external_driver_probe:
        drv_manifest = drv_mod.load_manifest()
        delta = drv_mod.load_service_basalt_delta()
        exp_drv_sha = (external_probe_digests or {}).get("run/frico-native-check/bin/frico-driver-smoke", "")
        got_drv_sha = f.get("FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256", "")

        drv_json, drv_err = _try_parse_json_object(parsed.xr_driver_json_raw)
        drv_issues: list[str] = []
        if not exp_drv_sha or got_drv_sha != exp_drv_sha:
            drv_issues.append(f"probe SHA mismatch ({got_drv_sha!r}!={exp_drv_sha!r})")
        if f.get("FRICO_VM_XR_DRIVER_RC") != "0":
            drv_issues.append(f"rc={f.get('FRICO_VM_XR_DRIVER_RC')!r}")
        if drv_err is not None or drv_json is None:
            drv_issues.append(f"driver JSON invalid: {drv_err or 'missing'}")
        else:
            drv_issues.extend(drv_mod.validate_smoke_output(drv_manifest, drv_json, allow_empty_mnt=True))
            exp_ifaces = drv_manifest.expected_smoke_facts.get("expected_interface_versions", [])
            got_ifaces = drv_json.get("reported_interface_versions")
            if not isinstance(got_ifaces, list) or len(got_ifaces) != len(exp_ifaces):
                drv_issues.append(f"expected {len(exp_ifaces)} OpenVR interface versions")
        record(
            "external_driver_monado_abi",
            len(drv_issues) == 0,
            "; ".join(drv_issues) if drv_issues else "ok",
        )

        vit_json, vit_err = _try_parse_json_object(parsed.xr_vit_json_raw)
        vit_issues: list[str] = []
        if f.get("FRICO_VM_XR_VIT_RC") != "0":
            vit_issues.append(f"rc={f.get('FRICO_VM_XR_VIT_RC')!r}")
        if vit_err is not None or vit_json is None:
            vit_issues.append(f"VIT JSON invalid: {vit_err or 'missing'}")
        else:
            vit_issues.extend(drv_mod.validate_vit_smoke_output(delta, vit_json, allow_empty_mnt=True))
            exp_exp = delta.expected_linkage_facts.get("basalt", {}).get("required_vit_exports", [])
            got_exp = vit_json.get("found_vit_exports")
            if not isinstance(got_exp, list) or len(got_exp) != len(exp_exp):
                vit_issues.append(f"expected {len(exp_exp)} Basalt VIT exports")
        record(
            "external_basalt_vit_smoke",
            len(vit_issues) == 0,
            "; ".join(vit_issues) if vit_issues else "ok",
        )

        ext_driver_report = {
            "scope": "abi_only_no_init_or_tracking",
            "probe_location": "/run/frico-native-check/bin/frico-driver-smoke (ephemeral tmpfs, not on ext4)",
            "driver_monado_abi": {
                "ok": bool(drv_json.get("ok")) if isinstance(drv_json, dict) else False,
                "init_called": drv_json.get("init_called") if isinstance(drv_json, dict) else None,
                "reported_interface_count": (
                    len(drv_json.get("reported_interface_versions") or []) if isinstance(drv_json, dict) else 0
                ),
                "unsupported_rc": drv_json.get("unsupported_rc") if isinstance(drv_json, dict) else None,
                "loaded_object_count": (
                    len(drv_json.get("loaded_objects") or []) if isinstance(drv_json, dict) else 0
                ),
            },
            "basalt_vit": {
                "ok": bool(vit_json.get("ok")) if isinstance(vit_json, dict) else False,
                "tracking_api_called": vit_json.get("tracking_api_called") if isinstance(vit_json, dict) else None,
                "vit_version": vit_json.get("vit_version") if isinstance(vit_json, dict) else None,
                "found_vit_export_count": (
                    len(vit_json.get("found_vit_exports") or []) if isinstance(vit_json, dict) else 0
                ),
                "loaded_object_count": (
                    len(vit_json.get("loaded_objects") or []) if isinstance(vit_json, dict) else 0
                ),
            },
        }

    # 10. Bidirectional serial handshake, guest probe result, clean shutdown, & ext4 byte-identity
    record(
        "serial_handshake_verified",
        handshake_sent and f.get("FRICO_VM_HANDSHAKE_PONG") == nonce,
        f"sent={handshake_sent}, pong={f.get('FRICO_VM_HANDSHAKE_PONG')!r}, expected={nonce!r}",
    )
    record(
        "guest_probe_result_pass",
        f.get("FRICO_VM_RESULT") == "PASS"
        and f.get("FRICO_NATIVE_PROBE_RAN") == "1"
        and f.get("FRICO_VM_FORCED_FAILURE") != "1",
        f"result={f.get('FRICO_VM_RESULT')!r}, ran={f.get('FRICO_NATIVE_PROBE_RAN')!r}, "
        f"forced_fail={f.get('FRICO_VM_FORCED_FAILURE')!r}",
    )
    record(
        "clean_systemd_poweroff",
        f.get("FRICO_NATIVE_REPORT_COMPLETE") == "1"
        and f.get("FRICO_NATIVE_SHUTDOWN_REQUEST") == "1"
        and parsed.power_down_seen,
        f"report={f.get('FRICO_NATIVE_REPORT_COMPLETE')!r}, shutdown={f.get('FRICO_NATIVE_SHUTDOWN_REQUEST')!r}, "
        f"power_down={parsed.power_down_seen}",
    )
    record(
        "qemu_clean_exit",
        (not timed_out) and qemu_exit_code == 0 and (not parsed.truncated),
        f"exit={qemu_exit_code}, timed_out={timed_out}, truncated={parsed.truncated}",
    )
    record(
        "native_ext4_byte_identical_after_boot",
        ext4_sha256_before == ext4_sha256_after and ext4_size_before == ext4_size_after,
        f"before={ext4_sha256_before} ({ext4_size_before}B), after={ext4_sha256_after} ({ext4_size_after}B)",
    )

    return (
        parsed,
        checks,
        tuple(failures),
        tuple(observed_gaps),
        unexpected_failed,
        ld_results,
        ext_monado_report,
        ext_driver_report,
    )


def run_native_filesystem_boot_check(
    bundle_dir: Path,
    inputs_dir: Path,
    *,
    manifest: RuntimeManifest | None = None,
    ext4_image: Path | None = None,
    ext4_manifest_path: Path | None = None,
    xr_probe_bin: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
    timeout_sec: float = 60.0,
    probe_mode: str = "normal",
    nonce: str | None = None,
    workdir: Path | None = None,
    ephemeral_overlay: bool = False,
) -> NativeBootReport:
    """Verify an unmodified Frico native bundle + clean ext4, boot read-only under QEMU, and prove byte identity."""
    if not (1.0 <= timeout_sec <= 120.0):
        raise NativeBootError(f"timeout_sec must be between 1 and 120, got {timeout_sec}")
    eff_manifest = manifest if manifest is not None else load_manifest(DEFAULT_MANIFEST_PATH)

    ver = verify_native_boot_inputs(
        bundle_dir,
        inputs_dir,
        manifest=eff_manifest,
        ext4_image=ext4_image,
        ext4_manifest_path=ext4_manifest_path,
        xr_probe_bin=xr_probe_bin,
        xr_driver_probe_bin=xr_driver_probe_bin,
        ephemeral_overlay=ephemeral_overlay,
    )
    if not ver.passed:
        raise NativeBootError(
            "Pre-boot native bundle / ext4 verification failed:\n  - " + "\n  - ".join(ver.errors)
        )

    assert ver.kernel_path is not None and ver.kernel_sha256 is not None
    assert ver.ext4_path is not None and ver.ext4_sha256 is not None
    kernel_path = Path(ver.kernel_path)
    ext4_path = Path(ver.ext4_path)
    ext4_size_before, ext4_sha_before = ver.ext4_size_bytes, ver.ext4_sha256

    resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
    if not resolved_qemu:
        raise NativeBootError("qemu-system-aarch64 not found in PATH")

    run_nonce = nonce if nonce is not None else f"frico-{secrets.token_hex(8)}"
    if not NONCE_PATTERN.match(run_nonce):
        raise NativeBootError(f"Invalid handshake nonce {run_nonce!r}")

    if workdir is not None:
        try:
            workdir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise NativeBootError(f"Failed creating workdir {workdir}: {exc}") from exc

    with tempfile.TemporaryDirectory(prefix="frico-native-boot-", dir=workdir) as tmpdir:
        tmp_root = Path(tmpdir)
        os.chmod(tmp_root, 0o700)
        boot_kernel = tmp_root / "Image"
        try:
            _decompress_gzip_kernel(kernel_path, boot_kernel)
        except RunnerError as exc:
            raise NativeBootError(str(exc)) from exc

        initramfs_path = tmp_root / "ephemeral-bootstrap.cpio.gz"
        has_standalone = bool(ver.profile_capabilities.get("has_standalone_session"))
        has_dsp_helper = bool(ver.profile_capabilities.get("has_dsp_runtime_helper"))
        _, _, _, disclosure = build_native_bootstrap_initramfs(
            eff_manifest,
            inputs_dir,
            initramfs_path,
            expected_digest_paths=tuple(sorted(ver.expected_guest_digests.keys())),
            ld_list_targets=ver.ld_list_targets,
            xr_probe_bin=xr_probe_bin,
            xr_driver_probe_bin=xr_driver_probe_bin,
            has_standalone_session=has_standalone,
            has_dsp_runtime_helper=has_dsp_helper,
            ephemeral_overlay=ephemeral_overlay,
            request_logind=_has_systemd_bus_policy(ver.profile_capabilities, "org.freedesktop.login1"),
        )

        cmd = build_native_boot_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=boot_kernel,
            initramfs_path=initramfs_path,
            ext4_root_path=ext4_path,
            cpu=cpu,
            memory_mb=memory_mb,
            smp=smp,
            probe_mode=probe_mode,
        )

        t0 = time.monotonic()
        deadline = t0 + timeout_sec
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
        )
        assert proc.stdin is not None and proc.stdout is not None

        output = bytearray()
        truncated = False
        handshake_sent = False
        timed_out = False
        exit_code: int | None = None

        try:
            stdout_fd = proc.stdout.fileno()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                ready, _, _ = select.select([stdout_fd], [], [], min(0.2, remaining))
                if ready:
                    chunk = os.read(stdout_fd, 4096)
                    if not chunk:
                        break
                    if len(output) < MAX_CONSOLE_BYTES:
                        room = MAX_CONSOLE_BYTES - len(output)
                        output.extend(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                    if (not handshake_sent) and (
                        b"FRICO_VM_HANDSHAKE_READY\n" in output
                        or b"FRICO_VM_HANDSHAKE_READY\r\n" in output
                    ):
                        try:
                            proc.stdin.write(f"FRICO_PING {run_nonce}\n".encode("ascii"))
                            proc.stdin.flush()
                            handshake_sent = True
                        except BrokenPipeError:
                            pass
                elif proc.poll() is not None:
                    while True:
                        r_drain, _, _ = select.select([stdout_fd], [], [], 0.05)
                        if not r_drain:
                            break
                        chunk = os.read(stdout_fd, 4096)
                        if not chunk:
                            break
                        if len(output) < MAX_CONSOLE_BYTES:
                            room = MAX_CONSOLE_BYTES - len(output)
                            output.extend(chunk[:room])
                            if len(chunk) > room:
                                truncated = True
                        else:
                            truncated = True
                    break

            if timed_out:
                _terminate_process_group(proc)
                exit_code = proc.poll()
            else:
                exit_code = proc.wait(timeout=5.0)
        finally:
            for stream in (proc.stdin, proc.stdout):
                try:
                    stream.close()
                except OSError:
                    pass
            if proc.poll() is None:
                _terminate_process_group(proc)
        elapsed = time.monotonic() - t0

    # Post-boot byte-identity check on the unmodified native ext4 disk
    ext4_size_after, ext4_sha_after = _validate_native_ext4_regular_file(ext4_path)
    console_text = output.decode("utf-8", errors="replace")

    (
        parsed,
        checks,
        failures,
        observed_gaps,
        unexpected_failed,
        ld_results,
        ext_monado_report,
        ext_driver_report,
    ) = evaluate_native_boot_console(
        console_text,
        truncated=truncated,
        nonce=run_nonce,
        handshake_sent=handshake_sent,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        ext4_sha256_before=ext4_sha_before,
        ext4_sha256_after=ext4_sha_after,
        ext4_size_before=ext4_size_before,
        ext4_size_after=ext4_size_after,
        profile_capabilities=ver.profile_capabilities,
        expected_guest_digests=ver.expected_guest_digests,
        ld_list_targets=ver.ld_list_targets,
        static_profile_gaps=ver.static_profile_gaps,
        external_probe_digests=ver.external_probe_digests,
        expect_external_xr_probe=xr_probe_bin is not None,
        expect_external_driver_probe=xr_driver_probe_bin is not None,
        ephemeral_overlay=ephemeral_overlay,
    )

    standalone_report: dict[str, Any] | None = None
    if ver.profile_capabilities.get("has_standalone_session"):
        _, _, standalone_report = evaluate_standalone_check_output(
            parsed.fields.get("FRICO_NATIVE_STANDALONE_CHECK_RC"),
            parsed.standalone_check_json_raw,
            require_unprivileged_and_runtime_dir=ephemeral_overlay,
        )

    system_services_report: dict[str, Any] | None = None
    if ephemeral_overlay:
        _, _, system_services_report = evaluate_ephemeral_overlay_services(
            parsed, ver.profile_capabilities
        )

    overall_passed = bool(checks) and all(checks.values()) and len(failures) == 0
    scope_boundaries = {
        "execution_target": (
            "host_qemu_system_aarch64_virt_unmodified_native_ext4_ephemeral_ram_overlay"
            if ephemeral_overlay
            else "host_qemu_system_aarch64_virt_unmodified_native_ext4"
        ),
        "network_isolated": True,
        "host_folder_shares": False,
        "physical_devices": False,
        "disk_read_only": True,
        "ephemeral_ram_overlay_used": ephemeral_overlay,
        "native_ext4_mutated": False,
        "systemd_pid1_substituted": False,
        "fake_users_or_ids_baked": False,
        "user_login_or_pam_tested": False,
        "mock_openxr_runtime_used": False,
        "fake_apps_injected": False,
        "monado_service_started": False,
        "live_openxr_instance_created": False,
        "xr_driver_init_called": False,
        "xr_basalt_tracking_api_called": False,
        "boot_ready": False,
        "suitable_for_device_deployment": False,
        "pico4_hardware_booted": False,
        "steamvr_executed": False,
        "proprietary_or_eula_artifacts": False,
    }

    return NativeBootReport(
        overall_passed=overall_passed,
        bundle_dir=str(bundle_dir),
        kernel_path=str(kernel_path),
        kernel_sha256=ver.kernel_sha256,
        ext4_path=str(ext4_path),
        ext4_sha256_before=ext4_sha_before,
        ext4_sha256_after=ext4_sha_after,
        ext4_size_before=ext4_size_before,
        ext4_size_after=ext4_size_after,
        ext4_byte_identical=(ext4_sha_before == ext4_sha_after and ext4_size_before == ext4_size_after),
        qemu_binary=resolved_qemu,
        qemu_command=tuple(cmd),
        cpu_model=cpu,
        memory_mb=memory_mb,
        smp=smp,
        probe_mode=probe_mode,
        nonce=run_nonce,
        handshake_sent=handshake_sent,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        elapsed_seconds=elapsed,
        console_truncated=truncated,
        ephemeral_instrumentation=disclosure,
        profile_capabilities=ver.profile_capabilities,
        profile_gaps_observed=observed_gaps,
        failed_units_observed=parsed.failed_units,
        unexpected_failed_units=unexpected_failed,
        guest_fields=parsed.fields,
        ld_list_results=ld_results,
        external_monado_abi_report=ext_monado_report,
        external_driver_smoke_report=ext_driver_report,
        checks=checks,
        failures=failures,
        standalone_check_report=standalone_report,
        ephemeral_overlay=ephemeral_overlay,
        system_services_report=system_services_report,
        scope_boundaries=scope_boundaries,
        console_output=console_text,
    )
