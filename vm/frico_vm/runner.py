# SPDX-License-Identifier: MIT
"""Isolated headless QEMU ARM64 system boot runner and guest console verifier."""

from __future__ import annotations

from dataclasses import dataclass, field
import gzip
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from typing import Any

from .ext4_root import (
    JOINT_TARGET_KEY_CHECKS,
    STEAMFRAME_INIT_PATH,
    STEAMFRAME_SMOKE_TARGET,
    _import_frico_steamframe,
    _import_frico_xr_driver_smoke,
    _import_frico_xr_monado_diag,
)
from .manifest import (
    MAX_DECOMPRESSED_KERNEL_BYTES,
    ManifestError,
    RuntimeManifest,
    sha256_file,
    verify_kernel_file,
)

ALLOWED_CPUS = ("cortex-a76", "cortex-a72", "cortex-a57", "neoverse-n1", "max")
ALLOWED_PROBE_MODES = ("normal", "force-fail")
ALLOWED_INITRAMFS_PROVENANCES = (
    "caller_provided",
    "verified_manifest_build",
    "frico_system_ext4_run",
    "frico_system_ext4_steamframe_joint",
)
MAX_CONSOLE_BYTES = 1024 * 1024
MAX_EXT4_IMAGE_BYTES = 512 * 1024 * 1024
EXT4_SUPERBLOCK_MAGIC_OFFSET = 1024 + 56
EXT4_SUPERBLOCK_MAGIC = b"\x53\xef"
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
INIT_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._/-]{1,128}$")
SYSTEMD_UNIT_PATTERN = re.compile(r"^[A-Za-z0-9@._-]{1,128}$")
POWEROFF_PATTERN = re.compile(r"reboot:\s+Power down")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


MAX_MONADO_STDERR_CHARS = 4096


class RunnerError(RuntimeError):
    """Raised on invalid runner parameters, unverified kernel/disk inputs, or missing emulator."""


@dataclass(frozen=True)
class ParsedConsole:
    fields: dict[str, str]
    ldd_bash_lines: tuple[str, ...]
    xr_ldd_loader_lines: tuple[str, ...]
    xr_ldd_probe_lines: tuple[str, ...]
    xr_pos_json_raw: str | None
    xr_neg_json_raw: str | None
    handshake_ready_seen: bool
    kernel_poweroff_seen: bool
    truncated: bool
    xr_ldd_monado_lines: tuple[str, ...] = ()
    xr_monado_json_raw: str | None = None
    xr_monado_stderr_raw: str | None = None
    xr_driver_json_raw: str | None = None
    xr_vit_json_raw: str | None = None
    xr_ldd_monado_service_lines: tuple[str, ...] = ()
    xr_ldd_monado_service_stderr_raw: str | None = None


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
                payload["xr_monado_client_abi_report"] = self.xr_monado_client_abi_report
                if self.expect_driver_smoke:
                    payload["xr_driver_smoke_report"] = self.xr_driver_smoke_report
        if include_console:
            payload["console_output"] = self.console_output
        return payload


def validate_ext4_image_file(ext4_path: Path) -> tuple[int, str]:
    """Validate that ext4_path is a private regular ext4 image (no symlinks, /dev, or arbitrary media)."""
    raw_str = str(ext4_path)
    if any(ch in raw_str for ch in ("\x00", "\n", "\r")):
        raise RunnerError(f"Unsafe characters in ext4 image path: {raw_str!r}")
    if raw_str.startswith("/dev/"):
        raise RunnerError(f"Refusing device path as ext4 image: {ext4_path}")
    if ext4_path.is_symlink():
        raise RunnerError(f"Refusing symlink ext4 image path: {ext4_path}")
    try:
        st = ext4_path.lstat()
    except OSError as exc:
        raise RunnerError(f"ext4 image not accessible: {ext4_path} ({exc})") from exc
    if not stat.S_ISREG(st.st_mode):
        raise RunnerError(f"ext4 image must be an ordinary regular file: {ext4_path}")
    if st.st_size < 2048 or st.st_size > MAX_EXT4_IMAGE_BYTES:
        raise RunnerError(
            f"ext4 image size {st.st_size} outside permitted bounds (2048..{MAX_EXT4_IMAGE_BYTES})"
        )
    try:
        with ext4_path.open("rb") as fh:
            fh.seek(EXT4_SUPERBLOCK_MAGIC_OFFSET)
            magic = fh.read(2)
    except OSError as exc:
        raise RunnerError(f"Failed reading ext4 superblock from {ext4_path}: {exc}") from exc
    if magic != EXT4_SUPERBLOCK_MAGIC:
        raise RunnerError(
            f"File is not a valid ext4 filesystem image (missing 0xEF53 superblock magic): {ext4_path}"
        )
    try:
        return sha256_file(ext4_path)
    except ManifestError as exc:
        raise RunnerError(str(exc)) from exc


def build_qemu_command(
    *,
    qemu_bin: str,
    kernel_path: Path,
    initramfs_path: Path | None = None,
    ext4_root_path: Path | None = None,
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
    probe_mode: str = "normal",
    init_path: str = "/init",
    systemd_unit: str | None = None,
    steamframe_systemd: bool = False,
) -> list[str]:
    """Construct a strictly isolated, network-free, headless qemu-system-aarch64 argv."""
    if cpu not in ALLOWED_CPUS:
        raise RunnerError(f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}")
    if not (128 <= memory_mb <= 1024):
        raise RunnerError(f"memory_mb must be between 128 and 1024, got {memory_mb}")
    if not (1 <= smp <= 4):
        raise RunnerError(f"smp must be between 1 and 4, got {smp}")
    if probe_mode not in ALLOWED_PROBE_MODES:
        raise RunnerError(
            f"Unsupported probe_mode {probe_mode!r}; allowed: {', '.join(ALLOWED_PROBE_MODES)}"
        )
    if (initramfs_path is None) == (ext4_root_path is None):
        raise RunnerError("Specify exactly one of initramfs_path or ext4_root_path")
    if not INIT_PATH_PATTERN.match(init_path) or ".." in init_path.split("/"):
        raise RunnerError(f"Unsafe init_path {init_path!r}")
    if systemd_unit is not None and not SYSTEMD_UNIT_PATTERN.match(systemd_unit):
        raise RunnerError(f"Unsafe systemd_unit {systemd_unit!r}")

    cmd = [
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
    ]

    if initramfs_path is not None:
        append_cmdline = (
            f"console=ttyAMA0,115200 panic=-1 rdinit={init_path} quiet loglevel=3 "
            f"FRICO_VM_PROBE_MODE={probe_mode}"
        )
        cmd.extend(["-initrd", str(initramfs_path), "-append", append_cmdline])
    else:
        assert ext4_root_path is not None
        # Use strict JSON -blockdev at both file and raw layers (no QEMU comma/colon filename interpolation)
        file_node = json.dumps(
            {
                "driver": "file",
                "node-name": "frico-root-file",
                "filename": str(ext4_root_path.resolve()),
                "read-only": True,
            },
            separators=(",", ":"),
        )
        raw_node = json.dumps(
            {
                "driver": "raw",
                "node-name": "frico-root-raw",
                "file": "frico-root-file",
                "read-only": True,
            },
            separators=(",", ":"),
        )
        append_parts = [
            "console=ttyAMA0,115200",
            "panic=-1",
            "root=/dev/nvme0n1",
            "rootfstype=ext4",
            "rootflags=ro,noload",
            "rootwait",
            f"init={init_path}",
        ]
        if steamframe_systemd:
            if systemd_unit is not None:
                append_parts.append(f"systemd.unit={systemd_unit}")
            append_parts.extend(
                [
                    "systemd.log_target=console",
                    "systemd.log_level=info",
                    "systemd.show_status=true",
                    "systemd.crash_reboot=no",
                    "loglevel=4",
                    f"FRICO_VM_PROBE_MODE={probe_mode}",
                ]
            )
        else:
            append_parts.extend(
                [
                    "quiet",
                    "loglevel=3",
                    f"FRICO_VM_PROBE_MODE={probe_mode}",
                ]
            )
            if systemd_unit is not None:
                append_parts.append(f"systemd.unit={systemd_unit}")
        cmd.extend(
            [
                "-blockdev",
                file_node,
                "-blockdev",
                raw_node,
                "-device",
                "nvme,id=nvme0,serial=frico-rootfs",
                "-device",
                "nvme-ns,drive=frico-root-raw,bus=nvme0,nsid=1",
                "-append",
                " ".join(append_parts),
            ]
        )

    return cmd


def parse_guest_console(console_text: str, *, truncated: bool = False) -> ParsedConsole:
    """Parse structured FRICO_VM_* markers, delimited blocks, and kernel poweroff message."""
    fields: dict[str, str] = {}
    ldd_bash_lines: list[str] = []
    xr_ldd_loader_lines: list[str] = []
    xr_ldd_probe_lines: list[str] = []
    xr_ldd_monado_lines: list[str] = []
    xr_ldd_monado_service_lines: list[str] = []
    xr_ldd_monado_service_stderr_lines: list[str] = []
    xr_pos_json_lines: list[str] = []
    xr_neg_json_lines: list[str] = []
    xr_monado_json_lines: list[str] = []
    xr_monado_stderr_lines: list[str] = []
    xr_driver_json_lines: list[str] = []
    xr_vit_json_lines: list[str] = []
    xr_pos_seen = False
    xr_neg_seen = False
    xr_monado_seen = False
    xr_monado_stderr_seen = False
    xr_driver_seen = False
    xr_vit_seen = False
    xr_ldd_monado_service_stderr_seen = False

    active_block: str | None = None
    handshake_ready_seen = False
    kernel_poweroff_seen = False

    block_markers = {
        "FRICO_VM_LDD_BASH_BEGIN": ("ldd_bash", True),
        "FRICO_VM_LDD_BASH_END": ("ldd_bash", False),
        "FRICO_VM_XR_LDD_LOADER_BEGIN": ("xr_ldd_loader", True),
        "FRICO_VM_XR_LDD_LOADER_END": ("xr_ldd_loader", False),
        "FRICO_VM_XR_LDD_PROBE_BEGIN": ("xr_ldd_probe", True),
        "FRICO_VM_XR_LDD_PROBE_END": ("xr_ldd_probe", False),
        "FRICO_VM_XR_LDD_MONADO_BEGIN": ("xr_ldd_monado", True),
        "FRICO_VM_XR_LDD_MONADO_END": ("xr_ldd_monado", False),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN": ("xr_ldd_monado_service", True),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_END": ("xr_ldd_monado_service", False),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN": ("xr_ldd_monado_service_stderr", True),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END": ("xr_ldd_monado_service_stderr", False),
        "FRICO_VM_XR_POS_JSON_BEGIN": ("xr_pos_json", True),
        "FRICO_VM_XR_POS_JSON_END": ("xr_pos_json", False),
        "FRICO_VM_XR_NEG_JSON_BEGIN": ("xr_neg_json", True),
        "FRICO_VM_XR_NEG_JSON_END": ("xr_neg_json", False),
        "FRICO_VM_XR_MONADO_JSON_BEGIN": ("xr_monado_json", True),
        "FRICO_VM_XR_MONADO_JSON_END": ("xr_monado_json", False),
        "FRICO_VM_XR_MONADO_STDERR_BEGIN": ("xr_monado_stderr", True),
        "FRICO_VM_XR_MONADO_STDERR_END": ("xr_monado_stderr", False),
        "FRICO_VM_XR_DRIVER_JSON_BEGIN": ("xr_driver_json", True),
        "FRICO_VM_XR_DRIVER_JSON_END": ("xr_driver_json", False),
        "FRICO_VM_XR_VIT_JSON_BEGIN": ("xr_vit_json", True),
        "FRICO_VM_XR_VIT_JSON_END": ("xr_vit_json", False),
    }

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        stripped_line = line.strip()
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        if stripped_line == "FRICO_VM_HANDSHAKE_READY" or stripped_line.startswith(
            "FRICO_VM_HANDSHAKE_READY"
        ):
            handshake_ready_seen = True
            continue
        if stripped_line in block_markers:
            bname, is_begin = block_markers[stripped_line]
            if is_begin:
                active_block = bname
                if bname == "xr_pos_json":
                    xr_pos_seen = True
                elif bname == "xr_neg_json":
                    xr_neg_seen = True
                elif bname == "xr_monado_json":
                    xr_monado_seen = True
                elif bname == "xr_monado_stderr":
                    xr_monado_stderr_seen = True
                elif bname == "xr_driver_json":
                    xr_driver_seen = True
                elif bname == "xr_vit_json":
                    xr_vit_seen = True
                elif bname == "xr_ldd_monado_service_stderr":
                    xr_ldd_monado_service_stderr_seen = True
            elif active_block == bname:
                active_block = None
            continue

        if active_block == "ldd_bash":
            if stripped_line:
                ldd_bash_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_loader":
            if stripped_line:
                xr_ldd_loader_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_probe":
            if stripped_line:
                xr_ldd_probe_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado":
            if stripped_line:
                xr_ldd_monado_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado_service":
            if stripped_line:
                xr_ldd_monado_service_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado_service_stderr":
            xr_ldd_monado_service_stderr_lines.append(line)
            continue
        if active_block == "xr_pos_json":
            xr_pos_json_lines.append(line)
            continue
        if active_block == "xr_neg_json":
            xr_neg_json_lines.append(line)
            continue
        if active_block == "xr_monado_json":
            xr_monado_json_lines.append(line)
            continue
        if active_block == "xr_monado_stderr":
            xr_monado_stderr_lines.append(line)
            continue
        if active_block == "xr_driver_json":
            xr_driver_json_lines.append(line)
            continue
        if active_block == "xr_vit_json":
            xr_vit_json_lines.append(line)
            continue

        marker_idx = line.find("FRICO_VM_")
        if marker_idx != -1:
            candidate = line[marker_idx:]
            if "=" in candidate:
                key, val = candidate.split("=", 1)
                if re.fullmatch(r"FRICO_VM_[A-Z0-9_]+", key):
                    fields[key] = val

    monado_stderr_raw: str | None = None
    if xr_monado_stderr_seen:
        monado_stderr_raw = "\n".join(xr_monado_stderr_lines).strip()[:MAX_MONADO_STDERR_CHARS]
    monado_svc_stderr_raw: str | None = None
    if xr_ldd_monado_service_stderr_seen:
        monado_svc_stderr_raw = "\n".join(xr_ldd_monado_service_stderr_lines).strip()[:MAX_MONADO_STDERR_CHARS]

    return ParsedConsole(
        fields=fields,
        ldd_bash_lines=tuple(ldd_bash_lines),
        xr_ldd_loader_lines=tuple(xr_ldd_loader_lines),
        xr_ldd_probe_lines=tuple(xr_ldd_probe_lines),
        xr_pos_json_raw="\n".join(xr_pos_json_lines).strip() if xr_pos_seen else None,
        xr_neg_json_raw="\n".join(xr_neg_json_lines).strip() if xr_neg_seen else None,
        handshake_ready_seen=handshake_ready_seen,
        kernel_poweroff_seen=kernel_poweroff_seen,
        truncated=truncated,
        xr_ldd_monado_lines=tuple(xr_ldd_monado_lines),
        xr_monado_json_raw="\n".join(xr_monado_json_lines).strip() if xr_monado_seen else None,
        xr_monado_stderr_raw=monado_stderr_raw,
        xr_driver_json_raw="\n".join(xr_driver_json_lines).strip() if xr_driver_seen else None,
        xr_vit_json_raw="\n".join(xr_vit_json_lines).strip() if xr_vit_seen else None,
        xr_ldd_monado_service_lines=tuple(xr_ldd_monado_service_lines),
        xr_ldd_monado_service_stderr_raw=monado_svc_stderr_raw,
    )


def _try_parse_json_object(raw: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None or not raw.strip():
        return None, "missing JSON payload"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, "JSON root is not an object"
    return parsed, None


def evaluate_guest_console(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    *,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    kernel_profile: str | None = None,
    check_kernel_prefix: bool = True,
    expect_xr: bool = False,
    expect_ext4_root: bool = False,
    ext4_sha256_before: str | None = None,
    ext4_sha256_after: str | None = None,
    expected_xr_fixture_digests: dict[str, str] | None = None,
) -> tuple[dict[str, bool], tuple[str, ...], dict[str, Any] | None, dict[str, Any] | None]:
    """Evaluate boot, identity, Holo Core binary, handshake, ext4 root, XR, failure, and shutdown checks."""
    facts = manifest.expected_guest_facts
    kernel_spec = manifest.select_kernel(kernel_profile)
    fields = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []
    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    record("not_timed_out", not timed_out, "QEMU guest exceeded wall-clock timeout")
    record(
        "console_not_truncated",
        not parsed.truncated,
        f"guest serial output exceeded {MAX_CONSOLE_BYTES} byte cap",
    )
    record(
        "clean_qemu_exit",
        qemu_exit_code == 0,
        f"expected QEMU exit code 0, got {qemu_exit_code}",
    )
    record(
        "kernel_poweroff_observed",
        parsed.kernel_poweroff_seen and fields.get("FRICO_VM_SHUTDOWN_REQUEST") == "1",
        "did not observe guest shutdown request and kernel 'reboot: Power down'",
    )
    record(
        "serial_handshake",
        (
            parsed.handshake_ready_seen
            and handshake_sent
            and fields.get("FRICO_VM_HANDSHAKE_PONG") == nonce
        ),
        f"expected handshake pong {nonce!r}, got {fields.get('FRICO_VM_HANDSHAKE_PONG')!r}",
    )
    record(
        "linux_identity",
        fields.get("FRICO_VM_UNAME_S") == facts.get("uname_s", "Linux")
        and bool(fields.get("FRICO_VM_UNAME_R"))
        and "Linux version" in fields.get("FRICO_VM_PROC_VERSION", ""),
        f"unexpected Linux identity uname_s={fields.get('FRICO_VM_UNAME_S')!r} uname_r={fields.get('FRICO_VM_UNAME_R')!r}",
    )
    if check_kernel_prefix and kernel_spec.expected_uname_r_prefix:
        uname_r = fields.get("FRICO_VM_UNAME_R", "")
        record(
            "expected_kernel_release",
            uname_r.startswith(kernel_spec.expected_uname_r_prefix),
            f"expected uname -r prefix {kernel_spec.expected_uname_r_prefix!r}, got {uname_r!r}",
        )
    record(
        "aarch64_identity",
        fields.get("FRICO_VM_UNAME_M") == facts.get("uname_m", "aarch64")
        and fields.get("FRICO_VM_PAGESIZE") == str(facts.get("pagesize", 4096))
        and fields.get("FRICO_VM_LONG_BIT") == str(facts.get("long_bit", 64))
        and fields.get("FRICO_VM_CPU_ARCH") == "8",
        (
            f"unexpected AArch64 identity uname_m={fields.get('FRICO_VM_UNAME_M')!r} "
            f"pagesize={fields.get('FRICO_VM_PAGESIZE')!r} long_bit={fields.get('FRICO_VM_LONG_BIT')!r} "
            f"cpu_arch={fields.get('FRICO_VM_CPU_ARCH')!r}"
        ),
    )

    if expect_ext4_root:
        expected_dev = (
            manifest.ext4_profile.block_device
            if manifest.ext4_profile is not None
            else "/dev/nvme0n1"
        )
        expected_blk_name = Path(expected_dev).name
        root_fstype = fields.get("FRICO_VM_ROOT_FSTYPE", "")
        root_source = fields.get("FRICO_VM_ROOT_SOURCE", "")
        root_blk = fields.get("FRICO_VM_ROOT_BLOCK_DEV", "")
        root_opts_tokens = [
            tok.strip() for tok in fields.get("FRICO_VM_ROOT_OPTS", "").split(",") if tok.strip()
        ]
        write_rc = fields.get("FRICO_VM_ROOT_WRITE_RC", "")
        write_rejected = write_rc.isdigit() and int(write_rc) != 0

        record(
            "ext4_root_mounted",
            fields.get("FRICO_VM_EXT4_ROOT_MODE") == "1"
            and root_fstype == "ext4"
            and (root_blk == expected_blk_name or root_source == expected_dev),
            f"expected ext4 root on {expected_dev}, got fstype={root_fstype!r} source={root_source!r} blk={root_blk!r}",
        )
        record(
            "ext4_root_readonly",
            ("ro" in root_opts_tokens)
            and ("rw" not in root_opts_tokens)
            and ("norecovery" in root_opts_tokens or "noload" in root_opts_tokens)
            and write_rejected,
            f"expected read-only+norecovery root opts + non-zero write RC, got opts={fields.get('FRICO_VM_ROOT_OPTS')!r} write_rc={write_rc!r}",
        )
        record(
            "ext4_image_unchanged",
            bool(ext4_sha256_before)
            and bool(ext4_sha256_after)
            and ext4_sha256_before == ext4_sha256_after,
            f"ext4 image hash changed or missing: before={ext4_sha256_before!r} after={ext4_sha256_after!r}",
        )
        record(
            "ext4_assembly_info_present",
            fields.get("FRICO_VM_ASSEMBLY_INFO_PRESENT") == "1",
            f"expected /usr/share/frico/assembly-info.json present on ext4 root, got {fields.get('FRICO_VM_ASSEMBLY_INFO_PRESENT')!r}",
        )
        if manifest.ext4_profile is not None:
            p4_pairs = [
                ("usr/lib/systemd/zram-generator.conf.d/50-pico4.conf", "FRICO_VM_PICO4_ZRAM_SHA256"),
                ("etc/sysctl.d/50-pico4-memory.conf", "FRICO_VM_PICO4_SYSCTL_SHA256"),
                ("usr/lib/systemd/system-preset/50-pico4-base.preset", "FRICO_VM_PICO4_PRESET_SHA256"),
            ]
            p4_mismatches: list[str] = []
            for mpath, fname in p4_pairs:
                spec = manifest.ext4_profile.expected_member_digests.get(mpath)
                if spec is None:
                    continue
                got_sha = fields.get(fname, "")
                if got_sha != spec.sha256:
                    p4_mismatches.append(f"{mpath}({got_sha!r}!={spec.sha256!r})")
            record(
                "pico4_open_pkg_digests",
                len(p4_mismatches) == 0,
                f"in-guest PICO 4 open package digest mismatch: {', '.join(p4_mismatches)}",
            )

    bash_banner = fields.get("FRICO_VM_BASH_BANNER", "")
    bash_banner_ok = all(sub in bash_banner for sub in facts.get("bash_banner_substrings", ()))
    record(
        "holo_bash_execution",
        fields.get("FRICO_VM_BASH_VERSION", "").startswith(str(facts.get("bash_version_prefix", "")))
        and fields.get("FRICO_VM_MACHTYPE") == facts.get("machtype")
        and bash_banner_ok,
        f"unexpected Holo bash output version={fields.get('FRICO_VM_BASH_VERSION')!r} banner={bash_banner!r}",
    )

    ldso_banner = fields.get("FRICO_VM_LDSO_BANNER", "")
    libc_banner = fields.get("FRICO_VM_LIBC_BANNER", "")
    glibc_ok = (
        fields.get("FRICO_VM_GLIBC_CONF") == facts.get("glibc_conf")
        and all(sub in ldso_banner for sub in facts.get("ldso_banner_substrings", ()))
        and all(sub in libc_banner for sub in facts.get("libc_banner_substrings", ()))
    )
    record(
        "holo_glibc_ldso_execution",
        glibc_ok,
        f"unexpected Holo glibc/ldso output conf={fields.get('FRICO_VM_GLIBC_CONF')!r} ldso={ldso_banner!r} libc={libc_banner!r}",
    )

    bb_banner = fields.get("FRICO_VM_BUSYBOX_BANNER", "")
    record(
        "holo_busybox_execution",
        all(sub in bb_banner for sub in facts.get("busybox_banner_substrings", ())),
        f"unexpected Holo busybox output banner={bb_banner!r}",
    )

    ldd_joined = "\n".join(parsed.ldd_bash_lines)
    missing_libs = [
        lib for lib in facts.get("required_bash_linked_libs", ()) if lib not in ldd_joined
    ]
    record(
        "holo_dynamic_linking",
        len(missing_libs) == 0,
        f"missing expected Holo Core linked libraries in ld.so --list /usr/bin/bash: {missing_libs}",
    )

    digest_pairs = [
        ("usr/bin/bash", "FRICO_VM_BASH_SHA256"),
        ("usr/lib/libc.so.6", "FRICO_VM_LIBC_SHA256"),
        ("usr/lib/ld-linux-aarch64.so.1", "FRICO_VM_LDSO_SHA256"),
        ("usr/bin/busybox", "FRICO_VM_BUSYBOX_SHA256"),
    ]
    digest_mismatches: list[str] = []
    for member_path, field_name in digest_pairs:
        spec = manifest.expected_member_digests.get(member_path)
        if spec is None:
            continue
        got_sha = fields.get(field_name, "")
        if got_sha != spec.sha256:
            digest_mismatches.append(f"{member_path}({got_sha!r}!={spec.sha256!r})")
    record(
        "in_guest_binary_digests",
        len(digest_mismatches) == 0,
        f"in-guest binary SHA-256 mismatch: {', '.join(digest_mismatches)}",
    )

    expected_fail_rc = str(facts.get("controlled_fail_exit_rc", 42))
    expected_missing_rc = str(facts.get("controlled_fail_missing_rc", 127))
    record(
        "controlled_failure_propagation",
        fields.get("FRICO_VM_FAIL_EXIT_RC") == expected_fail_rc
        and fields.get("FRICO_VM_FAIL_MISSING_RC") == expected_missing_rc,
        (
            f"unexpected controlled failure RCs exit={fields.get('FRICO_VM_FAIL_EXIT_RC')!r} "
            f"missing={fields.get('FRICO_VM_FAIL_MISSING_RC')!r}"
        ),
    )

    if expect_xr:
        xr_pos_report, xr_neg_report = _evaluate_xr_console(
            manifest,
            parsed,
            record,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )

    record(
        "guest_probe_result_pass",
        fields.get("FRICO_VM_RESULT") == "PASS",
        f"guest reported FRICO_VM_RESULT={fields.get('FRICO_VM_RESULT')!r}",
    )

    return checks, tuple(failures), xr_pos_report, xr_neg_report


def _evaluate_xr_console(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    record: Any,
    *,
    expected_xr_fixture_digests: dict[str, str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Evaluate Holo Core OpenXR loader, explicit simulated mock runtime, no-runtime negative, and canaries."""
    fields = parsed.fields
    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None

    xr_profile = manifest.xr_profile
    if xr_profile is None:
        record("xr_profile_defined", False, "manifest does not define xr_profile")
        return None, None

    xf = xr_profile.expected_guest_xr_facts
    record(
        "xr_enabled_marker",
        fields.get("FRICO_VM_XR_ENABLED") == "1",
        f"expected FRICO_VM_XR_ENABLED='1', got {fields.get('FRICO_VM_XR_ENABLED')!r}",
    )

    xr_digest_pairs = [
        ("usr/lib/libopenxr_loader.so.1.1.53", "FRICO_VM_XR_LOADER_SHA256"),
        ("usr/lib/libjsoncpp.so.26", "FRICO_VM_XR_JSONCPP_SHA256"),
        ("usr/lib/libstdc++.so.6.0.34", "FRICO_VM_XR_LIBSTDCXX_SHA256"),
        ("usr/lib/libgcc_s.so.1", "FRICO_VM_XR_LIBGCC_SHA256"),
        ("usr/lib/libm.so.6", "FRICO_VM_XR_LIBM_SHA256"),
        ("usr/lib/libdl.so.2", "FRICO_VM_XR_LIBDL_SHA256"),
    ]
    xr_mismatches: list[str] = []
    for member_path, field_name in xr_digest_pairs:
        spec = xr_profile.expected_member_digests.get(member_path)
        if spec is None:
            continue
        got_sha = fields.get(field_name, "")
        if got_sha != spec.sha256:
            xr_mismatches.append(f"{member_path}({got_sha!r}!={spec.sha256!r})")
    if expected_xr_fixture_digests:
        for guest_path, field_name in (
            ("usr/bin/frico-xr-probe", "FRICO_VM_XR_PROBE_SHA256"),
            ("usr/lib/libfrico_mock_openxr_runtime.so", "FRICO_VM_XR_MOCK_SHA256"),
        ):
            exp = expected_xr_fixture_digests.get(guest_path)
            got = fields.get(field_name, "")
            if exp and got != exp:
                xr_mismatches.append(f"{guest_path}({got!r}!={exp!r})")
    record(
        "xr_loader_digests",
        len(xr_mismatches) == 0,
        f"in-guest Holo Core OpenXR loader/dependency digest mismatch: {', '.join(xr_mismatches)}",
    )

    loader_ldd_joined = "\n".join(parsed.xr_ldd_loader_lines)
    probe_ldd_joined = "\n".join(parsed.xr_ldd_probe_lines)
    missing_xr_libs = [
        lib
        for lib in xf.get("required_loader_linked_libs", ())
        if lib not in loader_ldd_joined
    ]
    probe_ldd_ok = (
        "libc.so.6" in probe_ldd_joined and "ld-linux-aarch64.so.1" in probe_ldd_joined
    )
    record(
        "xr_loader_dynamic_linking",
        len(missing_xr_libs) == 0 and probe_ldd_ok,
        f"missing loader libs={missing_xr_libs}, probe_ldd_ok={probe_ldd_ok}",
    )

    xr_pos_report, pos_err = _try_parse_json_object(parsed.xr_pos_json_raw)
    pos_issues: list[str] = []
    if fields.get("FRICO_VM_XR_POS_RC") != "0":
        pos_issues.append(f"rc={fields.get('FRICO_VM_XR_POS_RC')!r} (expected '0')")
    if pos_err is not None or xr_pos_report is None:
        pos_issues.append(pos_err or "unparseable JSON")
    else:
        loader_obj = xr_pos_report.get("loader") if isinstance(xr_pos_report.get("loader"), dict) else {}
        rt_obj = xr_pos_report.get("runtime") if isinstance(xr_pos_report.get("runtime"), dict) else {}
        hmd_obj = xr_pos_report.get("hmd") if isinstance(xr_pos_report.get("hmd"), dict) else {}
        trk_obj = hmd_obj.get("tracking_capabilities") if isinstance(hmd_obj.get("tracking_capabilities"), dict) else {}
        stereo_obj = xr_pos_report.get("stereo_view_configuration") if isinstance(xr_pos_report.get("stereo_view_configuration"), dict) else {}
        views = stereo_obj.get("views") if isinstance(stereo_obj.get("views"), list) else []
        rr_obj = xr_pos_report.get("display_refresh_rate") if isinstance(xr_pos_report.get("display_refresh_rate"), dict) else {}
        ip_obj = xr_pos_report.get("interaction_profile_checks") if isinstance(xr_pos_report.get("interaction_profile_checks"), dict) else {}
        ip_list = ip_obj.get("profiles") if isinstance(ip_obj.get("profiles"), list) else []
        ip_map = {
            p.get("profile"): p.get("status")
            for p in ip_list
            if isinstance(p, dict) and isinstance(p.get("profile"), str)
        }
        vs_obj = xr_pos_report.get("validation_scope") if isinstance(xr_pos_report.get("validation_scope"), dict) else {}
        priv_obj = vs_obj.get("privacy_and_safety") if isinstance(vs_obj.get("privacy_and_safety"), dict) else {}

        if loader_obj.get("available") is not True:
            pos_issues.append("loader.available != true")
        if loader_obj.get("mode") not in ("dlopen", "direct"):
            pos_issues.append(f"unexpected loader.mode={loader_obj.get('mode')!r}")
        if rt_obj.get("available") is not True:
            pos_issues.append("runtime.available != true")
        if rt_obj.get("name") != xf.get("expected_runtime_name"):
            pos_issues.append(f"runtime.name={rt_obj.get('name')!r}")
        if rt_obj.get("version") != xf.get("expected_runtime_version"):
            pos_issues.append(f"runtime.version={rt_obj.get('version')!r}")
        if rt_obj.get("negotiated_api_version") != xf.get("expected_negotiated_api_version"):
            pos_issues.append(f"negotiated_api_version={rt_obj.get('negotiated_api_version')!r}")
        if hmd_obj.get("available") is not True:
            pos_issues.append("hmd.available != true")
        for flag in (
            "orientation_tracking",
            "position_tracking",
            "hand_tracking_supported",
            "eye_gaze_interaction_supported",
        ):
            if trk_obj.get(flag) is not True:
                pos_issues.append(f"tracking_capabilities.{flag} != true")
        if stereo_obj.get("available") is not True or stereo_obj.get("view_count") != xf.get("expected_view_count"):
            pos_issues.append(
                f"stereo_view_configuration available={stereo_obj.get('available')!r} view_count={stereo_obj.get('view_count')!r}"
            )
        if not views or not isinstance(views[0], dict):
            pos_issues.append("stereo_view_configuration.views missing")
        else:
            if views[0].get("recommended_image_rect_width") != xf.get("expected_recommended_width"):
                pos_issues.append(f"view0 width={views[0].get('recommended_image_rect_width')!r}")
            if views[0].get("recommended_image_rect_height") != xf.get("expected_recommended_height"):
                pos_issues.append(f"view0 height={views[0].get('recommended_image_rect_height')!r}")
        if rr_obj.get("query_status") != "enumerated_headless":
            pos_issues.append(f"display_refresh_rate.query_status={rr_obj.get('query_status')!r}")
        if rr_obj.get("supported_rates_hz") != xf.get("expected_refresh_rates_hz"):
            pos_issues.append(f"supported_rates_hz={rr_obj.get('supported_rates_hz')!r}")
        for prof in xf.get("expected_accepted_profiles", ()):
            if ip_map.get(prof) != "accepted":
                pos_issues.append(f"profile {prof} status={ip_map.get(prof)!r}")
        if priv_obj.get("read_only_no_settings_changes") is not True:
            pos_issues.append("read_only_no_settings_changes != true")

    record(
        "xr_probe_positive_json",
        len(pos_issues) == 0,
        "; ".join(pos_issues) if pos_issues else "ok",
    )

    xr_neg_report, neg_err = _try_parse_json_object(parsed.xr_neg_json_raw)
    neg_issues: list[str] = []
    expected_neg_rc = str(xf.get("expected_no_runtime_rc", 1))
    if fields.get("FRICO_VM_XR_NEG_RC") != expected_neg_rc:
        neg_issues.append(
            f"rc={fields.get('FRICO_VM_XR_NEG_RC')!r} (expected {expected_neg_rc!r})"
        )
    if neg_err is not None or xr_neg_report is None:
        neg_issues.append(neg_err or "unparseable JSON")
    else:
        n_loader = xr_neg_report.get("loader") if isinstance(xr_neg_report.get("loader"), dict) else {}
        n_rt = xr_neg_report.get("runtime") if isinstance(xr_neg_report.get("runtime"), dict) else {}
        n_hmd = xr_neg_report.get("hmd") if isinstance(xr_neg_report.get("hmd"), dict) else {}
        n_rr = xr_neg_report.get("display_refresh_rate") if isinstance(xr_neg_report.get("display_refresh_rate"), dict) else {}
        if n_loader.get("available") is not True:
            neg_issues.append("no-runtime loader.available != true")
        if n_rt.get("available") is not False:
            neg_issues.append("no-runtime runtime.available != false")
        allowed_results = tuple(xf.get("expected_no_runtime_results", ()))
        if allowed_results and n_rt.get("enumerate_extensions_result") not in allowed_results:
            neg_issues.append(
                f"unexpected enumerate_extensions_result={n_rt.get('enumerate_extensions_result')!r}"
            )
        if n_hmd.get("available") is not False:
            neg_issues.append("no-runtime hmd.available != false")
        if n_rr.get("query_status") != "skipped_no_runtime":
            neg_issues.append(f"no-runtime query_status={n_rr.get('query_status')!r}")

    record(
        "xr_probe_negative_no_runtime",
        len(neg_issues) == 0,
        "; ".join(neg_issues) if neg_issues else "ok",
    )

    combined_xr_json = ((parsed.xr_pos_json_raw or "") + "\n" + (parsed.xr_neg_json_raw or "")).lower()
    leaked_canaries = [
        tok
        for tok in xf.get("forbidden_canary_tokens", ())
        if str(tok).lower() in combined_xr_json
    ]
    record(
        "xr_probe_privacy_canaries",
        len(leaked_canaries) == 0 and bool(parsed.xr_pos_json_raw) and bool(parsed.xr_neg_json_raw),
        f"privacy canary leaked or missing XR JSON: {leaked_canaries}",
    )

    return xr_pos_report, xr_neg_report


def _evaluate_real_monado_client_abi(
    manifest: RuntimeManifest,
    parsed: ParsedConsole,
    record: Any,
    *,
    xr_diag: Any | None = None,
) -> dict[str, Any] | None:
    """Evaluate the real PICO 4 Monado OpenXR client-ABI check via xr/tools/real_monado_openxr_diag.py.

    Strictly validates client ABI only (no monado-service, no devices/GPU/firmware, independent of mock):
      - active_runtime.json symlink -> /usr/share/openxr/1/openxr_monado.json
      - pinned libvulkan.so.1.4.328 digest & libopenxr_monado.so dynamic linking
      - exact guest_contract()['expected_outcomes']['monado_active_runtime'] fields:
        46 extensions, XR_SUCCESS enumeration, XR_ERROR_RUNTIME_FAILURE instance creation,
        absent IPC stderr, runtime.available=False, hmd.available=False.
    """
    diag_mod = xr_diag if xr_diag is not None else _import_frico_xr_monado_diag()
    contract = diag_mod.guest_contract()
    expected_monado = contract["expected_outcomes"]["monado_active_runtime"]
    fields = parsed.fields

    expected_symlink = "/usr/share/openxr/1/openxr_monado.json"
    expected_vulkan_sha = ""
    for gf in contract.get("required_guest_files", ()):
        if not isinstance(gf, dict):
            continue
        if gf.get("guest_path") == "/etc/openxr/1/active_runtime.json" and isinstance(
            gf.get("expected_symlink_target"), str
        ):
            expected_symlink = gf["expected_symlink_target"]
        if gf.get("guest_path") == "/usr/lib/libvulkan.so.1.4.328" and isinstance(
            gf.get("expected_digest"), dict
        ):
            expected_vulkan_sha = str(gf["expected_digest"].get("sha256", ""))

    got_link = fields.get("FRICO_VM_XR_MONADO_ACTIVE_LINK", "")
    record(
        "xr_monado_active_symlink",
        got_link == expected_symlink,
        f"expected /etc/openxr/1/active_runtime.json -> {expected_symlink!r}, got {got_link!r}",
    )

    got_vk_sha = fields.get("FRICO_VM_XR_LIBVULKAN_SHA256", "")
    record(
        "xr_monado_libvulkan_digest",
        bool(expected_vulkan_sha) and got_vk_sha == expected_vulkan_sha,
        f"expected libvulkan.so.1 SHA-256 {expected_vulkan_sha!r}, got {got_vk_sha!r}",
    )

    monado_ldd_joined = "\n".join(parsed.xr_ldd_monado_lines)
    required_monado_libs = contract.get("required_linked_libs", {}).get("libopenxr_monado.so", ())
    missing_monado_libs = [lib for lib in required_monado_libs if lib not in monado_ldd_joined]
    has_not_found = "not found" in monado_ldd_joined.lower()
    record(
        "xr_monado_dynamic_linking",
        bool(parsed.xr_ldd_monado_lines) and len(missing_monado_libs) == 0 and not has_not_found,
        f"missing libopenxr_monado.so libs={missing_monado_libs}, has_not_found={has_not_found}",
    )

    monado_report, parse_err = _try_parse_json_object(parsed.xr_monado_json_raw)
    raw_rc = fields.get("FRICO_VM_XR_MONADO_RC", "")
    monado_rc = int(raw_rc) if raw_rc.lstrip("-").isdigit() else -1
    monado_stderr = (parsed.xr_monado_stderr_raw or "")[:MAX_MONADO_STDERR_CHARS]

    issues: list[str] = []
    if fields.get("FRICO_VM_XR_MONADO_SCOPE") != "client_abi_only_no_service_or_hardware":
        issues.append(
            f"unexpected scope label FRICO_VM_XR_MONADO_SCOPE={fields.get('FRICO_VM_XR_MONADO_SCOPE')!r}"
        )

    outcome_summary: dict[str, Any] = {}
    if parse_err is not None or monado_report is None:
        issues.append(f"real Monado JSON invalid: {parse_err or 'missing'}")
    else:
        # Delegate strict schema, contradiction, exact field, extension, and stderr checks to xr/tools/real_monado_openxr_diag.py.
        eval_ok, eval_errors, outcome_summary = diag_mod.evaluate_probe_outcome(
            "monado_active_runtime",
            monado_rc,
            monado_report,
            monado_stderr,
        )
        if not eval_ok:
            issues.extend(eval_errors)

        # VM-specific guards: independence from mock simulation & zero privacy canary leakage
        raw_lower = (parsed.xr_monado_json_raw or "").lower()
        if "frico mock" in raw_lower or "mock_openxr" in raw_lower:
            issues.append("real Monado probe unexpectedly referenced mock OpenXR runtime")
        if manifest.xr_profile is not None:
            for tok in manifest.xr_profile.expected_guest_xr_facts.get("forbidden_canary_tokens", ()):
                if str(tok).lower() in raw_lower:
                    issues.append(f"privacy canary leaked in real Monado JSON: {tok}")

    dedup_issues = list(dict.fromkeys(issues))
    record(
        "xr_monado_client_abi",
        len(dedup_issues) == 0,
        "; ".join(dedup_issues) if dedup_issues else "ok",
    )

    if monado_report is None:
        return None
    return {
        "scope": "client_abi_only_no_service_or_hardware",
        "independent_of_mock": True,
        "monado_service_started": False,
        "live_instance_created": bool(outcome_summary.get("live_instance_created", False)),
        "live_hmd_reported": bool(outcome_summary.get("live_hmd_reported", False)),
        "active_runtime_symlink": got_link,
        "classification": outcome_summary.get("classification"),
        "exit_code": monado_rc,
        "enumerate_extensions_result": outcome_summary.get("enumerate_extensions_result"),
        "extension_count": outcome_summary.get("extension_count"),
        "create_instance_result": outcome_summary.get("create_instance_result"),
        "ipc_absence_detected": bool(expected_monado.get("expected_stderr_substrings"))
        and all(
            sub in monado_stderr for sub in expected_monado.get("expected_stderr_substrings", ())
        ),
    }


def _evaluate_xr_driver_smoke(
    parsed: ParsedConsole,
    record: Any,
    *,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    expected_target_digests: dict[str, str] | None = None,
    driver_smoke_mod: Any | None = None,
) -> dict[str, Any]:
    """Evaluate opt-in OpenVR driver_monado.so ABI, Basalt VIT 2.0.1, and monado-service ld.so --list checks."""
    drv_mod = driver_smoke_mod if driver_smoke_mod is not None else _import_frico_xr_driver_smoke()
    drv_manifest = drv_mod.load_manifest()
    delta = drv_mod.load_service_basalt_delta()
    fields = parsed.fields

    record(
        "xr_driver_enabled_marker",
        fields.get("FRICO_VM_XR_DRIVER_ENABLED") == "1",
        f"expected FRICO_VM_XR_DRIVER_ENABLED='1', got {fields.get('FRICO_VM_XR_DRIVER_ENABLED')!r}",
    )

    # Verify in-guest SHA-256 for caller frico-driver-smoke, monado-service, and libbasalt.so.2.0.1
    digest_issues: list[str] = []
    exp_probe_sha = (expected_xr_fixture_digests or {}).get("usr/bin/frico-driver-smoke", "")
    got_probe_sha = fields.get("FRICO_VM_XR_DRIVER_PROBE_SHA256", "")
    if not exp_probe_sha:
        digest_issues.append("/usr/bin/frico-driver-smoke(missing host expected digest)")
    elif got_probe_sha != exp_probe_sha:
        digest_issues.append(f"/usr/bin/frico-driver-smoke({got_probe_sha!r}!={exp_probe_sha!r})")

    for rel, fld in (
        ("usr/bin/monado-service", "FRICO_VM_XR_MONADO_SERVICE_SHA256"),
        ("usr/lib/libbasalt.so.2.0.1", "FRICO_VM_XR_BASALT_SHA256"),
    ):
        delta_spec = delta.expected_member_digests.get(rel)
        exp_sha = delta_spec.sha256 if delta_spec is not None else ""
        tgt_sha = (expected_target_digests or {}).get(rel)
        got_sha = fields.get(fld, "")
        if not exp_sha:
            digest_issues.append(f"/{rel}(missing delta digest)")
        elif got_sha != exp_sha:
            digest_issues.append(f"/{rel}({got_sha!r}!={exp_sha!r})")
        if tgt_sha and got_sha != tgt_sha:
            digest_issues.append(f"/{rel}(target mismatch {got_sha!r}!={tgt_sha!r})")

    record(
        "xr_driver_binary_digests",
        len(digest_issues) == 0,
        "; ".join(digest_issues) if digest_issues else "ok",
    )

    # 1. OpenVR driver_monado.so HmdDriverFactory ABI smoke (no Init())
    driver_json, drv_err = _try_parse_json_object(parsed.xr_driver_json_raw)
    drv_issues: list[str] = []
    if fields.get("FRICO_VM_XR_DRIVER_RC") != "0":
        drv_issues.append(f"rc={fields.get('FRICO_VM_XR_DRIVER_RC')!r} (expected '0')")
    if drv_err is not None or driver_json is None:
        drv_issues.append(f"driver smoke JSON invalid: {drv_err or 'missing'}")
    else:
        drv_issues.extend(drv_mod.validate_smoke_output(drv_manifest, driver_json, allow_empty_mnt=True))
        exp_ifaces = drv_manifest.expected_smoke_facts.get("expected_interface_versions", [])
        got_ifaces = driver_json.get("reported_interface_versions")
        if not isinstance(got_ifaces, list) or len(got_ifaces) != len(exp_ifaces):
            drv_issues.append(
                f"expected exactly {len(exp_ifaces)} OpenVR interface versions, got {len(got_ifaces) if isinstance(got_ifaces, list) else got_ifaces!r}"
            )
    record(
        "xr_driver_monado_abi_smoke",
        len(drv_issues) == 0,
        "; ".join(drv_issues) if drv_issues else "ok",
    )

    # 2. Basalt --vit libbasalt.so.2.0.1 RTLD_NOW + VIT 2.0.1 & 9 exports smoke (no tracking calls)
    vit_json, vit_err = _try_parse_json_object(parsed.xr_vit_json_raw)
    vit_issues: list[str] = []
    if fields.get("FRICO_VM_XR_VIT_RC") != "0":
        vit_issues.append(f"rc={fields.get('FRICO_VM_XR_VIT_RC')!r} (expected '0')")
    if vit_err is not None or vit_json is None:
        vit_issues.append(f"Basalt VIT JSON invalid: {vit_err or 'missing'}")
    else:
        vit_issues.extend(drv_mod.validate_vit_smoke_output(delta, vit_json, allow_empty_mnt=True))
        exp_exports = delta.expected_linkage_facts.get("basalt", {}).get("required_vit_exports", [])
        got_exports = vit_json.get("found_vit_exports")
        if not isinstance(got_exports, list) or len(got_exports) != len(exp_exports):
            vit_issues.append(
                f"expected exactly {len(exp_exports)} Basalt VIT exports, got {len(got_exports) if isinstance(got_exports, list) else got_exports!r}"
            )
    record(
        "xr_basalt_vit_smoke",
        len(vit_issues) == 0,
        "; ".join(vit_issues) if vit_issues else "ok",
    )

    # 3. /usr/bin/monado-service dynamic loader --list only (LD_WARN=yes LD_BIND_NOW=yes; no daemon activation)
    ld_stdout = "\n".join(parsed.xr_ldd_monado_service_lines)
    ld_stderr = (parsed.xr_ldd_monado_service_stderr_raw or "")[:MAX_MONADO_STDERR_CHARS]
    ld_parsed = drv_mod.parse_ld_list_output(ld_stdout, ld_stderr)
    ld_issues: list[str] = []
    if fields.get("FRICO_VM_XR_LDD_MONADO_SERVICE_RC") != "0":
        ld_issues.append(f"rc={fields.get('FRICO_VM_XR_LDD_MONADO_SERVICE_RC')!r} (expected '0')")
    if ld_parsed["resolved_count"] <= 0:
        ld_issues.append("ld.so --list resolved 0 libraries for /usr/bin/monado-service")
    if ld_parsed["not_found"]:
        ld_issues.append(f"missing libraries: {ld_parsed['not_found']}")
    if ld_parsed["undefined_symbols"]:
        ld_issues.append(f"undefined symbols/errors: {ld_parsed['undefined_symbols'][:5]}")
    if ld_parsed["non_sysroot_paths"]:
        ld_issues.append(f"non-sysroot paths: {ld_parsed['non_sysroot_paths']}")
    req_sonames = delta.expected_linkage_facts.get("monado_service", {}).get(
        "required_resolved_sonames", []
    )
    missing_sonames = [so for so in req_sonames if so not in ld_parsed["resolved"]]
    if missing_sonames:
        ld_issues.append(f"required SONAMEs absent: {missing_sonames}")
    record(
        "xr_monado_service_ld_list",
        len(ld_issues) == 0,
        "; ".join(ld_issues) if ld_issues else "ok",
    )

    return {
        "scope": "abi_and_dynamic_linkage_only_no_init_tracking_or_daemon",
        "driver_monado_abi": {
            "ok": bool(driver_json.get("ok")) if isinstance(driver_json, dict) else False,
            "init_called": driver_json.get("init_called") if isinstance(driver_json, dict) else None,
            "server_interface": driver_json.get("server_interface") if isinstance(driver_json, dict) else None,
            "watchdog_interface": driver_json.get("watchdog_interface") if isinstance(driver_json, dict) else None,
            "unsupported_rc": driver_json.get("unsupported_rc") if isinstance(driver_json, dict) else None,
            "reported_interface_count": (
                len(driver_json.get("reported_interface_versions") or [])
                if isinstance(driver_json, dict)
                else 0
            ),
            "loaded_object_count": (
                len(driver_json.get("loaded_objects") or []) if isinstance(driver_json, dict) else 0
            ),
        },
        "basalt_vit": {
            "ok": bool(vit_json.get("ok")) if isinstance(vit_json, dict) else False,
            "tracking_api_called": (
                vit_json.get("tracking_api_called") if isinstance(vit_json, dict) else None
            ),
            "vit_version": vit_json.get("vit_version") if isinstance(vit_json, dict) else None,
            "found_vit_export_count": (
                len(vit_json.get("found_vit_exports") or []) if isinstance(vit_json, dict) else 0
            ),
            "loaded_object_count": (
                len(vit_json.get("loaded_objects") or []) if isinstance(vit_json, dict) else 0
            ),
        },
        "monado_service_ld_list": {
            "service_launched": False,
            "returncode": fields.get("FRICO_VM_XR_LDD_MONADO_SERVICE_RC"),
            "resolved_count": ld_parsed["resolved_count"],
            "not_found_count": len(ld_parsed["not_found"]),
            "undefined_symbol_count": len(ld_parsed["undefined_symbols"]),
        },
    }


def evaluate_steamframe_joint_console(
    manifest: RuntimeManifest,
    console_text: str,
    *,
    truncated: bool = False,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    kernel_profile: str | None = None,
    kernel_pinned: bool = True,
    expect_xr: bool = False,
    expect_driver_smoke: bool = False,
    ext4_sha256_before: str | None = None,
    ext4_sha256_after: str | None = None,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    expected_target_digests: dict[str, str] | None = None,
    systemd_vm_mod: Any | None = None,
    xr_diag_mod: Any | None = None,
    driver_smoke_mod: Any | None = None,
) -> tuple[
    ParsedConsole,
    dict[str, str],
    dict[str, bool],
    tuple[str, ...],
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
]:
    """Evaluate joint Steam Frame systemd PID 1 + pinned PICO 4 kernel + RO ext4 + curated target + XR console."""
    sf_mod = systemd_vm_mod if systemd_vm_mod is not None else _import_frico_steamframe()
    sf_manifest = sf_mod.load_systemd_manifest()
    banner_sub = str(
        sf_manifest.expected_guest_facts.get(
            "systemd_banner_substring", "systemd 257.7-2.2-arch running in system mode"
        )
    )
    parsed_sf = sf_mod.parse_systemd_console(
        console_text,
        systemd_banner_substring=banner_sub,
        truncated=truncated,
    )
    sf_checks, sf_failures = sf_mod.evaluate_systemd_console(
        sf_manifest,
        parsed_sf,
        qemu_exit_code=qemu_exit_code,
        timed_out=timed_out,
        check_kernel_prefix=False,
    )

    parsed = parse_guest_console(console_text, truncated=truncated)
    fields = parsed.fields
    kernel_spec = manifest.select_kernel(kernel_profile)

    checks: dict[str, bool] = {}
    failures: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    for k, v in sf_checks.items():
        checks[f"systemd_{k}"] = v
    for fail in sf_failures:
        failures.append(f"systemd_{fail}")

    record(
        "console_not_truncated",
        not parsed.truncated,
        f"guest serial output exceeded {MAX_CONSOLE_BYTES} byte cap",
    )

    # Independently verify pinned PICO 4 community kernel release (7.2.0-pico4), NOT generic Debian 6.12.
    expected_prefix = kernel_spec.expected_uname_r_prefix
    sf_uname_r = parsed_sf.fields.get("FRICO_SF_UNAME_R", "")
    proc_version = fields.get("FRICO_VM_PROC_VERSION", "")
    pinned_pico4_ok = (
        kernel_pinned
        and bool(expected_prefix)
        and expected_prefix != manifest.kernel.expected_uname_r_prefix
        and sf_uname_r.startswith(expected_prefix)
        and f"Linux version {expected_prefix}" in proc_version
    )
    record(
        "pinned_pico4_kernel_release",
        pinned_pico4_ok,
        f"expected pinned kernel prefix {expected_prefix!r} (non-generic), "
        f"got pinned={kernel_pinned}, uname_r={sf_uname_r!r}, proc_version={proc_version!r}",
    )

    record(
        "aarch64_cpu_arch",
        fields.get("FRICO_VM_CPU_ARCH") == "8",
        f"expected /proc/cpuinfo CPU architecture '8', got {fields.get('FRICO_VM_CPU_ARCH')!r}",
    )

    inv_id = fields.get("FRICO_VM_SYSTEMD_INVOCATION_ID", "")
    record(
        "joint_service_ran_under_systemd",
        fields.get("FRICO_VM_JOINT_SERVICE_START") == "1"
        and fields.get("FRICO_VM_JOINT_SERVICE_RAN") == "1"
        and bool(HEX32_RE.match(inv_id)),
        f"expected joint service markers + 32-hex systemd INVOCATION_ID, got "
        f"start={fields.get('FRICO_VM_JOINT_SERVICE_START')!r} "
        f"ran={fields.get('FRICO_VM_JOINT_SERVICE_RAN')!r} inv_id={inv_id!r}",
    )

    record(
        "serial_handshake",
        parsed.handshake_ready_seen
        and handshake_sent
        and fields.get("FRICO_VM_HANDSHAKE_PONG") == nonce,
        f"expected handshake pong {nonce!r}, got {fields.get('FRICO_VM_HANDSHAKE_PONG')!r}",
    )

    # Read-only NVMe ext4 rootfs + systemd /run tmpfs + host before/after disk hash equality
    expected_dev = (
        manifest.ext4_profile.block_device if manifest.ext4_profile is not None else "/dev/nvme0n1"
    )
    expected_blk_name = Path(expected_dev).name
    root_fstype = fields.get("FRICO_VM_ROOT_FSTYPE", "")
    root_source = fields.get("FRICO_VM_ROOT_SOURCE", "")
    root_blk = fields.get("FRICO_VM_ROOT_BLOCK_DEV", "")
    root_opts_tokens = [
        tok.strip() for tok in fields.get("FRICO_VM_ROOT_OPTS", "").split(",") if tok.strip()
    ]
    write_rc = fields.get("FRICO_VM_ROOT_WRITE_RC", "")
    write_rejected = write_rc.isdigit() and int(write_rc) != 0

    record(
        "ext4_root_mounted",
        fields.get("FRICO_VM_EXT4_ROOT_MODE") == "1"
        and root_fstype == "ext4"
        and (root_blk == expected_blk_name or root_source == expected_dev),
        f"expected ext4 root on {expected_dev}, got fstype={root_fstype!r} source={root_source!r} blk={root_blk!r}",
    )
    record(
        "ext4_root_readonly",
        ("ro" in root_opts_tokens)
        and ("rw" not in root_opts_tokens)
        and ("norecovery" in root_opts_tokens or "noload" in root_opts_tokens)
        and write_rejected,
        f"expected ro+norecovery/noload + non-zero write RC, got opts={fields.get('FRICO_VM_ROOT_OPTS')!r} write_rc={write_rc!r}",
    )
    record(
        "systemd_run_tmpfs",
        fields.get("FRICO_VM_RUN_FSTYPE") == "tmpfs",
        f"expected systemd-managed /run tmpfs, got {fields.get('FRICO_VM_RUN_FSTYPE')!r}",
    )
    record(
        "ext4_image_unchanged",
        bool(ext4_sha256_before)
        and bool(ext4_sha256_after)
        and ext4_sha256_before == ext4_sha256_after,
        f"ext4 image hash changed or missing: before={ext4_sha256_before!r} after={ext4_sha256_after!r}",
    )

    # Supplemental vm/ Holo Core binary + libm/libdl digests & BusyBox output
    bb_banner = fields.get("FRICO_VM_BUSYBOX_BANNER", "")
    bb_banner_ok = all(
        sub in bb_banner for sub in manifest.expected_guest_facts.get("busybox_banner_substrings", ())
    )
    supp_mismatches: list[str] = []
    bb_spec = manifest.expected_member_digests.get("usr/bin/busybox")
    if bb_spec is None or fields.get("FRICO_VM_BUSYBOX_SHA256", "") != bb_spec.sha256:
        supp_mismatches.append(
            f"usr/bin/busybox({fields.get('FRICO_VM_BUSYBOX_SHA256', '')!r}!={bb_spec.sha256 if bb_spec else None!r})"
        )
    if manifest.xr_profile is None:
        supp_mismatches.append("manifest missing xr_profile for libm/libdl pins")
    else:
        for rel, fld in (
            ("usr/lib/libm.so.6", "FRICO_VM_LIBM_SHA256"),
            ("usr/lib/libdl.so.2", "FRICO_VM_LIBDL_SHA256"),
        ):
            spec = manifest.xr_profile.expected_member_digests.get(rel)
            if spec is None or fields.get(fld, "") != spec.sha256:
                supp_mismatches.append(
                    f"{rel}({fields.get(fld, '')!r}!={spec.sha256 if spec else None!r})"
                )
    record(
        "vm_supplemental_digests",
        bb_banner_ok and len(supp_mismatches) == 0,
        f"busybox_banner_ok={bb_banner_ok}, mismatches={', '.join(supp_mismatches)}",
    )

    # Curated PICO 4 target/ key hashes + embedded provenance vs host stage_dir/manifest.json & sys_manifest
    target_mismatches: list[str] = []
    if not expected_target_digests:
        target_mismatches.append("missing host expected_target_digests (refusing unverified target check)")
    else:
        for rel_path, field_name, _ in JOINT_TARGET_KEY_CHECKS:
            exp_sha = expected_target_digests.get(rel_path)
            got_sha = fields.get(field_name, "")
            if not exp_sha:
                target_mismatches.append(f"/{rel_path}(missing host pin)")
            elif got_sha != exp_sha:
                target_mismatches.append(f"/{rel_path}({got_sha!r}!={exp_sha!r})")
        exp_asm_sha = expected_target_digests.get("usr/share/frico/assembly-info.json")
        got_asm_sha = fields.get("FRICO_VM_ASSEMBLY_INFO_SHA256", "")
        if fields.get("FRICO_VM_ASSEMBLY_INFO_PRESENT") != "1":
            target_mismatches.append("/usr/share/frico/assembly-info.json(absent)")
        elif not exp_asm_sha or got_asm_sha != exp_asm_sha:
            target_mismatches.append(
                f"/usr/share/frico/assembly-info.json({got_asm_sha!r}!={exp_asm_sha!r})"
            )
    record(
        "target_curated_digests",
        len(target_mismatches) == 0,
        "; ".join(target_mismatches) if target_mismatches else "ok",
    )
    record(
        "target_uncropped_omitted",
        fields.get("FRICO_VM_TARGET_OMITTED_ABSENT") == "1",
        f"expected FRICO_VM_TARGET_OMITTED_ABSENT='1', got {fields.get('FRICO_VM_TARGET_OMITTED_ABSENT')!r}",
    )

    xr_pos_report: dict[str, Any] | None = None
    xr_neg_report: dict[str, Any] | None = None
    xr_monado_client_abi: dict[str, Any] | None = None
    xr_driver_smoke_report: dict[str, Any] | None = None

    if expect_xr:
        xr_pos_report, xr_neg_report = _evaluate_xr_console(
            manifest,
            parsed,
            record,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )
        record(
            "xr_simulation_labelled",
            fields.get("FRICO_VM_XR_SIMULATION_MODE") == "mock_openxr_runtime",
            f"expected FRICO_VM_XR_SIMULATION_MODE='mock_openxr_runtime', got {fields.get('FRICO_VM_XR_SIMULATION_MODE')!r}",
        )
        exp_active_sha = (expected_target_digests or {}).get("etc/openxr/1/active_runtime.json", "")
        post_active_sha = fields.get("FRICO_VM_TARGET_ACTIVE_RUNTIME_POST_SHA256", "")
        record(
            "target_monado_active_runtime_preserved",
            bool(exp_active_sha) and post_active_sha == exp_active_sha,
            f"expected post-probe /etc/openxr/1/active_runtime.json SHA-256 {exp_active_sha!r}, got {post_active_sha!r}",
        )
        xr_monado_client_abi = _evaluate_real_monado_client_abi(
            manifest,
            parsed,
            record,
            xr_diag=xr_diag_mod,
        )
        if expect_driver_smoke:
            xr_driver_smoke_report = _evaluate_xr_driver_smoke(
                parsed,
                record,
                expected_xr_fixture_digests=expected_xr_fixture_digests,
                expected_target_digests=expected_target_digests,
                driver_smoke_mod=driver_smoke_mod,
            )

    record(
        "guest_probe_result_pass",
        fields.get("FRICO_VM_RESULT") == "PASS" and fields.get("FRICO_VM_FORCED_FAILURE") != "1",
        f"guest reported FRICO_VM_RESULT={fields.get('FRICO_VM_RESULT')!r} "
        f"FRICO_VM_FORCED_FAILURE={fields.get('FRICO_VM_FORCED_FAILURE')!r}",
    )

    return (
        parsed,
        parsed_sf.fields,
        checks,
        tuple(failures),
        xr_pos_report,
        xr_neg_report,
        xr_monado_client_abi,
        xr_driver_smoke_report,
    )


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _decompress_gzip_kernel(src_gz: Path, dst_image: Path) -> None:
    total = 0
    try:
        with gzip.open(src_gz, "rb") as gz, dst_image.open("wb") as out:
            while True:
                chunk = gz.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DECOMPRESSED_KERNEL_BYTES:
                    raise RunnerError(
                        f"Decompressed kernel exceeds {MAX_DECOMPRESSED_KERNEL_BYTES} byte cap"
                    )
                out.write(chunk)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise RunnerError(f"Failed decompressing kernel {src_gz}: {exc}") from exc


def run_qemu_boot_probe(
    manifest: RuntimeManifest,
    *,
    kernel_path: Path,
    initramfs_path: Path | None = None,
    ext4_root_path: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str = "cortex-a76",
    memory_mb: int | None = None,
    smp: int = 2,
    timeout_sec: float = 30.0,
    probe_mode: str = "normal",
    nonce: str | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    initramfs_provenance: str = "caller_provided",
    expect_xr: bool = False,
    expected_xr_fixture_digests: dict[str, str] | None = None,
    init_path: str = "/init",
    systemd_unit: str | None = None,
    workdir: Path | None = None,
    steamframe: bool = False,
    expected_target_digests: dict[str, str] | None = None,
    expect_driver_smoke: bool = False,
) -> BootProbeReport:
    """Verify kernel & root media, boot isolated QEMU ARM64 guest, run handshake, and verify console."""
    if not (1.0 <= timeout_sec <= 120.0):
        raise RunnerError(f"timeout_sec must be between 1 and 120, got {timeout_sec}")
    if initramfs_provenance not in ALLOWED_INITRAMFS_PROVENANCES:
        raise RunnerError(f"Invalid initramfs_provenance {initramfs_provenance!r}")
    if (initramfs_path is None) == (ext4_root_path is None):
        raise RunnerError("Specify exactly one of initramfs_path or ext4_root_path")
    if expect_driver_smoke and not (steamframe and expect_xr):
        raise RunnerError("expect_driver_smoke requires steamframe=True and expect_xr=True")

    expect_ext4 = ext4_root_path is not None
    root_mode = "ext4" if expect_ext4 else "initramfs"
    if steamframe:
        if not expect_ext4:
            raise RunnerError("Verified --steamframe mode requires direct read-only ext4 root mode")
        if allow_unpinned_kernel:
            raise RunnerError("Verified --steamframe mode does not allow --allow-unpinned-kernel")
        if init_path != STEAMFRAME_INIT_PATH:
            raise RunnerError(
                f"Verified --steamframe mode requires init_path={STEAMFRAME_INIT_PATH!r}, got {init_path!r}"
            )
        if systemd_unit != STEAMFRAME_SMOKE_TARGET:
            raise RunnerError(
                f"Verified --steamframe mode requires systemd_unit={STEAMFRAME_SMOKE_TARGET!r}, got {systemd_unit!r}"
            )
        if not expected_target_digests:
            raise RunnerError("Verified --steamframe mode requires host-verified expected_target_digests")

    kernel_spec = manifest.select_kernel(kernel_profile)
    if steamframe and (
        manifest.ext4_profile is None or kernel_spec.id != manifest.ext4_profile.default_kernel_profile
    ):
        raise RunnerError(
            f"Verified --steamframe mode requires pinned PICO 4 kernel profile, got {kernel_spec.id!r}"
        )
    effective_memory_mb = memory_mb if memory_mb is not None else kernel_spec.recommended_memory_mb

    try:
        kernel_header, kernel_pinned, kernel_errors = verify_kernel_file(
            kernel_spec,
            kernel_path,
            allow_unpinned_kernel=allow_unpinned_kernel,
        )
    except ManifestError as exc:
        raise RunnerError(f"Kernel validation failed: {exc}") from exc
    if kernel_errors:
        raise RunnerError("Kernel integrity check failed: " + "; ".join(kernel_errors))

    initramfs_sha256: str | None = None
    ext4_sha256_before: str | None = None
    ext4_sha256_after: str | None = None

    if initramfs_path is not None:
        if not initramfs_path.is_file():
            raise RunnerError(f"Initramfs file not found: {initramfs_path}")
        try:
            _, initramfs_sha256 = sha256_file(initramfs_path)
        except ManifestError as exc:
            raise RunnerError(f"Failed reading initramfs {initramfs_path}: {exc}") from exc
    else:
        assert ext4_root_path is not None
        _, ext4_sha256_before = validate_ext4_image_file(ext4_root_path)

    resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
    if not resolved_qemu:
        raise RunnerError("qemu-system-aarch64 not found in PATH")

    run_nonce = nonce if nonce is not None else f"frico-{secrets.token_hex(8)}"
    if not NONCE_PATTERN.match(run_nonce):
        raise RunnerError(f"Invalid handshake nonce {run_nonce!r}")

    temp_kernel_ctx: tempfile.TemporaryDirectory[str] | None = None
    boot_kernel_path = kernel_path
    if kernel_header.compressed == "gzip":
        if workdir is not None:
            workdir.mkdir(parents=True, exist_ok=True)
        temp_kernel_ctx = tempfile.TemporaryDirectory(prefix="frico-vm-kern-", dir=workdir)
        boot_kernel_path = Path(temp_kernel_ctx.name) / "Image"
        _decompress_gzip_kernel(kernel_path, boot_kernel_path)

    try:
        cmd = build_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=boot_kernel_path,
            initramfs_path=initramfs_path,
            ext4_root_path=ext4_root_path,
            cpu=cpu,
            memory_mb=effective_memory_mb,
            smp=smp,
            probe_mode=probe_mode,
            init_path=init_path,
            systemd_unit=systemd_unit,
            steamframe_systemd=steamframe,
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
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.stdout.close()
            except OSError:
                pass
            _terminate_process_group(proc)
    finally:
        if temp_kernel_ctx is not None:
            temp_kernel_ctx.cleanup()

    elapsed = time.monotonic() - t0
    if ext4_root_path is not None:
        _, ext4_sha256_after = validate_ext4_image_file(ext4_root_path)

    console_text = output.decode("utf-8", errors="replace")
    steamframe_fields: dict[str, str] = {}
    xr_monado_client_abi: dict[str, Any] | None = None
    xr_driver_smoke_report: dict[str, Any] | None = None
    if steamframe:
        (
            parsed,
            steamframe_fields,
            checks,
            failures,
            xr_pos_report,
            xr_neg_report,
            xr_monado_client_abi,
            xr_driver_smoke_report,
        ) = evaluate_steamframe_joint_console(
            manifest,
            console_text,
            truncated=truncated,
            nonce=run_nonce,
            handshake_sent=handshake_sent,
            qemu_exit_code=exit_code,
            timed_out=timed_out,
            kernel_profile=kernel_spec.id,
            kernel_pinned=kernel_pinned,
            expect_xr=expect_xr,
            expect_driver_smoke=expect_driver_smoke,
            ext4_sha256_before=ext4_sha256_before,
            ext4_sha256_after=ext4_sha256_after,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
            expected_target_digests=expected_target_digests,
        )
    else:
        parsed = parse_guest_console(console_text, truncated=truncated)
        checks, failures, xr_pos_report, xr_neg_report = evaluate_guest_console(
            manifest,
            parsed,
            nonce=run_nonce,
            handshake_sent=handshake_sent,
            qemu_exit_code=exit_code,
            timed_out=timed_out,
            kernel_profile=kernel_spec.id,
            check_kernel_prefix=kernel_pinned,
            expect_xr=expect_xr,
            expect_ext4_root=expect_ext4,
            ext4_sha256_before=ext4_sha256_before,
            ext4_sha256_after=ext4_sha256_after,
            expected_xr_fixture_digests=expected_xr_fixture_digests,
        )

    exec_mode = (
        "qemu_system_aarch64_virt_ext4_nvme_ro_steamframe_systemd"
        if steamframe
        else (
            "qemu_system_aarch64_virt_ext4_nvme_ro"
            if expect_ext4
            else "qemu_system_aarch64_virt"
        )
    )
    boundaries: dict[str, Any] = {
        "execution_target": (
            "host_qemu_system_aarch64_virt_ext4_nvme_ro_steamframe"
            if steamframe
            else (
                "host_qemu_system_aarch64_virt_ext4_nvme_ro"
                if expect_ext4
                else "host_qemu_system_aarch64_virt"
            )
        ),
        "network_isolated": True,
        "host_folder_shares": False,
        "physical_devices": False,
        "disk_read_only": expect_ext4,
        "boot_ready": False,
        "suitable_for_device_deployment": False,
        "pico4_hardware_booted": False,
        "steamvr_executed": False,
        "proprietary_or_eula_artifacts": False,
    }
    if steamframe:
        boundaries.update(
            {
                "steamframe_systemd_pid1": True,
                "target_hardware_services_enabled": False,
                "test_smoke_units_non_deployment": True,
                "test_machine_id_non_deployment": True,
                "xr_mock_simulation_executed": expect_xr,
                "xr_monado_client_abi_checked": expect_xr,
                "xr_monado_client_abi_only": expect_xr,
                "monado_service_started": False,
                "live_openxr_instance_created": False,
                "live_hmd_reported": False,
            }
        )
        if expect_driver_smoke:
            boundaries.update(
                {
                    "xr_driver_abi_smoke_checked": True,
                    "xr_driver_init_called": False,
                    "xr_basalt_vit_checked": True,
                    "xr_basalt_tracking_api_called": False,
                    "xr_monado_service_ld_list_only": True,
                }
            )

    return BootProbeReport(
        manifest_name=manifest.name,
        kernel_profile=kernel_spec.id,
        kernel_sha256=kernel_header.sha256,
        kernel_pinned=kernel_pinned,
        root_mode=root_mode,
        initramfs_provenance=initramfs_provenance,
        initramfs_sha256=initramfs_sha256,
        ext4_sha256_before=ext4_sha256_before,
        ext4_sha256_after=ext4_sha256_after,
        init_path=init_path,
        systemd_unit=systemd_unit,
        expect_xr=expect_xr,
        execution_mode=exec_mode,
        qemu_binary=resolved_qemu,
        qemu_command=tuple(cmd),
        cpu_model=cpu,
        memory_mb=effective_memory_mb,
        smp=smp,
        probe_mode=probe_mode,
        nonce=run_nonce,
        handshake_sent=handshake_sent,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        elapsed_seconds=elapsed,
        checks=checks,
        failures=failures,
        overall_passed=len(failures) == 0,
        guest_fields=parsed.fields,
        ldd_bash_lines=parsed.ldd_bash_lines,
        xr_ldd_loader_lines=parsed.xr_ldd_loader_lines,
        xr_ldd_probe_lines=parsed.xr_ldd_probe_lines,
        xr_positive_report=xr_pos_report,
        xr_negative_report=xr_neg_report,
        console_output=console_text,
        console_truncated=truncated,
        scope_boundaries=boundaries,
        steamframe=steamframe,
        steamframe_fields=steamframe_fields,
        xr_ldd_monado_lines=parsed.xr_ldd_monado_lines,
        xr_monado_client_abi_report=xr_monado_client_abi,
        expect_driver_smoke=expect_driver_smoke,
        xr_driver_smoke_report=xr_driver_smoke_report,
    )
