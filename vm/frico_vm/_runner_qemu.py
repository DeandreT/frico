# SPDX-License-Identifier: MIT
"""Validate file-backed ext4 media and build isolated QEMU command lines."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
import sys
from types import ModuleType

ALLOWED_CPUS = ("cortex-a76", "cortex-a72", "cortex-a57", "neoverse-n1", "max")


ALLOWED_PROBE_MODES = ("normal", "force-fail")


MAX_EXT4_IMAGE_BYTES = 512 * 1024 * 1024


EXT4_SUPERBLOCK_MAGIC_OFFSET = 1024 + 56


EXT4_SUPERBLOCK_MAGIC = b"\x53\xef"


INIT_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._/-]{1,128}$")


SYSTEMD_UNIT_PATTERN = re.compile(r"^[A-Za-z0-9@._-]{1,128}$")


class RunnerError(RuntimeError):
    """Raised on invalid runner parameters, unverified kernel/disk inputs, or missing emulator."""


def _import_frico_system_ext4() -> ModuleType:
    sys_src = Path(__file__).resolve().parents[2] / "system" / "src"
    if not (sys_src / "frico_system" / "ext4.py").is_file():
        raise RunnerError(f"Sibling system/ module not found at {sys_src}")
    src_str = str(sys_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_system.ext4")
    except Exception as exc:
        raise RunnerError(f"Failed importing frico_system.ext4: {exc}") from exc


def validate_ext4_image_file(ext4_path: Path) -> tuple[int, str]:
    """Validate that ext4_path is a private regular ext4 image (no symlinks, /dev, or arbitrary media)."""
    raw_str = str(ext4_path)
    if any(ch in raw_str for ch in ("\x00", "\n", "\r")):
        raise RunnerError(f"Unsafe characters in ext4 image path: {raw_str!r}")
    if raw_str.startswith("/dev/"):
        raise RunnerError(f"Refusing device path as ext4 image: {ext4_path}")
    if ext4_path.is_symlink():
        raise RunnerError(f"Refusing symlink ext4 image path: {ext4_path}")
    sys_ext4 = _import_frico_system_ext4()
    try:
        digest, size = sys_ext4.measure_native_ext4_image(
            ext4_path, max_image_bytes=MAX_EXT4_IMAGE_BYTES
        )
    except sys_ext4.Ext4Error as exc:
        raise RunnerError(str(exc)) from exc
    if type(size) is not int or not isinstance(digest, str):
        raise RunnerError("Malformed frico_system ext4 measurement evidence")
    return size, digest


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
        raise RunnerError(
            f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}"
        )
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
