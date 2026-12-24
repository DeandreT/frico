# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build the external native boot initramfs and its isolated QEMU command."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
from typing import Any

from ._native_boot_contract import NATIVE_BOOT_TARGET, NativeBootError
from ._native_boot_init import _build_native_guest_init
from ._native_boot_inputs import _verify_file_digest
from ._native_boot_scripts import (
    _render_ephemeral_systemd_units,
    render_native_guest_probe_script,
    render_native_guest_report_script,
    render_native_standalone_unpriv_script,
)
from .initramfs import (
    MAX_EXTRACTED_FILE_BYTES,
    CpioEntry,
    InitramfsError,
    encode_cpio_newc,
    extract_allowlisted_entries,
)
from .manifest import RuntimeManifest, resolve_input_file
from .runner import ALLOWED_CPUS, ALLOWED_PROBE_MODES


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
    if ephemeral_overlay:
        entries.append(CpioEntry(path="ephemeral-state", mode=stat.S_IFDIR | 0o755))
    entries.extend(
        [
            CpioEntry(
                path="dev/console",
                mode=stat.S_IFCHR | 0o600,
                rdev_major=5,
                rdev_minor=1,
            ),
            CpioEntry(path="bin", mode=stat.S_IFLNK | 0o777, data=b"usr/bin"),
            CpioEntry(path="lib", mode=stat.S_IFLNK | 0o777, data=b"usr/lib"),
        ]
    )

    initramfs_sources: list[str] = []
    for pkg in manifest.packages:
        if pkg.name == "glibc":
            pkg_path = resolve_input_file(
                inputs_dir, pkg.filename, ("holo", "packages", pkg.repo)
            )
            if pkg_path is None:
                raise NativeBootError(
                    f"Missing verified bootstrap package {pkg.filename!r}"
                )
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
            initramfs_sources.append(
                f"usr/lib/ld-linux-aarch64.so.1 ({pkg.name}-{pkg.version}, initrd-only)"
            )
            initramfs_sources.append(
                f"usr/lib/libc.so.6 ({pkg.name}-{pkg.version}, initrd-only)"
            )
        elif pkg.name == "busybox":
            pkg_path = resolve_input_file(
                inputs_dir, pkg.filename, ("holo", "packages", pkg.repo)
            )
            if pkg_path is None:
                raise NativeBootError(
                    f"Missing verified bootstrap package {pkg.filename!r}"
                )
            ok, msg, _, _ = _verify_file_digest(pkg_path, pkg.size, pkg.sha256)
            if not ok:
                raise NativeBootError(f"Bootstrap busybox verification failed: {msg}")
            try:
                entries.extend(
                    extract_allowlisted_entries(pkg_path, ("usr/bin/busybox",))
                )
            except InitramfsError as exc:
                raise NativeBootError(str(exc)) from exc
            initramfs_sources.append(
                f"usr/bin/busybox ({pkg.name}-{pkg.version}, initrd-only)"
            )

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
            CpioEntry(
                path="ephemeral-run/frico-native-check/bin", mode=stat.S_IFDIR | 0o755
            )
        )
    for probe, name in (
        (xr_probe_bin, "frico-xr-probe"),
        (xr_driver_probe_bin, "frico-driver-smoke"),
    ):
        if probe is None:
            continue
        fd = os.open(probe, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise NativeBootError(f"Bootstrap probe {name} must be a regular file")
            data = stream.read(MAX_EXTRACTED_FILE_BYTES + 1)
        if not 0 < len(data) <= MAX_EXTRACTED_FILE_BYTES:
            raise NativeBootError(f"Bootstrap probe {name} exceeds its file bounds")
        path = f"frico-native-check/bin/{name}"
        entries.append(
            CpioEntry(
                path=f"ephemeral-run/{path}",
                mode=stat.S_IFREG | 0o755,
                data=data,
            )
        )
        run_artifacts.append(f"/run/{path}")

    # One byte; bits and fixed artifact names are interpreted by native-boot-init.
    flags = (
        int(ephemeral_overlay)
        | (int(xr_probe_bin is not None) << 1)
        | (int(xr_driver_probe_bin is not None) << 2)
        | (int(ephemeral_overlay and has_standalone_session) << 3)
    )
    entries.extend(
        (
            CpioEntry(
                path="native-boot-options-v1",
                mode=stat.S_IFREG | 0o400,
                data=bytes([flags]),
            ),
            CpioEntry(
                path="init",
                mode=stat.S_IFREG | 0o755,
                data=_build_native_guest_init(output_path.parent),
            ),
        )
    )
    initramfs_sources.extend(
        (
            "native-boot-options-v1 (bounded initrd-only staging options)",
            "init (static ARM64 switch_root bootstrap, discarded on switch_root)",
        )
    )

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
        raise NativeBootError(
            f"Failed creating fresh bootstrap initramfs {output_path}: {exc}"
        ) from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(gz_bytes)
    except OSError as exc:
        raise NativeBootError(
            f"Failed writing bootstrap initramfs {output_path}: {exc}"
        ) from exc

    initramfs_sha = hashlib.sha256(gz_bytes).hexdigest()
    disclosure = {
        "mechanism": (
            "external_ephemeral_initramfs_plus_empty_ram_overlay_and_run_tmpfs"
            if ephemeral_overlay
            else "external_ephemeral_initramfs_plus_run_tmpfs"
        ),
        "ephemeral_overlay": ephemeral_overlay,
        "lower_disk_mount": "/run/frico-native-lower (ext4 ro,noload)"
        if ephemeral_overlay
        else "/ (ext4 ro,noload)",
        "upper_storage": "empty_ram_tmpfs_128m_discarded_on_poweroff"
        if ephemeral_overlay
        else "none_strict_read_only",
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
        raise NativeBootError(
            f"Unsupported CPU model {cpu!r}; allowed: {', '.join(ALLOWED_CPUS)}"
        )
    if not (128 <= memory_mb <= 1024):
        raise NativeBootError(
            f"memory_mb must be between 128 and 1024, got {memory_mb}"
        )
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
