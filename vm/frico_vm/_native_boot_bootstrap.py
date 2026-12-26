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
from ._native_boot_scripts import (
    NATIVE_GUEST_PROBE_PATH,
    NATIVE_GUEST_REPORT_PATH,
    NATIVE_GUEST_STANDALONE_CHECK_PATH,
    _render_ephemeral_systemd_units,
)
from ._package_snapshot import PackageSnapshotError, verified_package_path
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
    vendor_default: bool = False,
    gpt_root: bool = False,
    pico_lifecycle_header: Path | None = None,
    stock_user: bool = False,
    stock_wifi: bool = False,
    wifi_authorization: bool = False,
    android_user: bool = False,
    usb_root: bool = False,
) -> tuple[Path, str, int, dict[str, Any]]:
    """Build a fresh private (0600) ephemeral bootstrap initramfs strictly external to the native ext4."""
    if type(usb_root) is not bool or (usb_root and not android_user):
        raise NativeBootError("USB root requires Android")
    if type(android_user) is not bool or (
        android_user and (not stock_user or stock_wifi or gpt_root)
    ):
        raise NativeBootError("Android requires the whole-disk stock user profile")
    if type(wifi_authorization) is not bool or (wifi_authorization and not stock_wifi):
        raise NativeBootError("Wi-Fi authorization requires stock Wi-Fi")
    if type(stock_wifi) is not bool or (stock_wifi and (not stock_user or gpt_root)):
        raise NativeBootError("Stock Wi-Fi requires the whole-disk user proof")
    if type(stock_user) is not bool or (
        stock_user and (not vendor_default or pico_lifecycle_header is not None)
    ):
        raise NativeBootError("Stock user requires a separate vendor-default boot")
    if pico_lifecycle_header is not None and not vendor_default:
        raise NativeBootError("PICO lifecycle requires vendor default")
    if vendor_default and (
        not ephemeral_overlay
        or not request_logind
        or has_standalone_session
        or xr_probe_bin is not None
        or xr_driver_probe_bin is not None
    ):
        raise NativeBootError(
            "Vendor default requires the plain RAM overlay with logind"
        )
    if type(gpt_root) is not bool:
        raise NativeBootError("GPT root selection must be a bool")
    if gpt_root and (
        ephemeral_overlay
        or xr_probe_bin is not None
        or xr_driver_probe_bin is not None
        or has_standalone_session
    ):
        raise NativeBootError("GPT root requires the strict native boot profile")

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
    if usb_root:
        entries.append(
            CpioEntry(
                path="native-boot-usb-root-v1", mode=stat.S_IFREG | 0o400, data=b"1\n"
            )
        )
        initramfs_sources.append("native-boot-usb-root-v1 (fixed removable BOT disk)")
    if gpt_root:
        entries.append(
            CpioEntry(
                path="native-boot-gpt-root-v1", mode=stat.S_IFREG | 0o400, data=b"1\n"
            )
        )
        initramfs_sources.append(
            "native-boot-gpt-root-v1 (selects /dev/nvme0n1p2 in the initrd)"
        )
    bootstrap_members = {
        "glibc": ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/libc.so.6"),
        "busybox": ("usr/bin/busybox",),
    }
    for pkg in manifest.packages:
        members = bootstrap_members.get(pkg.name)
        if members is None:
            continue
        pkg_path = resolve_input_file(
            inputs_dir, pkg.filename, ("holo", "packages", pkg.repo)
        )
        if pkg_path is None:
            raise NativeBootError(
                f"Missing verified bootstrap package {pkg.filename!r}"
            )
        failure = f"Bootstrap {pkg.name} verification failed"
        try:
            size = pkg_path.stat().st_size
        except OSError as exc:
            raise NativeBootError(
                f"{failure}: Failed to read {pkg_path}: {exc}"
            ) from exc
        # Report a size mismatch before checking the digest. This metadata check
        # does not admit the archive: the snapshot must verify the exact bytes.
        if size != pkg.size:
            raise NativeBootError(
                f"{failure}: size mismatch: got {size}, expected {pkg.size}"
            )
        try:
            with verified_package_path(
                pkg_path,
                pkg.size,
                pkg.sha256,
                follow_symlinks=True,
                directory=output_path.parent,
            ) as archive:
                entries.extend(extract_allowlisted_entries(archive, members))
        except PackageSnapshotError as exc:
            raise NativeBootError(f"{failure}: {exc}") from exc
        except InitramfsError as exc:
            raise NativeBootError(str(exc)) from exc
        initramfs_sources.extend(
            f"{member} ({pkg.name}-{pkg.version}, initrd-only)" for member in members
        )

    run_artifacts: list[str] = []
    if wifi_authorization:
        from ._native_boot_init import build_authorization_caller

        entries.append(
            CpioEntry(
                path="wifi-authorization",
                mode=stat.S_IFREG | 0o755,
                data=build_authorization_caller(output_path.parent),
            )
        )
        initramfs_sources.append("wifi-authorization")
        run_artifacts.append("/run/wifi-authorization")
    if stock_user:
        run_artifacts.extend(
            [
                "/run/frico-user",
                "/run/frico-native-state",
                "/run/systemd/user/frico-user-probe.service",
            ]
        )
    if pico_lifecycle_header is not None:
        from ._native_pico import lifecycle_payload

        for item in lifecycle_payload(output_path.parent, pico_lifecycle_header):
            entries.append(item)
            initramfs_sources.append(item.path)
            run_artifacts.append(item.path.replace("ephemeral-run/", "/run/", 1))
    for uname, ubody in sorted(
        _render_ephemeral_systemd_units(
            ephemeral_overlay=ephemeral_overlay,
            has_standalone_session=has_standalone_session,
            has_dsp_runtime_helper=has_dsp_runtime_helper,
            has_xr_probe=xr_probe_bin is not None,
            has_driver_probe=xr_driver_probe_bin is not None,
            expected_digest_paths=expected_digest_paths,
            ld_list_targets=ld_list_targets,
            request_logind=request_logind,
            vendor_default=vendor_default,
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

    run_artifacts.extend([NATIVE_GUEST_PROBE_PATH, NATIVE_GUEST_REPORT_PATH])
    if ephemeral_overlay and has_standalone_session:
        run_artifacts.append(NATIVE_GUEST_STANDALONE_CHECK_PATH)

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
        | (int(vendor_default) << 4)
        | (int(pico_lifecycle_header is not None) << 5)
        | (int(stock_user) << 6)
        | (int(stock_wifi) << 7)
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
                data=_build_native_guest_init(
                    output_path.parent,
                    stock_user=True,
                    android_user=True,
                    usb_root=usb_root,
                )
                if android_user
                else _build_native_guest_init(
                    output_path.parent,
                    stock_user=True,
                    stock_wifi=True,
                    wifi_authorization=True,
                )
                if wifi_authorization
                else _build_native_guest_init(
                    output_path.parent, stock_user=True, stock_wifi=stock_wifi
                )
                if stock_user
                else _build_native_guest_init(output_path.parent),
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
        "vendor_default": vendor_default,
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
    vendor_default: bool = False,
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
            *([] if vendor_default else [f"systemd.unit={NATIVE_BOOT_TARGET}"]),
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
