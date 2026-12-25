# SPDX-License-Identifier: MIT
"""Build and admit the fixed read-only GPT disk for the qualified QEMU session."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
from typing import BinaryIO

from ._native_boot_contract import NativeBootError
from ._native_disk_image import (
    SESSION_DISK_SIZE,
    SESSION_INITRAMFS_FILENAME,
    SESSION_ROOT_OFFSET,
    SESSION_ROOT_SIZE,
    _check_copy,
    _tool,
    build_boot_partition,
    build_gpt_disk,
    digest_span,
    sealed_snapshot,
    verify_gpt_disk,
)
from .guest_compose import MIB, SHA256, ComposeError, directory, regular_at
from .native_disk import (
    FIRMWARE_SHA256,
    FIRMWARE_SIZE,
    _compile_boot_script,
    _firmware_qemu_command,
    _private_member,
)

# Exactly 2816 MiB of virt RAM: [0x40000000, 0xf0000000).
_FDT_ADDR = 0x40000000
_KERNEL_ADDR = 0x44000000
_INITRAMFS_ADDR = 0x60000000
_FDT_HIGH = 0x90000000
MAX_KERNEL_BYTES = 256 * MIB
MAX_INITRAMFS_BYTES = 512 * MIB
SESSION_BOOTARGS = "console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4"
_IMAGE_HEADER_SIZE = 64
_IMAGE_ANYWHERE = 1 << 3
_BOOTARGS_CHARS = re.compile(r"[A-Za-z0-9_.,:/=+@ -]{1,1024}")


@dataclass(frozen=True)
class FilePin:
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class SessionDiskPin:
    """Values to authenticate in the integration owner's independent manifest."""

    disk: FilePin
    boot_partition_sha256: str
    root: FilePin
    kernel: FilePin
    initramfs: FilePin
    boot_script_sha256: str
    bootargs_sha256: str


@dataclass(frozen=True)
class SessionDisk:
    """Only valid inside open_session_disk, with both descriptors kept alive."""

    _disk: BinaryIO
    _firmware: BinaryIO
    _pin: SessionDiskPin

    @property
    def pass_fds(self) -> tuple[int, int]:
        return self._disk.fileno(), self._firmware.fileno()

    def qemu_args(self) -> list[str]:
        argv = _firmware_qemu_command(*self.pass_fds, session=True)
        try:
            executable = Path(argv[0]).lstat()
        except OSError as exc:
            raise NativeBootError("Session QEMU executable is unavailable") from exc
        if (
            not stat.S_ISREG(executable.st_mode)
            or executable.st_uid != 0
            or executable.st_mode & 0o6022
            or not executable.st_mode & 0o111
        ):
            raise NativeBootError(
                "Session QEMU executable is not a trusted system file"
            )
        return argv

    def verify_unchanged(self) -> None:
        if (
            digest_span(self._disk, SESSION_ROOT_OFFSET, SESSION_ROOT_SIZE)
            != self._pin.root.sha256
        ):
            raise NativeBootError("Session GPT root changed")
        if digest_span(self._disk, 0, SESSION_DISK_SIZE) != self._pin.disk.sha256:
            raise NativeBootError("Whole session GPT disk changed")


def _check_pin(pin: FilePin, minimum: int, maximum: int, label: str) -> None:
    if (
        type(pin.size_bytes) is not int
        or not minimum <= pin.size_bytes <= maximum
        or SHA256.fullmatch(pin.sha256) is None
    ):
        raise NativeBootError(f"Invalid {label} size or SHA-256 pin")


def _check_input_pins(kernel: FilePin, initramfs: FilePin, root: FilePin) -> None:
    _check_pin(kernel, _IMAGE_HEADER_SIZE, MAX_KERNEL_BYTES, "session kernel")
    _check_pin(initramfs, 1, MAX_INITRAMFS_BYTES, "session initramfs")
    _check_pin(root, SESSION_ROOT_SIZE, SESSION_ROOT_SIZE, "session Btrfs root")


def _bootargs() -> str:
    if _BOOTARGS_CHARS.fullmatch(SESSION_BOOTARGS) is None:
        raise NativeBootError("The fixed session bootargs are unsafe")
    return SESSION_BOOTARGS


def _stage_input(source: Path, output: Path, pin: FilePin) -> None:
    with (
        directory(source.parent) as parent,
        regular_at(parent, source.name, failure="not_session_input") as src,
        output.open("xb") as dst,
    ):
        _check_copy(src, pin.size_bytes, pin.sha256, dst)
        dst.truncate(pin.size_bytes)


def _check_kernel_header(kernel: Path) -> None:
    with kernel.open("rb") as src:
        header = src.read(_IMAGE_HEADER_SIZE)
    text_offset, image_size, flags = struct.unpack_from("<QQQ", header, 8)
    # A relocatable Image with text_offset=0 stays at the 2 MiB-aligned load
    # address under booti. The reserved RAM span can exceed the file length.
    if (
        header[56:60] != b"ARM\x64"
        or text_offset != 0
        or not 0 < image_size <= MAX_KERNEL_BYTES
        or not flags & _IMAGE_ANYWHERE
        or flags & 1
    ):
        raise NativeBootError(
            "ARM64 Image cannot boot within the session kernel region"
        )


def _boot_script(kernel_size: int, initramfs_size: int) -> bytes:
    # The pinned U-Boot keeps the initrd in place with the all-ones initrd_high
    # sentinel, then allocates a non-overlapping FDT region below fdt_high.
    return (
        f"if setenv bootargs '{_bootargs()}' && setenv initrd_high 0xffffffffffffffff"
        f" && setenv fdt_high 0x{_FDT_HIGH:x}; then\n"
        f"  if load nvme 0:1 {_KERNEL_ADDR:x} /Image {kernel_size:x}"
        f' && test "${{filesize}}" = "{kernel_size:x}"; then\n'
        f"    if load nvme 0:1 {_INITRAMFS_ADDR:x} /{SESSION_INITRAMFS_FILENAME} {initramfs_size:x}"
        f' && test "${{filesize}}" = "{initramfs_size:x}"; then\n'
        f"      booti {_KERNEL_ADDR:x} {_INITRAMFS_ADDR:x}:${{filesize}} {_FDT_ADDR:x}\n"
        "    fi\n"
        "  fi\n"
        "fi\n"
        "echo Frico session disk boot failed\n"
        "reset\n"
    ).encode("ascii")


def _require_btrfs(disk: BinaryIO) -> None:
    fd = disk.fileno()
    kind = _tool(
        "/usr/bin/blkid",
        "--probe",
        "--offset",
        str(SESSION_ROOT_OFFSET),
        "--size",
        str(SESSION_ROOT_SIZE),
        "--match-tag",
        "TYPE",
        "--output",
        "value",
        f"/proc/self/fd/{fd}",
        fds=(fd,),
    )
    if kind != b"btrfs\n":
        raise NativeBootError("Session GPT p2 is not a Btrfs filesystem")


def build_session_disk(
    output: Path,
    *,
    kernel: Path,
    kernel_pin: FilePin,
    initramfs: Path,
    initramfs_pin: FilePin,
    root: Path,
    root_pin: FilePin,
    bootargs: str,
) -> SessionDiskPin:
    """Build offline; the caller's bootargs must match policy and never enter the script."""
    approved = _bootargs()
    if bootargs != approved:
        raise NativeBootError("Session bootargs differ from the fixed approved line")
    _check_input_pins(kernel_pin, initramfs_pin, root_pin)
    try:
        with directory(output.parent) as parent:
            metadata = os.fstat(parent)
            if (
                metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700
            ):
                raise NativeBootError(
                    "Expected a private output directory for the session disk"
                )
        with tempfile.TemporaryDirectory(
            prefix="session-disk-", dir=output.parent
        ) as td:
            work = Path(td)
            raw_image = work / "Image"
            ramdisk = work / SESSION_INITRAMFS_FILENAME
            script = work / "boot.scr"
            boot = work / "boot.ext2"
            disk = work / "session.img"
            _stage_input(kernel, raw_image, kernel_pin)
            _check_kernel_header(raw_image)
            _stage_input(initramfs, ramdisk, initramfs_pin)
            script_sha = _compile_boot_script(
                script, _boot_script(kernel_pin.size_bytes, initramfs_pin.size_bytes)
            )
            boot_sha = build_boot_partition(
                raw_image,
                (script,),
                boot,
                f"session/{kernel_pin.sha256}/{initramfs_pin.sha256}/{script_sha}",
                session_initramfs=ramdisk,
            )
            disk_sha = build_gpt_disk(
                disk,
                boot,
                root,
                boot_sha=boot_sha,
                root_sha=root_pin.sha256,
                root_size=root_pin.size_bytes,
                session=True,
            )
            with disk.open("rb") as stream:
                _require_btrfs(stream)
            disk.chmod(0o400)
            # Publish only a complete disk and never overwrite an existing file.
            os.link(disk, output)
    except (ComposeError, OSError) as exc:
        raise NativeBootError(f"Cannot build pinned session GPT disk: {exc}") from exc
    return SessionDiskPin(
        disk=FilePin(SESSION_DISK_SIZE, disk_sha),
        boot_partition_sha256=boot_sha,
        root=root_pin,
        kernel=kernel_pin,
        initramfs=initramfs_pin,
        boot_script_sha256=script_sha,
        bootargs_sha256=hashlib.sha256(approved.encode("ascii")).hexdigest(),
    )


@contextmanager
def open_session_disk(
    disk: Path, firmware: Path, *, pin: SessionDiskPin
) -> Generator[SessionDisk, None, None]:
    """Verify an independently authenticated pin and lease sealed read-only FDs."""
    _check_pin(pin.disk, SESSION_DISK_SIZE, SESSION_DISK_SIZE, "session GPT disk")
    _check_input_pins(pin.kernel, pin.initramfs, pin.root)
    if (
        SHA256.fullmatch(pin.boot_partition_sha256) is None
        or SHA256.fullmatch(pin.boot_script_sha256) is None
        or pin.bootargs_sha256
        != hashlib.sha256(_bootargs().encode("ascii")).hexdigest()
    ):
        raise NativeBootError("Invalid session boot partition or script pin")
    try:
        with (
            directory(disk.parent) as disk_parent,
            directory(firmware.parent) as firmware_parent,
            regular_at(disk_parent, disk.name, failure="not_session_disk") as original,
            regular_at(firmware_parent, firmware.name, failure="not_firmware") as bios,
        ):
            if _private_member(original).st_size != SESSION_DISK_SIZE:
                raise NativeBootError("Session GPT disk does not have its fixed size")
            with (
                sealed_snapshot(bios, size=FIRMWARE_SIZE, sha256=FIRMWARE_SHA256) as fw,
                sealed_snapshot(
                    original, size=SESSION_DISK_SIZE, sha256=pin.disk.sha256
                ) as image,
            ):
                verify_gpt_disk(
                    image,
                    boot_sha=pin.boot_partition_sha256,
                    root_sha=pin.root.sha256,
                    root_size=SESSION_ROOT_SIZE,
                    session=True,
                )
                _require_btrfs(image)
                yield SessionDisk(image, fw, pin)
    except (ComposeError, OSError) as exc:
        raise NativeBootError(f"Cannot open pinned session GPT disk: {exc}") from exc
