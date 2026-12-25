# SPDX-License-Identifier: MIT
"""Shared synthetic fixture builders and invocation helpers for boot-image tests."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from unittest.mock import patch

# Discovery adds bringup/image; the paired helper and real audit live at the source root.
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[1]
sys.path[:0] = [str(_HERE), str(_ROOT / "src"), str(_ROOT)]

import _bridge
import bootimg

_DTB = "sm8250-pico4-phoenix.dtb"
_CONFIG = b"""CONFIG_ARM64=y
CONFIG_ARM64_4K_PAGES=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_BINFMT_ELF=y
CONFIG_DEBUG_FS=y
CONFIG_DEBUG_FS_ALLOW_NONE=y
# CONFIG_DEBUG_FS_ALLOW_ALL is not set
# CONFIG_BLOCK is not set
CONFIG_I2C_MUX_PCA954x=y
CONFIG_INITRAMFS_SOURCE=""
CONFIG_CMDLINE=""
"""
# Recorded from the frozen independent Python implementation at #93.
_IMAGE_PINS = {
    "raw": "7b26662d3feac903177fc2e9cb8e49e52b3302fece773606176216c809eff910",
    "gzip": "d078217818a0774b54a4aa467eddbe209f299c424988089a1285acdd1ffe210d",
}
_REPORT_PINS = {
    "raw": "f70118b379e22f9f6d7bf286c09310cbaee53884c76166f57be36b9d92860dea",
    "gzip": "e685f087b0cc95124b5d24dc87b1e58186be8c8f628a2d1c14b13ec8039e2000",
}
_RAMDISK_PIN = "ae186dee6ed4cbd26c7873749ed98deb8067c649ac5247a19a08eca9e10cb297"
_HANDOFF_REPORT_PIN = "723e61560232ab5d858898b9aff41ecc01ba72367e4fba73a01b0c818ed73988"
_KERNEL_GZIP = bytes.fromhex(
    "1f8b08000000000002ff636080010e28ed0026b918f003c720df148651300a46c19006008df25ee700040000",
)
_PRODUCTION = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1"
_QEMU = b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1"
_LAYOUT = {
    "page_size": 4096,
    "kernel_addr": 0x02080000,
    "ramdisk_addr": 0x12200000,
    "tags_addr": 0,
    "dtb_addr": 0x12600000,
    "window_start": 0x02000000,
    "window_size": 0x11000000,
}
_PAIRED_BINARY = Path(
    os.environ.get("FRICO_BOOT_IMAGE_BIN", str(Path(sys.prefix) / "bin/boot-image"))
)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _elf(
    marker: bytes = _PRODUCTION, *, machine: int = 183, extra_segment: int = 0
) -> bytes:
    data = bytearray(256)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQI6H",
        data,
        16,
        2,
        machine,
        1,
        0x4000C0,
        64,
        0,
        0,
        64,
        56,
        1 + bool(extra_segment),
        0,
        0,
        0,
    )
    struct.pack_into("<II6Q", data, 64, 1, 5, 0, 0x400000, 0, 256, 256, 4096)
    data[192 : 192 + len(marker)] = marker
    if extra_segment:
        struct.pack_into("<I", data, 120, extra_segment)
    return bytes(data)


def _dtb(
    args: bytes | None = None,
    status: bytes = b"disabled",
    *,
    board: bytes = b"pico,phoenix",
    duplicate: bool = False,
    banks: tuple[tuple[int, int], ...] = (),
    reservations: tuple[tuple[int, int], ...] = (),
    reserved_regs: tuple[tuple[int, int], ...] = (),
    dynamic: bool = False,
) -> bytes:
    """Freeze the original synthetic vector inputs, not the reference packer."""
    strings = bytearray()
    body = bytearray()

    def cells(*values: int) -> bytes:
        return struct.pack(">" + "I" * len(values), *values)

    def emit(value: bytes) -> None:
        body.extend(value + b"\0" * (-len(value) % 4))

    def node(name: bytes) -> None:
        emit(cells(1) + name + b"\0")

    def prop(name: bytes, value: bytes) -> None:
        emit(cells(3, len(value), len(strings)) + value)
        strings.extend(name + b"\0")

    node(b"")
    prop(b"compatible", board + b"\0qcom,sm8250\0")
    if duplicate:
        prop(b"compatible", b"qcom,sm8250\0")
    prop(b"#address-cells", cells(2))
    prop(b"#size-cells", cells(2))
    if args is not None:
        node(b"chosen")
        prop(b"bootargs", args + b"\0")
        emit(cells(2))
    if banks:
        node(b"memory@2000000")
        prop(b"device_type", b"memory\0")
        prop(b"reg", b"".join(struct.pack(">QQ", *bank) for bank in banks))
        emit(cells(2))
    if reserved_regs or dynamic:
        node(b"reserved-memory")
        prop(b"#address-cells", cells(2))
        prop(b"#size-cells", cells(2))
        prop(b"ranges", b"")
        if reserved_regs:
            node(b"static@4000000")
            prop(
                b"reg",
                b"".join(struct.pack(">QQ", *region) for region in reserved_regs),
            )
            emit(cells(2))
        if dynamic:
            node(b"dynamic")
            prop(b"size", cells(0, 0x200000))
            emit(cells(2))
        emit(cells(2))
    node(b"soc@0")
    node(b"ufshc@1d84000")
    prop(b"compatible", b"qcom,sm8250-ufshc\0jedec,ufs-2.0\0")
    prop(b"status", status + b"\0")
    emit(cells(2))
    node(b"phy@1d87000")
    prop(b"compatible", b"qcom,sm8250-qmp-ufs-phy\0")
    prop(b"status", b"disabled\0")
    emit(cells(2, 2, 2, 9))
    reserved = b"".join(struct.pack(">QQ", *region) for region in reservations) + bytes(
        16
    )
    structure = 40 + len(reserved)
    return (
        cells(
            0xD00DFEED,
            structure + len(body) + len(strings),
            structure,
            structure + len(body),
            40,
            17,
            16,
            0,
            len(strings),
            len(body),
        )
        + reserved
        + body
        + strings
    )


def _kernel(*, efi: bool = False) -> bytes:
    data = bytearray(1024)
    struct.pack_into(
        "<6Q2I", data, 8, 0x80000, 4 << 20, 10, 0, 0, 0, 0x644D5241, 64 if efi else 0
    )
    if efi:
        data[:2] = b"MZ"
        data[64:68] = b"PE\0\0"
        struct.pack_into("<HH", data, 68, 0xAA64, 1)
        struct.pack_into("<H", data, 84, 112)
        struct.pack_into("<H", data, 88, 0x20B)
        struct.pack_into("<I", data, 120, 4096)
        struct.pack_into("<I", data, 144, 8 << 20)
    return bytes(data)


class Fixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.bundle = root / "bundle-do-not-echo"
        self.bundle.mkdir(mode=0o700)
        self.init = root / "init-do-not-echo"
        self.init.write_bytes(_elf())
        self.image = root / "boot.img"
        self.files = {
            "Image": _kernel(),
            "Image.gz": _KERNEL_GZIP,
            _DTB: _dtb(),
            "config": _CONFIG,
        }
        for name, data in self.files.items():
            (self.bundle / name).write_bytes(data)
        (self.bundle / "artifacts.json").write_text("{}", encoding="ascii")

    def receipt(self) -> _bridge.AuditReceipt:
        return {
            "verified": True,
            "sha256": {name: _digest(data) for name, data in self.files.items()},
        }

    def replace(self, name: str, data: bytes) -> None:
        self.files[name] = data
        (self.bundle / name).write_bytes(data)

    def replace_kernel(self, data: bytes) -> None:
        self.replace("Image", data)
        self.replace("Image.gz", gzip.compress(data, mtime=0))

    def layout(self, **changes: int) -> list[str]:
        path = self.root / "layout-do-not-echo.json"
        path.write_text(json.dumps({**_LAYOUT, **changes}), encoding="ascii")
        return ["--layout", str(path)]

    def fake_audit(self, fd: int) -> _bridge.AuditReceipt:
        assert os.path.samestat(os.fstat(fd), self.bundle.stat())
        return self.receipt()

    def common(self, encoding: str = "raw") -> list[str]:
        return [
            "--kernel-bundle",
            str(self.bundle),
            "--init",
            str(self.init),
            "--init-sha256",
            _digest(self.init.read_bytes()),
            "--kernel-format",
            encoding,
        ]

    def pack(self, encoding: str = "raw") -> list[str]:
        return ["pack", *self.common(encoding), "--output", str(self.image)]

    def verify(self, encoding: str = "raw") -> list[str]:
        return ["verify", *self.common(encoding), "--boot-image", str(self.image)]


def _invoke(
    argv: list[str], audit: Callable[[int], object] | None = None
) -> tuple[int, str, str]:
    out, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(errors):
        if audit is None:
            code = bootimg.main(argv)
        else:
            with patch.object(bootimg, "_load_audit", return_value=audit):
                code = bootimg.main(argv)
    return code, out.getvalue(), errors.getvalue()


def _run(argv: list[str], audit: Callable[[int], object]) -> dict[str, object]:
    code, output, error = _invoke(argv, audit)
    assert code == 0 and not error, error
    result: dict[str, object] = json.loads(output)
    return result


def _aosp_pack(kernel: Path, ramdisk: Path, dtb: Path, output: Path) -> None:
    tool = shutil.which("mkbootimg")
    assert tool is not None, "installed AOSP mkbootimg is required"
    subprocess.run(
        [
            tool,
            "--kernel",
            kernel,
            "--ramdisk",
            ramdisk,
            "--dtb",
            dtb,
            "--header_version",
            "2",
            "--pagesize",
            "4096",
            "--base",
            "0",
            "--kernel_offset",
            "0x02080000",
            "--ramdisk_offset",
            "0x12200000",
            "--dtb_offset",
            "0x12600000",
            "--tags_offset",
            "0",
            "--board",
            "frico-offline",
            "--cmdline",
            "rdinit=/init debugfs=off loglevel=7",
            "-o",
            output,
        ],
        capture_output=True,
        check=True,
        timeout=20,
    )
