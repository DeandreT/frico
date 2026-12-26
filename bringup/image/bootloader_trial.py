# SPDX-License-Identifier: MIT
"""Pack only the physical Phoenix bootloader-return trial, offline."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from bringup.kernel import phoenix_kernel as kernel
from vm.frico_vm.initramfs import CpioEntry, encode_cpio_newc

MARKER = b"FRICO_PHOENIX_BOOTLOADER_TRIAL_V1"
CMDLINE = b"rdinit=/init debugfs=off"
BOARD = b"frico-trial"
PAGE = 4096


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_init(data: bytes, pin: str) -> None:
    require(digest(data) == pin, "wrong trial init digest")
    require(
        b"FRICO_ARM64_" not in data and b"FRICO_PHOENIX_DIAG_INIT" not in data,
        "guest or production init",
    )
    require(
        len(data) >= 64
        and data[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HHI", data, 16) == (2, 183, 1),
        "expected ELF64 LE AArch64 executable",
    )
    entry, start = struct.unpack_from("<QQ", data, 24)
    header, stride, count = struct.unpack_from("<HHH", data, 52)
    require(
        header == start == 64
        and stride == 56
        and 0 < count <= 128
        and start + count * stride <= len(data)
        and entry > 0
        and entry % 4 == 0,
        "invalid ELF program headers",
    )
    executable = marked = False
    for i in range(count):
        kind, flags, offset, addr, _, size, memory, align = struct.unpack_from(
            "<II6Q", data, start + i * stride
        )
        require(kind not in (2, 3), "dynamic trial init")
        if kind != 1:
            continue
        require(
            size <= memory
            and offset + size <= len(data)
            and addr + memory <= 1 << 64
            and (
                align <= 1
                or (align & (align - 1) == 0 and (addr - offset) % align == 0)
            ),
            "invalid load segment",
        )
        if flags & 1 and addr <= entry < addr + size:
            executable = True
        if flags & 4 and MARKER in data[offset : offset + size]:
            marked = True
    require(executable and marked, "missing executable entry or readable trial marker")


def ramdisk(init: bytes) -> bytes:
    entries = [CpioEntry(name, 0o40755) for name in ("dev", "proc", "sys")]
    entries.extend(
        [
            CpioEntry("dev/console", 0o20600, rdev_major=5, rdev_minor=1),
            CpioEntry("dev/null", 0o20666, rdev_major=1, rdev_minor=3),
            CpioEntry("init", 0o100755, init),
        ]
    )
    return gzip.compress(encode_cpio_newc(entries), compresslevel=9, mtime=0)


def container(image: bytes, archive: bytes, dtb: bytes) -> bytes:
    header = bytearray(PAGE)
    struct.pack_into(
        "<8s10I16s512s",
        header,
        0,
        b"ANDROID!",
        len(image),
        0x8000,
        len(archive),
        0x1000000,
        0,
        0,
        0x100,
        PAGE,
        2,
        0,
        BOARD,
        CMDLINE,
    )
    struct.pack_into("<IQIIQ", header, 1632, 0, 0, 1660, len(dtb), 0x1F00000)
    legacy = hashlib.sha1(usedforsecurity=False)
    for part in (image, archive, b"", b"", dtb):
        legacy.update(part)
        legacy.update(struct.pack("<I", len(part)))
    header[576:596] = legacy.digest()
    for part in (image, archive, dtb):
        header.extend(part)
        header.extend(bytes(-len(part) % PAGE))
    return bytes(header)


def publish(output: Path, image: bytes, archive: bytes, dtb: bytes) -> str:
    expected = container(image, archive, dtb)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staging = Path(tmp)
        boot = staging / "trial.img"
        boot.write_bytes(expected)
        boot.chmod(0o600)
        subprocess.run(
            ["/usr/bin/unpack_bootimg", "--boot_img", boot, "--out", staging],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=60,
        )
        for name, part in (("kernel", image), ("ramdisk", archive), ("dtb", dtb)):
            require((staging / name).read_bytes() == part, "AOSP section mismatch")
        rebuilt = staging / "rebuilt"
        subprocess.run(
            [
                "/usr/bin/mkbootimg",
                "--header_version",
                "2",
                "--pagesize",
                "4096",
                "--base",
                "0",
                "--kernel_offset",
                "0x8000",
                "--ramdisk_offset",
                "0x1000000",
                "--tags_offset",
                "0x100",
                "--dtb_offset",
                "0x1f00000",
                "--board",
                BOARD.decode(),
                "--cmdline",
                CMDLINE.decode(),
                "--kernel",
                staging / "kernel",
                "--ramdisk",
                staging / "ramdisk",
                "--dtb",
                staging / "dtb",
                "-o",
                rebuilt,
            ],
            check=True,
            timeout=60,
        )
        require(rebuilt.read_bytes() == expected, "AOSP reconstruction mismatch")
        os.link(boot, output)
    return digest(expected)


def pack(
    bundle: Path, record_pin: str, init: Path, init_pin: str, output: Path
) -> dict[str, object]:
    fd = os.open(bundle, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        record = kernel.read_member(fd, kernel.RECORD, kernel.LIMITS[kernel.RECORD])
        require(digest(record) == record_pin, "wrong trial artifact record")
        audit = kernel.audit_bundle_fd(fd, trial=True)
        require(json.loads(record)["sha256"] == audit["sha256"], "trial record changed")
        image = kernel.read_member(fd, "Image", kernel.LIMITS["Image"])
        dtb = kernel.read_member(fd, kernel.DT_NAME, kernel.LIMITS[kernel.DT_NAME])
        for name, part in (("Image", image), (kernel.DT_NAME, dtb)):
            require(digest(part) == audit["sha256"][name], "audited payload changed")
    finally:
        os.close(fd)
    fd = os.open(init.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        binary = kernel.read_member(fd, init.name, 8 << 20)
    finally:
        os.close(fd)
    check_init(binary, init_pin)
    archive = ramdisk(binary)
    pin = publish(output, image, archive, dtb)
    return {
        "profile": "phoenix-bootloader-trial",
        "boot_sha256": pin,
        "boot_size": output.stat().st_size,
        "init_sha256": init_pin,
        "record_sha256": record_pin,
        "ramdisk_sha256": digest(archive),
        "cmdline": CMDLINE.decode(),
        "audit": audit,
        "aosp_exact": True,
        "physical_return_verified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--record-sha256", required=True)
    parser.add_argument("--init", required=True, type=Path)
    parser.add_argument("--init-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = pack(
            args.bundle, args.record_sha256, args.init, args.init_sha256, args.output
        )
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        zlib.error,
        EOFError,
    ) as exc:
        print(f"trial refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
