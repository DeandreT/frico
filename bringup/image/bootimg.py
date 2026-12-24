# SPDX-License-Identifier: MIT
"""Pack and verify Frico's offline Android v2 diagnostics image."""

import argparse
import hashlib
import json
import re
import struct
import sys
import zlib
from dataclasses import dataclass, fields
from pathlib import Path

from paths import ImageError, read_file, write_extracted, write_fresh
from payload import (
    DEFAULT_ARGS,
    M2,
    MAX_CONFIG,
    MAX_CPIO,
    MAX_DTB,
    MAX_IMAGE,
    MAX_IMAGE_GZ,
    MAX_INIT,
    MAX_RAMDISK,
    MIB,
    PHYS_LIMIT,
    boot_args,
    check_config,
    check_dtb,
    check_init,
    compress_ramdisk,
    digest,
    gunzip_one,
    kernel_header,
    ramdisk_bytes,
)

MAGIC = b"ANDROID!"
PAGE = 4096
HEADER = struct.Struct("<8s10I16s512s32s1024sIQIIQ")
MAX_BOOT = 96 * MIB
DTB_NAME = "sm8250-pico4-phoenix.dtb"
KERNEL_FILES = {
    "Image": MAX_IMAGE, "Image.gz": MAX_IMAGE_GZ, DTB_NAME: MAX_DTB, "config": MAX_CONFIG,
}
LABEL = b"frico-offline"


def aligned(value, alignment):
    return (value + alignment - 1) & -alignment


@dataclass(frozen=True)
class Layout:
    page_size: int
    kernel_addr: int
    ramdisk_addr: int
    tags_addr: int
    dtb_addr: int
    window_start: int
    window_size: int


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ImageError("layout: duplicate JSON field")
    return result


def read_layout(path, text_offset):
    if path is None:
        return Layout(PAGE, 0x02000000 + text_offset, 0x12200000, 0, 0x12600000,
                      0x02000000, 0x11000000)
    raw = read_file(path, PAGE, "layout")
    values = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(values, dict) or set(values) != {field.name for field in fields(Layout)}:
        raise ImageError("layout: expected the seven documented numeric fields")
    for key, value in values.items():
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,12}", value):
            value = int(value, 16)
        if type(value) is not int or not 0 <= value < PHYS_LIMIT:
            raise ImageError(f"layout: invalid numeric field {key}")
        values[key] = value
    return Layout(**values)


def covers(container, interval):
    return container[0] <= interval[0] < interval[1] <= container[1]


def overlaps(first, second):
    return max(first[0], second[0]) < min(first[1], second[1])


def check_layout(layout, kernel, stored_kernel_size, ramdisk_size, dtb, dtb_size, reference):
    # Android file alignment and ARM64 memory alignment are independent.
    if layout.page_size != PAGE:
        raise ImageError("layout: boot image pages must be 4096 bytes")
    base = layout.kernel_addr - kernel.text_offset
    if layout.kernel_addr >= 1 << 32 or base < 0 or base % M2:
        raise ImageError("layout: kernel address must equal a 2 MiB base plus ARM64 text_offset")
    if not 0 < layout.ramdisk_addr < 1 << 32 or layout.ramdisk_addr % PAGE:
        raise ImageError("layout: ramdisk address must be a nonzero 32-bit 4 KiB-aligned address")
    if not 0 <= layout.tags_addr < 1 << 32 or layout.tags_addr % 4:
        raise ImageError("layout: tags address must be a 32-bit word-aligned address")
    if not 0 < layout.dtb_addr < PHYS_LIMIT or layout.dtb_addr % 8:
        raise ImageError("layout: DTB address must be a nonzero 8-byte-aligned address")
    window = layout.window_start, layout.window_start + layout.window_size
    if (
        layout.window_start % PAGE or layout.window_size % PAGE
        or not 0 <= window[0] < window[1] <= PHYS_LIMIT or layout.window_size > 32 * 1024 * MIB
    ):
        raise ImageError("layout: invalid declared address window")
    if not window[0] <= base < window[1]:
        raise ImageError("layout: ARM64 kernel base outside the declared address window")

    regions = {
        "kernel": (layout.kernel_addr, layout.kernel_addr + aligned(
            max(kernel.ram_size, stored_kernel_size), PAGE)),
        "ramdisk": (layout.ramdisk_addr, layout.ramdisk_addr + aligned(ramdisk_size, PAGE)),
        "dtb": (layout.dtb_addr, layout.dtb_addr + dtb_size),
    }
    if layout.tags_addr:
        regions["tags"] = layout.tags_addr, layout.tags_addr + PAGE
    initrd_window_start = min(regions["kernel"][0], regions["ramdisk"][0]) & -(1024 * MIB)
    if max(regions["kernel"][1], regions["ramdisk"][1]) > initrd_window_start + 32 * 1024 * MIB:
        raise ImageError("layout: kernel and initramfs exceed the ARM64 joint 32 GiB window")
    for name, region in regions.items():
        if not covers(window, region):
            raise ImageError(f"layout: {name} outside the declared address window")
        for key, other in regions.items():
            if key != name and overlaps(region, other):
                raise ImageError(f"layout: {name} overlaps {key}")

    # Map the whole 2 MiB granule(s) around the DTB when checking reservations.
    dtb_granules = layout.dtb_addr & -M2, aligned(regions["dtb"][1], M2)
    collisions = [
        name for name, region in {**regions, "dtb": dtb_granules}.items()
        if any(overlaps(region, reserved) for reserved in dtb.reserved)
    ]
    outside = [
        name for name, region in regions.items()
        if dtb.ram and not any(covers(bank, region) for bank in dtb.ram)
    ]
    if dtb.ram and not any(bank[0] <= base < bank[1] for bank in dtb.ram):
        outside.append("kernel-base")
    if reference and (collisions or outside):
        raise ImageError("layout: DTB memory contradicts the reference "
                         f"(reserved overlap: {collisions}; outside DT RAM: {outside})")
    return {
        "kind": "caller-numeric-reference" if reference else "synthetic-file-test",
        "fields": vars(layout),
        "load_intervals_end_exclusive": regions,
        "dtb_ram_banks": len(dtb.ram),
        "outside_described_dtb_ram": outside,
        "dtb_reservation_overlaps": collisions,
        "dtb_dynamic_reservations": dtb.dynamic_reservations,
        "physical_handoff_verified": False,
    }


def read_kernel_bundle(bundle, audit_bundle):
    """Use only descriptor-read bytes identical to the bytes accepted by the kernel audit."""
    parts = {
        name: read_file(bundle / name, limit, name)
        for name, limit in KERNEL_FILES.items()
    }
    # Check the manifest path is also an ordinary, bounded input before invoking the audit.
    read_file(bundle / "artifacts.json", 64 * 1024, "kernel artifact manifest")
    report = audit_bundle(bundle)
    if not isinstance(report, dict) or report.get("verified") is not True:
        raise ImageError("kernel bundle audit did not verify the bundle")
    verified = report.get("sha256")
    if not isinstance(verified, dict):
        raise ImageError("kernel bundle audit did not return checked digests")
    for name, data in parts.items():
        if verified.get(name) != digest(data):
            raise ImageError(f"kernel bundle audit digest mismatch for {name}")
    return parts


@dataclass(frozen=True)
class Payloads:
    image: bytes
    kernel: bytes
    dtb: bytes
    cpio: bytes
    ramdisk: bytes


def make_payloads(parts, init, expected, kernel_format):
    check_config(parts["config"])
    image = parts["Image"]
    zipped = parts["Image.gz"]
    if gunzip_one(zipped, MAX_IMAGE, "Image.gz") != image:
        raise ImageError("Image.gz does not expand to the audited Image")
    check_init(init, expected)
    cpio = ramdisk_bytes(init)
    return Payloads(image, image if kernel_format == "raw" else zipped, parts[DTB_NAME],
                    cpio, compress_ramdisk(cpio))


def legacy_image_id(kernel, ramdisk, dtb):
    # AOSP v2's legacy identification field; this is not used as an integrity proof.
    sha = hashlib.sha1(usedforsecurity=False)
    for data in (kernel, ramdisk, b"", b"", dtb):
        sha.update(data)
        sha.update(struct.pack("<I", len(data)))
    return sha.digest().ljust(32, b"\0")


def pack(payloads, layout, args):
    kernel, ramdisk, dtb = payloads.kernel, payloads.ramdisk, payloads.dtb
    header = HEADER.pack(
        MAGIC, len(kernel), layout.kernel_addr, len(ramdisk), layout.ramdisk_addr,
        0, 0, layout.tags_addr, layout.page_size, 2, 0, LABEL, boot_args(args),
        legacy_image_id(kernel, ramdisk, dtb), b"", 0, 0, HEADER.size, len(dtb), layout.dtb_addr,
    )
    pieces = (header, kernel, ramdisk, dtb)
    total = sum(aligned(len(piece), PAGE) for piece in pieces)
    if total > MAX_BOOT:
        raise ImageError("boot image exceeds the 96 MiB size ceiling")
    return b"".join(piece.ljust(aligned(len(piece), PAGE), b"\0") for piece in pieces)


def verify(data, expected, layout, args, kernel_format):
    if len(data) < PAGE or len(data) > MAX_BOOT:
        raise ImageError("boot image size outside allowed bounds")
    (
        magic, kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr,
        tags_addr, page, version, os_version, board, cmdline, image_id, extra,
        recovery_size, recovery_offset, header_size, dtb_size, dtb_addr,
    ) = HEADER.unpack_from(data)
    if (
        (magic, version, page, header_size) != (MAGIC, 2, PAGE, HEADER.size)
        or any((second_size, second_addr, recovery_size, recovery_offset, os_version))
        or board != LABEL.ljust(16, b"\0") or any(extra)
    ):
        raise ImageError("unexpected Android v2 format, identifier, or forbidden section")
    if (kernel_addr, ramdisk_addr, tags_addr, dtb_addr) != (
        layout.kernel_addr, layout.ramdisk_addr, layout.tags_addr, layout.dtb_addr
    ):
        raise ImageError("boot header addresses do not match the supplied layout")
    if cmdline != boot_args(args).ljust(512, b"\0"):
        raise ImageError("boot image cmdline differs from the approved diagnostic args")
    kernel_limit = MAX_IMAGE if kernel_format == "raw" else MAX_IMAGE_GZ
    if not (
        0 < kernel_size <= kernel_limit and 0 < ramdisk_size <= MAX_RAMDISK
        and 0 < dtb_size <= MAX_DTB
    ):
        raise ImageError("boot component size outside allowed bounds")
    if any(data[HEADER.size:PAGE]):
        raise ImageError("boot header contains nonzero page padding")

    offset = PAGE
    unpacked = {}
    for name, size in (("kernel", kernel_size), ("initramfs.cpio.gz", ramdisk_size),
                       (DTB_NAME, dtb_size)):
        end = offset + size
        next_offset = aligned(end, PAGE)
        if next_offset > len(data):
            raise ImageError(f"boot image truncated in {name} or its padding")
        if any(data[end:next_offset]):
            raise ImageError(f"nonzero padding after {name}")
        unpacked[name] = data[offset:end]
        offset = next_offset
    if offset != len(data):
        raise ImageError("unexpected data after the sole DTB section")

    kernel_bytes = unpacked.pop("kernel")
    ramdisk = unpacked["initramfs.cpio.gz"]
    dtb = unpacked[DTB_NAME]
    if image_id != legacy_image_id(kernel_bytes, ramdisk, dtb):
        raise ImageError("Android v2 legacy image ID mismatch")
    if kernel_bytes != expected.kernel or dtb != expected.dtb:
        raise ImageError("boot kernel or DTB differs from the audited exact bytes")
    if gunzip_one(ramdisk, MAX_CPIO, "ramdisk") != expected.cpio:
        raise ImageError("ramdisk newc differs from the exact six-entry production archive")
    if ramdisk != expected.ramdisk:
        raise ImageError("ramdisk gzip differs from the deterministic encoding")
    if kernel_format == "gzip":
        unpacked["Image.gz"] = kernel_bytes
        unpacked["Image"] = gunzip_one(kernel_bytes, MAX_IMAGE, "boot kernel")
    else:
        unpacked["Image"] = kernel_bytes
    return unpacked


def cli():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("pack", "verify"):
        command = modes.add_parser(mode, allow_abbrev=False)
        command.add_argument("--kernel-bundle", type=Path, required=True)
        command.add_argument("--init", type=Path, required=True)
        command.add_argument("--init-sha256", required=True)
        command.add_argument("--kernel-format", choices=("raw", "gzip"), default="raw")
        command.add_argument("--layout", type=Path, help="numeric JSON reference, offline only")
        command.add_argument("--cmdline", default=DEFAULT_ARGS)
        if mode == "pack":
            command.add_argument("--output", type=Path, required=True)
        else:
            command.add_argument("--boot-image", type=Path, required=True)
            command.add_argument("--extract-to", type=Path)
    return parser


def run(args, audit_bundle):
    boot_args(args.cmdline)
    parts = read_kernel_bundle(args.kernel_bundle, audit_bundle)
    init = read_file(args.init, MAX_INIT, "production init")
    payloads = make_payloads(parts, init, args.init_sha256, args.kernel_format)
    kernel = kernel_header(payloads.image)
    dtb = check_dtb(payloads.dtb)
    layout = read_layout(args.layout, kernel.text_offset)
    layout_report = check_layout(layout, kernel, len(payloads.kernel), len(payloads.ramdisk), dtb,
                                 len(payloads.dtb), args.layout is not None)

    def readback(data):
        unpacked = verify(data, payloads, layout, args.cmdline, args.kernel_format)
        return data, unpacked

    if args.mode == "pack":
        data, unpacked = write_fresh(args.output, pack(payloads, layout, args.cmdline), readback)
    else:
        data, unpacked = readback(read_file(args.boot_image, MAX_BOOT, "boot image"))
        if args.extract_to:
            write_extracted(args.extract_to, unpacked)
    return {
        "verified": True,
        "offline_only": True,
        "header_version": 2,
        "boot_size": len(data),
        "boot_sha256": digest(data),
        "kernel_format": args.kernel_format,
        "kernel_arm64_image_size": kernel.image_size,
        "kernel_efi_image_size": kernel.efi_size or None,
        "layout": layout_report,
        "kernel_bundle_sha256": {name: digest(value) for name, value in parts.items()},
        "init_sha256": args.init_sha256,
        "payload_sha256": {name: digest(value) for name, value in unpacked.items()},
        "cmdline": args.cmdline,
    }


def main(argv=None):
    args = cli().parse_args(argv)
    try:
        from bringup.kernel.phoenix_kernel import audit_bundle

        print(json.dumps(run(args, audit_bundle), indent=2, sort_keys=True))
        return 0
    except (EOFError, ImportError, OSError, ValueError, RuntimeError, struct.error, zlib.error) as exc:
        print(f"frico bootimg: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
