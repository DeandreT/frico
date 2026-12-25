# SPDX-License-Identifier: MIT
"""Bounded streaming GPT recovery image auditor for Steam Frame OS vs PICO 4.

Supports raw GPT disk images (.img) and bzip2-compressed recovery images
(.img.bz2) via bounded streaming reads (at most 4 MiB decompressed in memory)
so multi-gigabyte user-supplied images can be audited without full extraction.
"""

from __future__ import annotations

import bz2
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import stat
import struct
from typing import Any
import zlib

from .catalog import REMAINING_HARD_BLOCKERS

GPT_SIGNATURE = b"EFI PART"
MBR_SIGNATURE = b"\x55\xaa"
BZIP2_MAGIC = b"BZh"

MAX_GPT_SCAN_BYTES = 4 * 1024 * 1024
MAX_GPT_ENTRIES = 1024
MIN_GPT_ENTRY_SIZE = 128
MAX_GPT_ENTRY_SIZE = 1024

ESP_TYPE_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_FS_TYPE_GUID = "0fc63daf-8483-4772-8e79-3d69d8477de4"
LINUX_ROOT_ARM64_GUID = "b921b045-1df0-41c3-af44-4c6f280d3fae"


class ImageAuditError(ValueError):
    """Raised when an image file cannot be read or fails GPT structural parsing."""


@dataclass
class GPTPartition:
    index: int
    name: str
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    size_bytes: int
    attributes: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImageAuditReport:
    source: str
    compressed_bz2: bool
    bytes_scanned: int
    sector_size: int
    protective_mbr_valid: bool
    gpt_header_crc32_valid: bool
    gpt_entries_crc32_valid: bool
    disk_guid: str
    partition_count: int
    partitions: list[GPTPartition]
    layout_classification: (
        str  # "steamos_recovery_or_ab", "android_ab_ufs", "generic_gpt"
    )
    direct_flash_supported_on_pico4: bool
    compatibility_gaps: list[str]
    warnings: list[str]
    boot_ready: bool = False
    remaining_hard_blockers: list[str] = field(
        default_factory=lambda: list(REMAINING_HARD_BLOCKERS)
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _format_guid(raw: bytes) -> str:
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    d4 = raw[8:10].hex()
    d5 = raw[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _read_bounded_prefix(
    path: Path, max_bytes: int = MAX_GPT_SCAN_BYTES
) -> tuple[bytes, bool]:
    """Read up to max_bytes of raw image data from a regular file, transparently streaming bz2."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        raise ImageAuditError(f"Cannot open image file {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise ImageAuditError(f"Image path is not a regular file: {path}")
        fh = os.fdopen(fd, "rb")
    except ImageAuditError:
        raise
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise ImageAuditError(f"Cannot inspect image file {path}: {exc}") from exc

    with fh:
        try:
            magic = fh.read(3)
            fh.seek(0)
        except OSError as exc:
            raise ImageAuditError(
                f"Failed reading image header from {path}: {exc}"
            ) from exc

        is_bz2 = magic == BZIP2_MAGIC or path.name.lower().endswith(".bz2")
        if is_bz2:
            try:
                chunks: list[bytes] = []
                remaining = max_bytes
                with bz2.BZ2File(fh, mode="rb") as bfh:
                    while remaining > 0:
                        chunk = bfh.read(min(65536, remaining))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                return b"".join(chunks), True
            except (OSError, EOFError) as exc:
                raise ImageAuditError(
                    f"Failed streaming bzip2 header from {path}: {exc}"
                ) from exc

        try:
            return fh.read(max_bytes), False
        except OSError as exc:
            raise ImageAuditError(
                f"Failed reading image bytes from {path}: {exc}"
            ) from exc


def _check_protective_mbr(buf: bytes) -> bool:
    if len(buf) < 512:
        return False
    if buf[510:512] != MBR_SIGNATURE:
        return False
    for i in range(4):
        if buf[446 + i * 16 + 4] == 0xEE:
            return True
    return False


def _classify_layout(parts: list[GPTPartition]) -> str:
    names = {p.name.lower() for p in parts}
    steamos_markers = {
        "efi",
        "esp",
        "efi-a",
        "efi-b",
        "rootfs",
        "rootfs-a",
        "rootfs-b",
        "var-a",
        "var-b",
        "home",
        "steamos",
    }
    android_markers = {
        "boot_a",
        "boot_b",
        "dtbo_a",
        "dtbo_b",
        "super",
        "vbmeta_a",
        "vbmeta_b",
        "userdata",
    }

    if len(names & steamos_markers) >= 2 or any(
        "rootfs" in n or "steamos" in n for n in names
    ):
        return "steamos_recovery_or_ab"
    if len(names & android_markers) >= 2 or ("boot_a" in names and "boot_b" in names):
        return "android_ab_ufs"
    return "generic_gpt"


def audit_recovery_image(
    path: Path, *, max_scan_bytes: int = MAX_GPT_SCAN_BYTES
) -> ImageAuditReport:
    """Validate GPT structure and PICO 4 boot/partition compatibility of a local image."""
    buf, is_bz2 = _read_bounded_prefix(path, max_bytes=max_scan_bytes)
    if len(buf) < 1024:
        raise ImageAuditError(f"Image prefix too small for GPT ({len(buf)} bytes).")

    if len(buf) >= 512 + 92 and buf[512:520] == GPT_SIGNATURE:
        sector_size = 512
    elif len(buf) >= 4096 + 92 and buf[4096:4104] == GPT_SIGNATURE:
        sector_size = 4096
    else:
        raise ImageAuditError(
            "No GPT 'EFI PART' header found at 512-byte (LBA 1) or 4096-byte (UFS LBA 1) sector offset."
        )

    protective_mbr_ok = _check_protective_mbr(buf)
    hdr_off = sector_size
    (
        _sig,
        _rev,
        hdr_size,
        hdr_crc32,
        _reserved,
        _current_lba,
        _backup_lba,
        _first_usable_lba,
        _last_usable_lba,
        disk_guid_raw,
        part_entry_lba,
        num_part_entries,
        size_of_part_entry,
        part_array_crc32,
    ) = struct.unpack_from("<8sIIIIQQQQ16sQIII", buf, hdr_off)

    if hdr_size < 92 or hdr_size > sector_size or hdr_off + hdr_size > len(buf):
        raise ImageAuditError(
            f"Invalid GPT header size: {hdr_size} (sector_size={sector_size})."
        )

    hdr_bytes = bytearray(buf[hdr_off : hdr_off + hdr_size])
    hdr_bytes[16:20] = b"\x00\x00\x00\x00"
    calc_hdr_crc = zlib.crc32(hdr_bytes) & 0xFFFFFFFF
    hdr_crc_ok = calc_hdr_crc == hdr_crc32

    if num_part_entries == 0 or num_part_entries > MAX_GPT_ENTRIES:
        raise ImageAuditError(
            f"GPT num_partition_entries out of safe bounds: {num_part_entries}."
        )
    if (
        size_of_part_entry < MIN_GPT_ENTRY_SIZE
        or size_of_part_entry > MAX_GPT_ENTRY_SIZE
    ):
        raise ImageAuditError(
            f"GPT size_of_partition_entry out of safe bounds: {size_of_part_entry}."
        )

    entries_off = part_entry_lba * sector_size
    entries_total = num_part_entries * size_of_part_entry
    if entries_off + entries_total > len(buf):
        raise ImageAuditError(
            f"GPT partition array (offset={entries_off}, size={entries_total}) exceeds scanned prefix "
            f"({len(buf)} bytes)."
        )

    entries_raw = buf[entries_off : entries_off + entries_total]
    calc_entries_crc = zlib.crc32(entries_raw) & 0xFFFFFFFF
    entries_crc_ok = calc_entries_crc == part_array_crc32

    partitions: list[GPTPartition] = []
    zero_guid = b"\x00" * 16
    for idx in range(num_part_entries):
        e_off = idx * size_of_part_entry
        entry = entries_raw[e_off : e_off + size_of_part_entry]
        type_raw = entry[0:16]
        if type_raw == zero_guid:
            continue
        uniq_raw = entry[16:32]
        first_lba, last_lba, attrs = struct.unpack_from("<QQQ", entry, 32)
        name_raw = entry[56:128]
        name = name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        size_bytes = (
            max(0, (last_lba - first_lba + 1) * sector_size)
            if last_lba >= first_lba
            else 0
        )
        partitions.append(
            GPTPartition(
                index=idx + 1,
                name=name,
                type_guid=_format_guid(type_raw),
                unique_guid=_format_guid(uniq_raw),
                first_lba=first_lba,
                last_lba=last_lba,
                size_bytes=size_bytes,
                attributes=attrs,
            )
        )

    layout = _classify_layout(partitions)
    gaps: list[str] = []
    warnings: list[str] = []

    if not protective_mbr_ok:
        warnings.append(
            "Protective MBR (0xEE partition / 0x55AA signature) missing or non-standard."
        )
    if not hdr_crc_ok:
        gaps.append(
            f"GPT header CRC32 mismatch (header=0x{hdr_crc32:08x}, computed=0x{calc_hdr_crc:08x}): "
            "image header is corrupted or truncated."
        )
    if not entries_crc_ok:
        gaps.append(
            f"GPT partition array CRC32 mismatch (header=0x{part_array_crc32:08x}, "
            f"computed=0x{calc_entries_crc:08x}): partition table is corrupted."
        )

    if layout == "steamos_recovery_or_ab":
        gaps.append(
            "SteamOS UEFI/U-Boot GPT A/B recovery layout cannot be flashed directly onto a standard "
            "PICO 4 (Qualcomm ABL Android boot flow; target unit boot/partition state must be verified separately)."
        )
        gaps.append(
            "Steam Frame recovery images embed SM8650 kernel/firmware (linux-*-deckard, deckard-uboot, "
            "deckard-fpga) and EULA/SSA-restricted Valve binaries; inspect offline for compatibility only."
        )
        if sector_size == 512:
            warnings.append(
                "Image uses 512-byte logical sectors (USB recovery drive format); Qualcomm UFS LUNs "
                "commonly use 4096-byte logical sectors (verify actual target unit geometry via authorized probe)."
            )
    elif layout == "android_ab_ufs":
        warnings.append(
            "Detected Android A/B partition layout (boot_a/boot_b/super). Standard SteamOS RAUC/EFI "
            "slots (esp/rootfs-A/rootfs-B/var-A/var-B/home) are not present."
        )
    else:
        warnings.append(
            "Unrecognized GPT partition layout; verify whether this is a Steam Frame recovery image "
            "or a custom staging disk."
        )

    if any(p.type_guid == ESP_TYPE_GUID for p in partitions):
        warnings.append(
            "Image contains an EFI System Partition (UEFI boot flow). Qualcomm ABL boots Android "
            "boot.img rather than UEFI unless an unlocked chainloaded U-Boot/UEFI stage is brought up."
        )

    return ImageAuditReport(
        source=str(path),
        compressed_bz2=is_bz2,
        bytes_scanned=len(buf),
        sector_size=sector_size,
        protective_mbr_valid=protective_mbr_ok,
        gpt_header_crc32_valid=hdr_crc_ok,
        gpt_entries_crc32_valid=entries_crc_ok,
        disk_guid=_format_guid(disk_guid_raw),
        partition_count=len(partitions),
        partitions=partitions,
        layout_classification=layout,
        direct_flash_supported_on_pico4=False,
        compatibility_gaps=gaps,
        warnings=warnings,
    )
