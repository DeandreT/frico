# SPDX-License-Identifier: MIT
"""Offline, strictly read-only OS/kernel/DTB/GPT artifact inspector (pure Python)."""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import uuid
import zlib
from pathlib import Path
from typing import Any, Final

from .sanitize import sanitize_text

SCHEMA_VERSION: Final[str] = "frico.image_inspect.v1"
MAX_HEADER_READ_BYTES: Final[int] = 1024 * 1024  # 1 MiB bounded read for headers/tables
DEFAULT_MAX_HASH_BYTES: Final[int] = 64 * 1024 * 1024  # 64 MiB auto-hash ceiling

# Well-known GPT Partition Type GUIDs (RFC / UEFI / Discoverable Partitions Spec).
KNOWN_GPT_TYPE_GUIDS: Final[dict[str, str]] = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System Partition",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux Filesystem Data",
    "b921b045-1df0-41c3-af44-4c6f280d3fae": "Linux Root (ARM64 / AArch64)",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709": "Linux Root (x86-64)",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux Swap",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux /home",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
}

_ARM64_PAGE_SIZES: Final[dict[int, str]] = {
    0: "unspecified",
    1: "4K",
    2: "16K",
    3: "64K",
}

_FDT_MAGIC: Final[int] = 0xD00DFEED
_FDT_BEGIN_NODE: Final[int] = 1
_FDT_END_NODE: Final[int] = 2
_FDT_PROP: Final[int] = 3
_FDT_NOP: Final[int] = 4
_FDT_END: Final[int] = 9


class ImageInspectionError(ValueError):
    """Raised when a local artifact cannot be safely inspected."""


def _compute_sha256_bounded(path: Path, size: int, *, full_hash: bool) -> dict[str, Any]:
    if not full_hash and size > DEFAULT_MAX_HASH_BYTES:
        return {
            "computed": False,
            "sha256": None,
            "reason": (
                f"File size ({size} bytes) exceeds default {DEFAULT_MAX_HASH_BYTES} byte auto-hash cap; "
                "pass --full-hash to hash large images."
            ),
        }
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return {
        "computed": True,
        "sha256": digest.hexdigest(),
        "reason": None,
    }


def _page_align(size: int, page_size: int) -> int:
    if size <= 0:
        return 0
    return ((size + page_size - 1) // page_size) * page_size


def _parse_arm64_kernel_image(head: bytes, file_size: int) -> dict[str, Any] | None:
    """Inspect Linux ARM64 Image header per Documentation/arch/arm64/booting.rst.

    Per upstream Linux ARM64 booting specification, `image_size` is the effective
    in-memory footprint (including zero-initialized `.bss`) that the bootloader must
    keep free from the start of the image; on-disk `Image` files are normally smaller
    than `image_size` and are NOT treated as truncated solely for that reason.
    """
    if len(head) < 64:
        return None
    if head[0x38:0x3C] != b"ARM\x64":
        return None
    text_offset, image_size, flags = struct.unpack_from("<QQQ", head, 0x08)
    endian = "big" if (flags & 1) else "little"
    page_size_code = (flags >> 1) & 0x3
    warnings: list[str] = []
    if endian != "little":
        warnings.append(
            "Kernel image flags specify big-endian; Steam Frame OS and PICO 4 require ARM64 Little Endian."
        )
    if (flags >> 4) != 0:
        warnings.append(
            "Kernel image header sets reserved flag bits (bits 4-63) contrary to Linux ARM64 booting.rst."
        )
    return {
        "format": "linux_arm64_image",
        "architecture": "arm64",
        "endianness": endian,
        "page_size_hint": _ARM64_PAGE_SIZES.get(page_size_code, "unknown"),
        "text_offset": text_offset,
        "declared_image_size": image_size,
        "image_size_semantics": "effective_memory_footprint",
        "compatible_with_arm64_le": endian == "little",
        "warnings": warnings,
    }


def _parse_android_boot_image(head: bytes, file_size: int) -> dict[str, Any] | None:
    """Inspect Android boot image header (v0-v4) read-only per AOSP bootimg.h."""
    if len(head) < 8 or head[:8] != b"ANDROID!":
        return None
    if len(head) < 44:
        return {
            "format": "android_boot_image",
            "header_version": None,
            "kernel_size": None,
            "ramdisk_size": None,
            "page_size": None,
            "expected_aligned_size": None,
            "warnings": [
                f"Android boot image header is truncated ({file_size} bytes; need at least 44 bytes to read header_version)."
            ],
        }

    kernel_size = struct.unpack_from("<I", head, 8)[0]
    header_version = struct.unpack_from("<I", head, 40)[0]
    warnings: list[str] = []
    ramdisk_size: int | None = None
    page_size: int | None = None
    header_size: int | None = None
    expected_aligned_size: int | None = None
    extra_fields: dict[str, Any] = {}

    if header_version in (0, 1, 2):
        min_struct_size = {0: 1632, 1: 1648, 2: 1660}[header_version]
        ramdisk_size = struct.unpack_from("<I", head, 16)[0]
        second_size = struct.unpack_from("<I", head, 24)[0]
        page_size = struct.unpack_from("<I", head, 36)[0]
        recovery_dtbo_size = 0
        recovery_dtbo_offset = 0
        dtb_size = 0
        header_truncated = len(head) < min_struct_size

        if header_truncated:
            warnings.append(
                f"Android boot v{header_version} header is truncated ({file_size} bytes < {min_struct_size}-byte header)."
            )
        else:
            if header_version >= 1:
                recovery_dtbo_size = struct.unpack_from("<I", head, 1632)[0]
                recovery_dtbo_offset = struct.unpack_from("<Q", head, 1636)[0]
                header_size = struct.unpack_from("<I", head, 1644)[0]
                if header_size != 0 and header_size < min_struct_size:
                    warnings.append(
                        f"Android boot v{header_version} header_size ({header_size}) is smaller than expected ({min_struct_size})."
                    )
            if header_version == 2:
                dtb_size = struct.unpack_from("<I", head, 1648)[0]

        page_size_valid = (
            page_size >= min_struct_size and (page_size & (page_size - 1)) == 0
        )
        if page_size == 0 or (page_size & (page_size - 1)) != 0:
            warnings.append(
                f"Invalid Android boot page_size ({page_size}); expected a power of two >= {min_struct_size}."
            )
        elif page_size < min_struct_size:
            warnings.append(
                f"Android boot page_size ({page_size}) is smaller than v{header_version} header struct ({min_struct_size} bytes)."
            )

        sections = [kernel_size, ramdisk_size, second_size]
        extra_fields["second_size"] = second_size
        if header_version >= 1:
            sections.append(recovery_dtbo_size)
            extra_fields["recovery_dtbo_size"] = recovery_dtbo_size
            if recovery_dtbo_size > 0 and recovery_dtbo_offset > 0:
                if page_size_valid and recovery_dtbo_offset % page_size != 0:
                    warnings.append(
                        f"Android boot v{header_version} recovery_dtbo_offset ({recovery_dtbo_offset}) is not aligned to page_size ({page_size})."
                    )
                if recovery_dtbo_offset + recovery_dtbo_size > file_size:
                    warnings.append(
                        f"Android boot v{header_version} recovery_dtbo range exceeds file size ({file_size} bytes)."
                    )
        if header_version == 2:
            sections.append(dtb_size)
            extra_fields["dtb_size"] = dtb_size
        if header_size is not None:
            extra_fields["header_size"] = header_size

    elif header_version in (3, 4):
        min_struct_size = {3: 1580, 4: 1584}[header_version]
        # Per AOSP boot_img_hdr_v3/v4: ramdisk_size is at byte 12, os_version at byte 16, header_size at byte 20.
        ramdisk_size = struct.unpack_from("<I", head, 12)[0]
        header_size = struct.unpack_from("<I", head, 20)[0]
        page_size = 4096
        page_size_valid = True
        signature_size = 0
        header_truncated = len(head) < min_struct_size

        if header_truncated:
            warnings.append(
                f"Android boot v{header_version} header is truncated ({file_size} bytes < {min_struct_size}-byte header)."
            )
        else:
            if header_size != 0 and header_size < min_struct_size:
                warnings.append(
                    f"Android boot v{header_version} header_size ({header_size}) is smaller than expected ({min_struct_size})."
                )
            if header_version == 4:
                signature_size = struct.unpack_from("<I", head, 1580)[0]

        sections = [kernel_size, ramdisk_size]
        extra_fields["header_size"] = header_size
        if header_version == 4:
            sections.append(signature_size)
            extra_fields["signature_size"] = signature_size
    else:
        warnings.append(f"Unrecognized Android boot header_version={header_version}.")
        return {
            "format": "android_boot_image",
            "header_version": header_version,
            "kernel_size": kernel_size,
            "ramdisk_size": None,
            "page_size": None,
            "expected_aligned_size": None,
            "warnings": warnings,
        }

    if page_size_valid and page_size is not None:
        offset = page_size  # 1 page reserved for boot header
        last_unpadded_end = min_struct_size
        for sec_size in sections:
            if sec_size > 0:
                last_unpadded_end = offset + sec_size
                offset += _page_align(sec_size, page_size)
        expected_aligned_size = offset

        if not header_truncated or last_unpadded_end > min_struct_size:
            if file_size < last_unpadded_end:
                warnings.append(
                    f"Android boot v{header_version} image appears truncated: file size ({file_size} bytes) "
                    f"is smaller than minimum payload end ({last_unpadded_end} bytes; "
                    f"{expected_aligned_size} bytes page-aligned)."
                )
            elif file_size < expected_aligned_size:
                warnings.append(
                    f"Android boot v{header_version} image is not padded to {page_size}-byte page alignment "
                    f"(file size {file_size} bytes < {expected_aligned_size} bytes aligned)."
                )
    else:
        unaligned_min = min_struct_size + sum(sections)
        if not header_truncated and file_size < unaligned_min:
            warnings.append(
                f"Android boot v{header_version} declared sections ({unaligned_min} bytes minimum) "
                f"exceed file size ({file_size} bytes); image appears truncated."
            )

    result: dict[str, Any] = {
        "format": "android_boot_image",
        "header_version": header_version,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "page_size": page_size,
        "expected_aligned_size": expected_aligned_size,
        **extra_fields,
        "warnings": warnings,
    }
    return result


def _parse_fdt_blob(data: bytes, file_size: int) -> dict[str, Any] | None:
    """Inspect a Flattened Device Tree (.dtb) header and root compatible/model props."""
    if len(data) < 40:
        return None
    magic, totalsize, off_struct, off_strings, _off_rsv, version, last_comp = struct.unpack_from(
        ">IIIIIII", data, 0
    )
    if magic != _FDT_MAGIC:
        return None

    size_struct = struct.unpack_from(">I", data, 36)[0]
    size_strings = struct.unpack_from(">I", data, 32)[0]
    warnings: list[str] = []

    if totalsize > file_size:
        warnings.append(f"FDT totalsize ({totalsize}) exceeds file size ({file_size}); DTB may be truncated.")
    if (
        off_struct < 40
        or off_strings < 40
        or off_struct + size_struct > len(data)
        or off_strings + size_strings > len(data)
    ):
        warnings.append("FDT struct/strings block has invalid or out-of-bounds offsets; partial parse only.")
        return {
            "format": "flattened_device_tree",
            "version": version,
            "last_compatible_version": last_comp,
            "totalsize": totalsize,
            "root_model": None,
            "root_compatible": [],
            "warnings": warnings,
        }

    # Walk only top-level root node properties (bounded, safe against malformed offsets).
    root_model: str | None = None
    root_compatible: list[str] = []
    pos = off_struct
    end = off_struct + size_struct
    depth = 0
    steps = 0

    while pos + 4 <= end and steps < 512:
        steps += 1
        token = struct.unpack_from(">I", data, pos)[0]
        pos += 4
        if token == _FDT_NOP:
            continue
        if token == _FDT_END:
            break
        if token == _FDT_BEGIN_NODE:
            nul = data.find(b"\x00", pos, end)
            if nul == -1:
                warnings.append("Unterminated FDT node name encountered.")
                break
            pos = ((nul + 1) + 3) & ~3
            depth += 1
            if depth > 1:
                break  # Only inspect root node properties.
        elif token == _FDT_END_NODE:
            depth -= 1
            if depth <= 0:
                break
        elif token == _FDT_PROP:
            if pos + 8 > end:
                warnings.append("Truncated FDT property header.")
                break
            prop_len, name_off = struct.unpack_from(">II", data, pos)
            pos += 8
            val_end = pos + prop_len
            if val_end > end:
                warnings.append("FDT property extends past struct block.")
                break
            name_start = off_strings + name_off
            name_nul = data.find(b"\x00", name_start, off_strings + size_strings)
            if depth == 1 and name_nul != -1:
                prop_name = data[name_start:name_nul].decode("ascii", errors="replace")
                raw_val = data[pos:val_end]
                if prop_name == "model":
                    root_model = sanitize_text(
                        raw_val.rstrip(b"\x00").decode("utf-8", errors="replace"),
                        max_len=120,
                    )
                elif prop_name == "compatible":
                    root_compatible = [
                        sanitize_text(item.decode("utf-8", errors="replace"), max_len=96)
                        for item in raw_val.split(b"\x00")
                        if item
                    ][:12]
            pos = (val_end + 3) & ~3
        else:
            warnings.append(f"Unknown FDT token {token} encountered.")
            break

    return {
        "format": "flattened_device_tree",
        "version": version,
        "last_compatible_version": last_comp,
        "totalsize": totalsize,
        "root_model": root_model,
        "root_compatible": root_compatible,
        "warnings": warnings,
    }


def _parse_gpt_image(path: Path, file_size: int) -> dict[str, Any] | None:
    """Inspect a GPT disk image (512-byte or 4096-byte LBA sectors) with CRC32 verification."""
    with path.open("rb") as fh:
        for lba_size in (512, 4096):
            if file_size < lba_size * 2:
                continue
            fh.seek(lba_size)
            hdr = fh.read(92)
            if len(hdr) < 92 or hdr[:8] != b"EFI PART":
                continue

            (
                _sig,
                revision,
                header_size,
                header_crc32,
                _reserved,
                current_lba,
                backup_lba,
                first_usable_lba,
                last_usable_lba,
                disk_guid_raw,
                part_entry_lba,
                num_part_entries,
                part_entry_size,
                part_array_crc32,
            ) = struct.unpack("<8sIIIIQQQQ16sQIII", hdr)

            warnings: list[str] = []
            if header_size < 92 or header_size > lba_size:
                warnings.append(f"Invalid GPT header_size ({header_size}) for LBA size {lba_size}.")
                header_crc_ok = False
            else:
                fh.seek(lba_size)
                full_hdr = bytearray(fh.read(header_size))
                full_hdr[16:20] = b"\x00\x00\x00\x00"
                computed_hdr_crc = zlib.crc32(full_hdr) & 0xFFFFFFFF
                header_crc_ok = computed_hdr_crc == header_crc32
                if not header_crc_ok:
                    warnings.append(
                        f"GPT header CRC32 mismatch (header=0x{header_crc32:08x}, computed=0x{computed_hdr_crc:08x})."
                    )

            entries_total_bytes = num_part_entries * part_entry_size
            array_offset = part_entry_lba * lba_size
            partitions: list[dict[str, Any]] = []
            array_crc_ok: bool | None = None

            if (
                part_entry_lba < 2
                or part_entry_size < 128
                or num_part_entries > 4096
                or entries_total_bytes > MAX_HEADER_READ_BYTES
                or array_offset + entries_total_bytes > file_size
            ):
                warnings.append(
                    "GPT partition entry array is out of bounds or exceeds safe inspection cap."
                )
            else:
                fh.seek(array_offset)
                raw_entries = fh.read(entries_total_bytes)
                computed_array_crc = zlib.crc32(raw_entries) & 0xFFFFFFFF
                array_crc_ok = computed_array_crc == part_array_crc32
                if not array_crc_ok:
                    warnings.append(
                        f"GPT partition array CRC32 mismatch (header=0x{part_array_crc32:08x}, computed=0x{computed_array_crc:08x})."
                    )

                for idx in range(num_part_entries):
                    entry = raw_entries[idx * part_entry_size : (idx + 1) * part_entry_size]
                    type_guid_raw = entry[0:16]
                    if type_guid_raw == b"\x00" * 16:
                        continue
                    type_guid = str(uuid.UUID(bytes_le=type_guid_raw))
                    first_lba, last_lba, attrs = struct.unpack_from("<QQQ", entry, 32)
                    raw_name = entry[56:128]
                    name_decoded = raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
                    size_bytes = (
                        (last_lba - first_lba + 1) * lba_size if last_lba >= first_lba else 0
                    )
                    partitions.append(
                        {
                            "index": idx + 1,
                            "name": sanitize_text(name_decoded, max_len=72),
                            "type_guid": type_guid,
                            "type_label": KNOWN_GPT_TYPE_GUIDS.get(type_guid, "Other / Custom"),
                            "first_lba": first_lba,
                            "last_lba": last_lba,
                            "size_bytes": size_bytes,
                            "attributes": attrs,
                        }
                    )

            has_arm64_root = any(
                p["type_guid"] == "b921b045-1df0-41c3-af44-4c6f280d3fae" for p in partitions
            )
            has_x86_64_root = any(
                p["type_guid"] == "4f68bce3-e8cd-4db1-96e7-fbcaf984b709" for p in partitions
            )
            if has_x86_64_root and not has_arm64_root:
                warnings.append(
                    "Detected x86-64 Linux root partition GUID without an ARM64 root GUID — "
                    "verify this is a Steam Frame ARM64 image rather than an x86-64 Steam Deck image."
                )

            return {
                "format": "gpt_disk_image",
                "lba_size": lba_size,
                "gpt_revision": f"0x{revision:08x}",
                "disk_guid": str(uuid.UUID(bytes_le=disk_guid_raw)),
                "current_lba": current_lba,
                "backup_lba": backup_lba,
                "first_usable_lba": first_usable_lba,
                "last_usable_lba": last_usable_lba,
                "header_crc32_valid": header_crc_ok,
                "partition_array_crc32_valid": array_crc_ok,
                "partition_count": len(partitions),
                "has_arm64_root_guid": has_arm64_root,
                "has_x86_64_root_guid": has_x86_64_root,
                "partitions": partitions,
                "warnings": warnings,
            }
    return None


def inspect_local_artifact(artifact_path: str | Path, *, full_hash: bool = False) -> dict[str, Any]:
    """Read-only offline inspection of a local OS image, kernel Image, DTB, or boot.img."""
    path = Path(artifact_path)
    if not path.exists():
        raise ImageInspectionError(f"Artifact path does not exist: {path.name}")

    try:
        st = path.stat()
    except OSError as exc:
        raise ImageInspectionError(f"Cannot stat artifact path: {exc.strerror}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise ImageInspectionError(
            "Refusing to inspect non-regular file (block devices, character devices, FIFOs, "
            "and directories are blocked for safety)."
        )

    file_size = st.st_size
    if file_size == 0:
        raise ImageInspectionError("Artifact file is empty (0 bytes).")

    with path.open("rb") as fh:
        head = fh.read(min(file_size, MAX_HEADER_READ_BYTES))

    detected: dict[str, Any] | None = (
        _parse_gpt_image(path, file_size)
        or _parse_arm64_kernel_image(head, file_size)
        or _parse_fdt_blob(head, file_size)
        or _parse_android_boot_image(head, file_size)
    )

    if detected is None:
        detected = {
            "format": "unknown_or_compressed",
            "warnings": [
                "Unrecognized uncompressed header (if this is a .bz2/.xz/.zst/.img.gz recovery archive, "
                "decompress locally into a working directory before GPT/header inspection)."
            ],
        }

    hash_info = _compute_sha256_bounded(path, file_size, full_hash=full_hash)

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact_name": sanitize_text(path.name, max_len=128),
        "file_size_bytes": file_size,
        "hash": hash_info,
        "inspection": detected,
        "licensing_notice": (
            "Offline local inspection only. Do not redistribute proprietary Valve Steam Frame OS "
            "recovery images, Steam Client/SteamVR binaries, or PICO/Qualcomm firmware blobs."
        ),
    }
