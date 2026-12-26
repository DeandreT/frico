# SPDX-License-Identifier: MIT
"""Compare a Phoenix v2 temporary image with an OEM recovery reference, read-only."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys
import zlib

PAGE = 4096
MIB = 1 << 20


def aligned(size: int) -> int:
    return (size + PAGE - 1) & -PAGE


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Body:
    kernel: bytes
    ramdisk: bytes
    overlay: bytes
    dtb: bytes

    def offsets(self) -> dict[str, int]:
        ramdisk = PAGE + aligned(len(self.kernel))
        overlay = ramdisk + aligned(len(self.ramdisk))
        dtb = overlay + aligned(len(self.overlay))
        return {
            "kernel": PAGE,
            "ramdisk": ramdisk,
            "recovery_dtbo": overlay if self.overlay else 0,
            "dtb": dtb,
            "end": dtb + aligned(len(self.dtb)),
        }


def parse(data: bytes, *, recovery: bool) -> Body:
    require(len(data) >= PAGE and data[:8] == b"ANDROID!", "missing Android header")
    k, ka, r, ra, second, _, tags, page, version = struct.unpack_from("<9I", data, 8)
    o, offset, header, d, da = struct.unpack_from("<IQIIQ", data, 1632)
    require(
        (ka, ra, second, tags, page, version, header, da)
        == (0x8000, 0x1000000, 0, 0x100, PAGE, 2, 1660, 0x1F00000),
        "expected Phoenix Android v2 header fields",
    )
    require(k > 0 and r > 0 and d > 0 and bool(o) == recovery, "wrong section set")
    require(
        offset == (PAGE + aligned(k) + aligned(r) if recovery else 0),
        "recovery_dtbo offset disagrees with aligned sections",
    )
    if not recovery:
        require(
            b"\0" in data[64:576] and not any(data[608:1632]),
            "candidate command line exceeds first field",
        )
    # Android v2 covers each section followed by its LE size, including empty ones.
    legacy = hashlib.sha1(usedforsecurity=False)
    pos = PAGE
    sections: list[bytes] = []
    for size in (k, r, second, o, d):
        require(pos + aligned(size) <= len(data), "truncated section or padding")
        part = data[pos : pos + size]
        legacy.update(part)
        legacy.update(struct.pack("<I", size))
        sections.append(part)
        pos += aligned(size)
    require(data[576:596] == legacy.digest(), "Android v2 ID mismatch")
    require(recovery or pos == len(data), "unexpected candidate trailer")
    kernel, ramdisk, _, overlay, dtb = sections
    require(
        ramdisk.startswith(b"\x1f\x8b") and dtb.startswith(b"\xd0\r\xfe\xed"),
        "invalid ramdisk or DTB magic",
    )
    return Body(kernel, ramdisk, overlay, dtb)


def compare(reference: bytes, candidate: bytes) -> dict[str, object]:
    stock = parse(reference, recovery=True)
    media = parse(candidate, recovery=False)
    table = stock.overlay
    require(len(table) >= 32, "short recovery DT table")
    magic, length, header, stride, count, start = struct.unpack_from(">6I", table)
    require(
        magic == 0xD7B7AB1E
        and length == len(table)
        and 32 <= header <= start
        and stride >= 32
        and count > 0
        and start + count * stride <= length,
        "invalid recovery DT table",
    )
    for i in range(count):
        size, offset = struct.unpack_from(">II", table, start + i * stride)
        require(
            offset >= start + count * stride
            and size >= 40
            and offset + size <= length
            and table[offset : offset + 4] == b"\xd0\r\xfe\xed",
            "invalid recovery DT entry",
        )
    footer = len(reference) - 64
    signature, major, _, original, vbmeta, size = struct.unpack_from(
        ">4sIIQQQ", reference, footer
    )
    require(
        signature == b"AVBf"
        and major == 1
        and original == stock.offsets()["end"]
        and original <= vbmeta
        and size >= 256
        and vbmeta + size <= footer
        and reference[vbmeta : vbmeta + 4] == b"AVB0",
        "inconsistent recovery AVB geometry",
    )
    # Check the decoded ARM64 header independently of the v2 address fields.
    image = media.kernel
    compressed = image.startswith(b"\x1f\x8b")
    if compressed:
        decoder = zlib.decompressobj(31)
        image = decoder.decompress(image, 256 * MIB + 1)
        require(
            decoder.eof and not decoder.unused_data and len(image) <= 256 * MIB,
            "expected one bounded gzip Image",
        )
    require(len(image) >= 64 and image[56:60] == b"ARMd", "missing ARM64 Image header")
    text, footprint = struct.unpack_from("<QQ", image, 8)
    require(footprint >= len(image), "invalid ARM64 footprint")
    proposed = Body(media.kernel, media.ramdisk, table, media.dtb).offsets()
    end = proposed["end"]
    return {
        "reference_bytes": len(reference),
        "reference_offsets": stock.offsets(),
        "reference_vbmeta_offset": vbmeta,
        "reference_vbmeta_bytes": size,
        "recovery_dtbo_bytes": length,
        "recovery_dtbo_entries": count,
        "candidate_bytes": len(candidate),
        "candidate_kernel_gzip": compressed,
        "decoded_image_sha256": hashlib.sha256(image).hexdigest(),
        "decoded_image_bytes": len(image),
        "text_offset": text,
        "image_size": footprint,
        "candidate_offsets": media.offsets(),
        "projected_offsets": proposed,
        "bytes_before_original_vbmeta": vbmeta - end,
        "bytes_before_reference_end": len(reference) - end,
        "bytes_after_reserving_metadata_pages": len(reference)
        - end
        - aligned(size)
        - PAGE,
        "signature_verified": False,
        "loader_acceptance": "unknown",
    }


def read(path: Path) -> bytes:
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_size <= 256 * MIB,
        "expected regular file up to 256 MiB",
    )
    return path.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(compare(read(args.recovery), read(args.candidate)), indent=2))
    except (OSError, ValueError, zlib.error) as exc:
        print(f"recovery fit: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
