# SPDX-License-Identifier: MIT
"""Validate an isolated Xvfb root capture using the original DXVK pixel checks."""

import argparse
import base64
import gzip
import io
from pathlib import Path
import struct

from frico_vm import guest_wine_d3d9, guest_wine_d3d11


def rgba(frame: bytes) -> bytes:
    """Accept the fixture's XWD v7 little-endian 24-bit TrueColor ZPixmap."""
    header = struct.unpack_from(">25I", frame)
    start = header[0] + 12 * header[19]
    if (
        header[0] < 100
        or header[1:8] != (7, 2, 24, 320, 240, 0, 0)
        or header[11:17] != (32, 1280, 4, 0xFF0000, 0xFF00, 0xFF)
        or len(frame) != start + 320 * 240 * 4
    ):
        raise ValueError("unexpected XWD layout")
    pixels = bytearray(frame[start:])
    pixels[0::4], pixels[2::4] = pixels[2::4], pixels[0::4]
    pixels[3::4] = b"\xff" * (320 * 240)
    return bytes(pixels)


def captured(console: bytes) -> bytes:
    start, end = b"FRICO_XWD_BEGIN\n", b"\nFRICO_XWD_END"
    log = console.replace(b"\r", b"")
    if log.count(start) != 1 or log.count(end) != 1:
        raise ValueError("expected one complete capture")
    encoded = log.split(start)[1].split(end)[0].replace(b"\n", b"")
    compressed = base64.b64decode(encoded, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        return rgba(stream.read(1 << 20))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path)
    parser.add_argument("challenge", type=Path)
    parser.add_argument("--d3d11", action="store_true")
    args = parser.parse_args()
    probe = guest_wine_d3d11 if args.d3d11 else guest_wine_d3d9
    probe.check_pixels(captured(args.console.read_bytes()), args.challenge.read_bytes())
    print(
        "D3D11 shader pixels passed" if args.d3d11 else "D3D9 depth and colors passed"
    )
