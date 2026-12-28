# SPDX-License-Identifier: MIT
"""Compare a finished, uncompressed guest initrd with its two closed inputs."""

import argparse
import gzip
from pathlib import Path
import stat
from typing import BinaryIO


def compare(source: BinaryIO | gzip.GzipFile, image: BinaryIO, label: str) -> None:
    while chunk := source.read(262144):
        if image.read(len(chunk)) != chunk:
            raise ValueError(f"{label} differs")


def inventory(image: BinaryIO) -> dict[str, int]:
    modes = {}
    while True:
        header = image.read(110)
        if header[:6] != b"070701" or len(header) != 110:
            raise ValueError("missing newc header")
        mode = int(header[14:22], 16)
        size = int(header[54:62], 16)
        length = int(header[94:102], 16)
        if not 1 <= length <= 4096:
            raise ValueError("invalid member name length")
        raw = image.read(length)
        if not raw.endswith(b"\0") or b"\0" in raw[:-1]:
            raise ValueError("invalid member name")
        name = raw[:-1].decode()
        image.seek((-image.tell() % 4) + size + (-size % 4), 1)
        if name == "TRAILER!!!":
            if size:
                raise ValueError("invalid trailer")
            return modes
        if name in modes or name.startswith("/") or ".." in name.split("/"):
            raise ValueError("unexpected member path")
        modes[name] = mode


def verify(
    base: Path, guest: Path, final: Path
) -> tuple[dict[str, int], dict[str, int]]:
    with final.open("rb") as image:
        with gzip.open(base, "rb") as source:
            compare(source, image, "base")
        boundary = image.tell()
        padding = -boundary % 512
        if image.read(padding) != bytes(padding):
            raise ValueError("alignment differs")
        with guest.open("rb") as source:
            compare(source, image, "guest")
        if image.read(1):
            raise ValueError("unexpected trailing data")
        image.seek(0)
        first = inventory(image)
        if image.tell() != boundary:
            raise ValueError("invalid base trailer offset")
        image.seek(padding, 1)
        second = inventory(image)
        if image.tell() > final.stat().st_size or any(image.read()):
            raise ValueError("invalid guest trailer padding")
    for files, names in (
        (first, ("init",)),
        (second, ("guest-start", "busybox")),
    ):
        for name in names:
            if files.get(name) != stat.S_IFREG | 0o755:
                raise ValueError(f"missing or wrong mode: {name}")
    if "init" in second:
        raise ValueError("guest replaced init")
    return first, second


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("base", "guest", "final"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    for label, entries in zip(
        ("base", "guest"), verify(args.base, args.guest, args.final), strict=True
    ):
        for path, mode in entries.items():
            print(label, f"{mode:06o}", path)
