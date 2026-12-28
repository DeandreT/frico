# SPDX-License-Identifier: MIT
"""Verify five saved Phoenix images offline against three independent SHA-256 pins."""

import argparse
from hashlib import sha256
from pathlib import Path
import re
import sys

from continuity import _contents, _exact, _layout, _regular
import preserve
from receive import _private


def verify(
    images: Path,
    preserved: Path,
    *,
    installed_sha256: str,
    manifest_sha256: str,
    geometry_sha256: str,
) -> None:
    for pin in (installed_sha256, manifest_sha256, geometry_sha256):
        if not re.fullmatch("[0-9a-f]{64}", pin):
            raise ValueError("expected lowercase SHA-256")
    _private(images)
    _private(preserved)
    path = images / "geometry.txt"
    size = path.lstat().st_size
    if not 0 < size <= 65536:
        raise ValueError("invalid geometry length")
    with _regular(path, size) as source:
        geometry = source.read(size + 1)
    if len(geometry) != size or sha256(geometry).hexdigest() != geometry_sha256:
        raise ValueError("original geometry mismatch")
    _exact(preserved / "geometry.txt", geometry, geometry_sha256)
    lengths, disks = _layout(geometry)
    if len(disks) != 6 or lengths["userdata"] != preserve.CAPACITY:
        raise ValueError("expected complete standard Phoenix geometry")
    _contents(
        images, preserved, lengths, geometry_sha256, installed_sha256, manifest_sha256
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--preserved", type=Path, required=True)
    for name in ("installed", "manifest", "geometry"):
        parser.add_argument(f"--{name}-sha256", required=True, metavar="HEX")
    args, extra = parser.parse_known_args(argv)
    if extra:
        parser.error("unexpected arguments")
    try:
        verify(**vars(args))
    except (OSError, ValueError, RuntimeError):
        print(
            "Backup verification failed. Check private files and independent pins.",
            file=sys.stderr,
        )
        return 1
    print(
        "Verified five saved images, both manifests and exact geometry. File contents only."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
