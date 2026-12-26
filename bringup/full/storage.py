# SPDX-License-Identifier: MIT
"""Prepare a fresh ext4 partition image for the persistent Frame profile."""

import hashlib
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import uuid


def verity_digest(image: Path) -> str:
    """Linux fs-verity v1, SHA-256, no salt, 4 KiB blocks (aligned input)."""
    block = 4096
    size = image.stat().st_size
    if not 0 < size <= 6 << 30 or size % block:
        raise ValueError("expected aligned Frame filesystem")
    level = bytearray()
    with image.open("rb") as source:
        while data := source.read(block):
            level.extend(hashlib.sha256(data).digest())
    if len(level) != size // block * 32:
        raise ValueError("incomplete Frame filesystem")
    while len(level) > 32:
        level.extend(bytes(-len(level) % block))
        level = bytearray(
            b"".join(
                hashlib.sha256(level[i : i + block]).digest()
                for i in range(0, len(level), block)
            )
        )
    descriptor = struct.pack("<BBB5xQ32s208x", 1, 1, 12, size, level)
    return hashlib.sha256(descriptor).hexdigest()


def reuse(root: Path, spec: Path) -> bytes:
    """Rebuild boot media for an existing volume without accessing that volume."""
    data = spec.read_bytes()
    identity, measurement = data.decode("ascii").splitlines()
    if uuid.UUID(identity).hex != identity or measurement != verity_digest(root):
        raise ValueError("state specification does not match Frame root")
    return f"{identity}\n{measurement}\n".encode("ascii")


def prepare(root: Path, output: Path, gib: int, expected: str) -> bytes:
    """Write only a new regular file, never a partition or existing image."""
    size = root.stat().st_size
    if not stat.S_ISREG(root.lstat().st_mode) or not 0 < size <= 6 << 30:
        raise ValueError("expected regular Frame filesystem image")
    if not 1 <= gib <= 1024 or gib << 30 < size + (1 << 30):
        raise ValueError("allow at least one GiB beyond the root for state")
    identity = uuid.uuid4()
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        stage = Path(tmp)
        content = stage / "content"
        content.mkdir()
        image = content / "frame.btrfs"
        subprocess.run(["cp", "--reflink=auto", "--", root, image], check=True)
        image.chmod(0o400)
        with image.open("rb") as src:
            src.seek(65536 + 64)
            if src.read(8) != b"_BHRfS_M":
                raise ValueError("expected whole Btrfs filesystem")
            src.seek(0)
            if hashlib.file_digest(src, "sha256").hexdigest() != expected:
                raise ValueError("root changed during staging")
        measurement = verity_digest(image)
        disk = stage / "state.ext4"
        with disk.open("xb") as f:
            disk.chmod(0o600)
            f.truncate(gib << 30)
        subprocess.run(
            [
                "mkfs.ext4",
                "-q",
                "-b",
                "4096",
                "-O",
                "verity",
                "-E",
                "root_owner=0:0",
                "-U",
                str(identity),
                "-L",
                "frico-state",
                "-d",
                content,
                disk,
            ],
            check=True,
        )
        (output / "state.ext4").hardlink_to(disk)
    return f"{identity.hex}\n{measurement}\n".encode("ascii")
