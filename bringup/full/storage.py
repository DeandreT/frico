# SPDX-License-Identifier: MIT
"""Prepare a fresh ext4 partition image for the persistent Frame profile."""

import gzip
import hashlib
from pathlib import Path
import shutil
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


DESKTOP_SIZE = 433197604
DESKTOP_SHA256 = "75a368b2a649cba563e54a0591e096110528b613e2a4a6c29d7c26536ab9eebe"


def seed_desktop(content: Path, layer: Path) -> None:
    """Install only the qualified newc payload in a fresh OverlayFS upper."""
    if not stat.S_ISREG(layer.lstat().st_mode):
        raise ValueError("expected regular Wine desktop export")
    with tempfile.TemporaryFile(dir=content.parent) as archive:
        with gzip.open(layer, "rb") as src:
            while chunk := src.read(1 << 20):
                if archive.tell() + len(chunk) > DESKTOP_SIZE:
                    raise ValueError("oversized Wine desktop layer")
                archive.write(chunk)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != DESKTOP_SHA256:
            raise ValueError("unexpected Wine desktop layer")
        archive.seek(0)
        upper = content / "upper"
        upper.mkdir()
        upper.chmod(0o755)
        subprocess.run(
            [
                "cpio",
                "-id",
                "--quiet",
                "--no-absolute-filenames",
                "--no-preserve-owner",
            ],
            stdin=archive,
            cwd=upper,
            umask=0o022,
            check=True,
        )
    # Avoid shadowing the native packages' license files.
    (upper / "usr/share/licenses").rename(upper / "usr/share/frico-wine-licenses")
    overlay = Path(__file__).resolve().parents[1] / "steam-play/overlay/usr/local"
    shutil.copytree(overlay, upper / "usr/local")
    for directory in (upper / "usr/local").rglob("*"):
        if directory.is_dir():
            directory.chmod(0o755)
        else:
            directory.chmod(0o755 if directory.stat().st_mode & 0o111 else 0o644)
    (upper / "usr/local").chmod(0o755)


def prepare(
    root: Path, output: Path, gib: int, expected: str, desktop: Path | None = None
) -> bytes:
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
        if desktop is not None:
            seed_desktop(content, desktop)
        disk = stage / "state.ext4"
        with disk.open("xb") as f:
            disk.chmod(0o600)
            f.truncate(gib << 30)
        subprocess.run(
            [
                # Map only the builder to root so -d records system files
                # as root-owned, even when the builder has Steam's UID.
                *(["unshare", "-Ur", "--"] if desktop is not None else []),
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
