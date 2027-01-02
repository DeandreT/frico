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

from state_spec import GUARD, MAX_SPEC, StateSpec, parse


def require_guarded_init(binary: bytes) -> None:
    if b"FRICO_STATE_V2 guard verified" not in binary:
        raise ValueError("guarded state requires a compatible Phoenix init")


def verity_digest(image: Path, *, max_bytes: int = 6 << 30) -> str:
    """Linux fs-verity v1, SHA-256, no salt, 4 KiB blocks (aligned input)."""
    block = 4096
    if not 0 < max_bytes <= 10 << 30 or max_bytes % block:
        raise ValueError("invalid Frame size limit")
    size = image.stat().st_size
    if not 0 < size <= max_bytes or size % block:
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


def reuse(root: Path, spec: Path, pin: str | None = None) -> bytes:
    """Rebuild boot media for an existing volume without accessing that volume."""
    with spec.open("rb") as source:
        data = source.read(MAX_SPEC + 1)
    state = parse(data)
    expected = hashlib.sha256(data).hexdigest() if state.prefix is not None else None
    if pin != expected:
        raise ValueError("guarded repack needs the original state specification digest")
    if state.measurement != verity_digest(root):
        raise ValueError("state specification does not match Frame root")
    return state.encode()


DESKTOP_SIZE = 433197604
DESKTOP_SHA256 = "75a368b2a649cba563e54a0591e096110528b613e2a4a6c29d7c26536ab9eebe"
D3D9_SIZE = 7536176
D3D9_SHA256 = "4f2fca8d4441edd4012b8558a3385a37c2b7d85c0ab3e3c7a04cf13ef5da774b"
D3D11_SIZE = 13316000
D3D11_SHA256 = "8fb6328ae3b37b232ca07cba983a97b1c3739aa1697a19f57b80b97189d7bed8"
OPENVR_SIZE = 1219804
OPENVR_SHA256 = "7af004b416e78ea6085683707de875635923f0b63121d2108a7b97341d03c8ec"


def extract_layer(upper: Path, layer: Path, size: int, digest: str, label: str) -> None:
    """Only extract a verified, bounded newc into private staging."""
    if not stat.S_ISREG(layer.lstat().st_mode):
        raise ValueError(f"expected regular {label} export")
    with tempfile.TemporaryFile(dir=upper.parent.parent) as archive:
        with gzip.open(layer, "rb") as src:
            while chunk := src.read(1 << 20):
                if archive.tell() + len(chunk) > size:
                    raise ValueError(f"oversized {label} layer")
                archive.write(chunk)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != digest:
            raise ValueError(f"unexpected {label} layer")
        archive.seek(0)
        if not upper.exists():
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


def seed_desktop(
    content: Path,
    layer: Path,
    d3d9: Path | None = None,
    d3d11: Path | None = None,
    openvr: Path | None = None,
) -> None:
    """Install only on a fresh OverlayFS upper, before building the volume."""
    upper = content / "upper"
    if upper.exists() or upper.is_symlink():
        raise FileExistsError(upper)
    extract_layer(upper, layer, DESKTOP_SIZE, DESKTOP_SHA256, "Wine desktop")
    if d3d9 is not None:
        extract_layer(upper, d3d9, D3D9_SIZE, D3D9_SHA256, "DXVK D3D9")
    if d3d11 is not None:
        extract_layer(upper, d3d11, D3D11_SIZE, D3D11_SHA256, "DXVK D3D11")
    if openvr is not None:
        extract_layer(upper, openvr, OPENVR_SIZE, OPENVR_SHA256, "OpenVR dependencies")
    # Avoid shadowing the native packages' license files.
    (upper / "usr/share/licenses").rename(upper / "usr/share/frico-wine-licenses")
    source = Path(__file__).resolve().parents[1] / "steam-play"
    shutil.copytree(source / "overlay/usr/local", upper / "usr/local")
    tools = upper / "usr/local/share/steam/compatibilitytools.d"
    for name, supplement in (("frico-d3d9", d3d9), ("frico-d3d11", d3d11)):
        if supplement is not None:
            shutil.copytree(source / name, tools / name)
            shutil.copyfile(
                source / "frico-dxvk-tool", tools / name / "frico-dxvk-tool"
            )
            (tools / name / "frico-dxvk-tool").chmod(0o755)
    for directory in (upper / "usr/local").rglob("*"):
        if directory.is_dir():
            directory.chmod(0o755)
        else:
            directory.chmod(0o755 if directory.stat().st_mode & 0o111 else 0o644)
    (upper / "usr/local").chmod(0o755)


def prepare(
    root: Path,
    output: Path,
    gib: int,
    expected: str,
    desktop: Path | None = None,
    d3d9: Path | None = None,
    d3d11: Path | None = None,
    openvr: Path | None = None,
    *,
    guarded: bool = False,
) -> bytes:
    """Write only a new regular file, never a partition or existing image."""
    if openvr is not None and desktop is None:
        raise ValueError("OpenVR dependencies require --wine-desktop")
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
            seed_desktop(content, desktop, d3d9, d3d11, openvr)
        disk = stage / "state.ext4"
        prefix = gib << 30
        extent = prefix - len(GUARD) if guarded else prefix
        with disk.open("xb") as f:
            disk.chmod(0o600)
            f.truncate(extent)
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
        if guarded:
            with disk.open("r+b") as f:
                f.seek(1024)
                sb = f.read(1024)
                if (
                    sb[56:58] != b"\x53\xef"
                    or sb[104:120] != identity.bytes
                    or sb[24:28] != (2).to_bytes(4, "little")
                    or sb[4:8] != (extent // 4096).to_bytes(4, "little")
                    or sb[336:340] != bytes(4)
                    or f.seek(0, 2) != extent
                ):
                    raise ValueError("unexpected generated ext4 extent or identity")
                f.write(GUARD)
                f.seek(extent)
                if f.read() != GUARD:
                    raise ValueError("guard readback failed")
        (output / "state.ext4").hardlink_to(disk)
    return StateSpec(identity.hex, measurement, prefix if guarded else None).encode()
